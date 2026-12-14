#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTROL_PLANE_URL="${CONTROL_PLANE_URL:-http://127.0.0.1:8080}"
TARGET_URL="${TARGET_URL:-http://127.0.0.1:3000}"
TARGET_CONTAINER="${TARGET_CONTAINER:-ghostuser-demo-target-1}"
FAILURE_THRESHOLD="${FAILURE_THRESHOLD:-3}"
WEBHOOK_URL="${WEBHOOK_URL:-${CONTROL_PLANE_URL}/api/v1/webhook/test-receiver}"
WEBHOOK_SECRET="${WEBHOOK_SECRET:-ghostuser-sre-webhook-secret-2026}"
CONTROL_PLANE_API_KEY="${CONTROL_PLANE_API_KEY:-}"
ROLLBACK_IMAGE="${ROLLBACK_IMAGE:-}"
CIRCUIT_BREAKER_STATE_FILE="${CIRCUIT_BREAKER_STATE_FILE:-/tmp/ghostuser-incidents/circuit_breaker.json}"
CIRCUIT_BREAKER_MAX_FAILURES="${CIRCUIT_BREAKER_MAX_FAILURES:-3}"
CIRCUIT_BREAKER_WINDOW_SECONDS="${CIRCUIT_BREAKER_WINDOW_SECONDS:-900}"
CIRCUIT_BREAKER_COOLDOWN_SECONDS="${CIRCUIT_BREAKER_COOLDOWN_SECONDS:-300}"

DRY_RUN=false
RESET_DEMO_CHAOS=false
BYPASS_CIRCUIT_BREAKER=false
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=true ;;
    --reset-demo-chaos) RESET_DEMO_CHAOS=true ;;
    --force|--bypass-circuit-breaker) BYPASS_CIRCUIT_BREAKER=true ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

CURL_AUTH_ARGS=()
if [ -n "${CONTROL_PLANE_API_KEY}" ]; then
  CURL_AUTH_ARGS+=(-H "X-API-Key: ${CONTROL_PLANE_API_KEY}")
fi

PYTHON_BIN="python3"
if [ -x "${SCRIPT_DIR}/../api-suite/.venv/bin/python" ]; then
  PYTHON_BIN="${SCRIPT_DIR}/../api-suite/.venv/bin/python"
fi

echo "[auto_remediate] Checking canary status at ${CONTROL_PLANE_URL}/api/v1/canary/status"
if [ "${DRY_RUN}" = "true" ]; then
  CONSECUTIVE="${FAILURE_THRESHOLD}"
  TRACE_ID="dry-run-trace-0000"
else
  STATUS_JSON="$(curl -fsS --max-time 5 "${CURL_AUTH_ARGS[@]}" "${CONTROL_PLANE_URL}/api/v1/canary/status")"
  CONSECUTIVE="$("${PYTHON_BIN}" -c "import json,sys; d=json.loads(sys.stdin.read()); print(d.get('consecutive_failures', 0))" <<< "${STATUS_JSON}")"
  TRACE_ID="$("${PYTHON_BIN}" -c "import json,sys; d=json.loads(sys.stdin.read()); print(d.get('last_trace_id', ''))" <<< "${STATUS_JSON}")"
fi

if [ "${CONSECUTIVE}" -lt "${FAILURE_THRESHOLD}" ]; then
  echo "[auto_remediate] Consecutive failures (${CONSECUTIVE}) < threshold (${FAILURE_THRESHOLD}); no remediation required."
  exit 0
fi

CB_COMMON_ARGS=(
  --state-file "${CIRCUIT_BREAKER_STATE_FILE}"
  --max-failures "${CIRCUIT_BREAKER_MAX_FAILURES}"
  --window-seconds "${CIRCUIT_BREAKER_WINDOW_SECONDS}"
  --cooldown-seconds "${CIRCUIT_BREAKER_COOLDOWN_SECONDS}"
)

if [ "${DRY_RUN}" = "true" ]; then
  CB_STATUS="$("${PYTHON_BIN}" "${SCRIPT_DIR}/circuit_breaker.py" status "${CB_COMMON_ARGS[@]}")"
  echo "[auto_remediate] [DRY-RUN] Circuit breaker status: ${CB_STATUS}"
elif [ "${BYPASS_CIRCUIT_BREAKER}" != "true" ]; then
  CB_RC=0
  CB_OUT="$("${PYTHON_BIN}" "${SCRIPT_DIR}/circuit_breaker.py" check "${CB_COMMON_ARGS[@]}")" || CB_RC=$?
  if [ "${CB_RC}" -eq 3 ]; then
    echo "[auto_remediate] Circuit breaker is OPEN; suppressing automatic remediation to prevent restart loops: ${CB_OUT}"
    WEBHOOK_SECRET="${WEBHOOK_SECRET}" "${PYTHON_BIN}" "${SCRIPT_DIR}/webhook_alert.py" \
      --url "${WEBHOOK_URL}" \
      --event "sre_remediation_circuit_open" --severity "critical" \
      --summary "Auto-remediation suppressed by open circuit breaker (consecutive=${CONSECUTIVE})" \
      --trace-id "${TRACE_ID}" --failures "${CONSECUTIVE}" \
      || echo "[auto_remediate] Warning: webhook alert delivery failed" >&2
    SUPPRESS_PAYLOAD="$("${PYTHON_BIN}" -c 'import json, sys; print(json.dumps({"trigger": sys.argv[1], "action": sys.argv[2], "outcome": sys.argv[3], "detail": sys.argv[4], "trace_id": sys.argv[5]}))' \
      "canary_consecutive_failures_${CONSECUTIVE}" "suppressed_by_circuit_breaker" "circuit_open" "${CB_OUT}" "${TRACE_ID}")"
    curl -fsS -X POST "${CURL_AUTH_ARGS[@]}" "${CONTROL_PLANE_URL}/api/v1/remediations" \
      -H "Content-Type: application/json" \
      -d "${SUPPRESS_PAYLOAD}" >/dev/null || true
    exit 3
  elif [ "${CB_RC}" -ne 0 ]; then
    echo "[auto_remediate] Circuit breaker check failed (exit ${CB_RC}): ${CB_OUT}" >&2
    exit "${CB_RC}"
  fi
fi

echo "[auto_remediate] Threshold reached (${CONSECUTIVE} >= ${FAILURE_THRESHOLD}). Capturing diagnostics..."
if [ "${DRY_RUN}" = "true" ]; then
  BUNDLE_DIR="/tmp/ghostuser-dryrun-bundle"
else
  BUNDLE_DIR="$("${SCRIPT_DIR}/capture_diagnostics.sh")"
fi
echo "[auto_remediate] Diagnostics bundle saved: ${BUNDLE_DIR}"

echo "[auto_remediate] Sending signed incident webhook alert..."
ALERT_ARGS=(
  --url "${WEBHOOK_URL}"
  --event "sre_remediation_triggered"
  --severity "critical"
  --summary "Canary threshold breached (${CONSECUTIVE} consecutive failures); executing remediation"
  --trace-id "${TRACE_ID}"
  --failures "${CONSECUTIVE}"
  --bundle "${BUNDLE_DIR}"
)
if [ "${DRY_RUN}" = "true" ]; then
  ALERT_ARGS+=(--dry-run)
  WEBHOOK_SECRET="${WEBHOOK_SECRET}" "${PYTHON_BIN}" "${SCRIPT_DIR}/webhook_alert.py" "${ALERT_ARGS[@]}"
else
  WEBHOOK_SECRET="${WEBHOOK_SECRET}" "${PYTHON_BIN}" "${SCRIPT_DIR}/webhook_alert.py" "${ALERT_ARGS[@]}" \
    || echo "[auto_remediate] Warning: webhook alert delivery failed" >&2
fi

ACTION="container_restart"
if [ "${DRY_RUN}" = "true" ]; then
  echo "[auto_remediate] [DRY-RUN] Would restart/rollback container ${TARGET_CONTAINER}"
  RECOVERY_OK="true"
else
  if [ -n "${ROLLBACK_IMAGE}" ]; then
    ACTION="container_rollback:${ROLLBACK_IMAGE}"
    echo "[auto_remediate] Rolling back ${TARGET_CONTAINER} to ${ROLLBACK_IMAGE}..."
    docker image inspect "${ROLLBACK_IMAGE}" >/dev/null 2>&1 || docker pull "${ROLLBACK_IMAGE}"
    mapfile -t NET_NAMES < <(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "${TARGET_CONTAINER}" 2>/dev/null || true)
    docker stop "${TARGET_CONTAINER}" || true
    docker rm "${TARGET_CONTAINER}" || true
    RUN_ARGS=(
      -d --name "${TARGET_CONTAINER}" --restart unless-stopped
      -p "${GHOSTUSER_BIND_ADDR:-127.0.0.1}:3000:3000"
      -e PORT=3000
      -e OTEL_SERVICE_NAME=demo-target
      -e "OTEL_EXPORTER_OTLP_ENDPOINT=${OTEL_EXPORTER_OTLP_ENDPOINT:-http://otel-collector:4318}"
    )
    FIRST_NET=""
    EXTRA_NETS=()
    for net in "${NET_NAMES[@]}"; do
      if [ -z "${net}" ]; then
        continue
      fi
      if [ -z "${FIRST_NET}" ]; then
        FIRST_NET="${net}"
      else
        EXTRA_NETS+=("${net}")
      fi
    done
    if [ -n "${FIRST_NET}" ]; then
      RUN_ARGS+=(--network "${FIRST_NET}" --network-alias demo-target)
    fi
    docker run "${RUN_ARGS[@]}" "${ROLLBACK_IMAGE}"
    for extra_net in "${EXTRA_NETS[@]}"; do
      docker network connect "${extra_net}" "${TARGET_CONTAINER}" || true
    done
  else
    echo "[auto_remediate] Restarting container ${TARGET_CONTAINER}..."
    docker restart "${TARGET_CONTAINER}"
  fi

  # Wait for target health check
  for i in $(seq 1 30); do
    if curl -fsS --max-time 2 "${TARGET_URL}/api/health" >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done

  if [ "${RESET_DEMO_CHAOS}" = "true" ]; then
    echo "[auto_remediate] Resetting demo-target chaos flags for verified recovery demo..."
    curl -fsS -X POST "${CURL_AUTH_ARGS[@]}" "${CONTROL_PLANE_URL}/api/v1/chaos/reset" >/dev/null || true
  fi

  echo "[auto_remediate] Verifying recovery via Control Plane canary probe..."
  if CONTROL_PLANE_API_KEY="${CONTROL_PLANE_API_KEY}" "${PYTHON_BIN}" "${SCRIPT_DIR}/verify_recovery.py" \
    --control-plane "${CONTROL_PLANE_URL}" --attempts 2 --delay 2; then
    RECOVERY_OK="true"
  else
    RECOVERY_OK="false"
  fi

  if [ "${RECOVERY_OK}" = "true" ]; then
    "${PYTHON_BIN}" "${SCRIPT_DIR}/circuit_breaker.py" record --outcome success "${CB_COMMON_ARGS[@]}" >/dev/null || true
    OUTCOME="recovered"
  else
    "${PYTHON_BIN}" "${SCRIPT_DIR}/circuit_breaker.py" record --outcome failure "${CB_COMMON_ARGS[@]}" >/dev/null || true
    OUTCOME="escalated"
  fi

  REM_PAYLOAD="$("${PYTHON_BIN}" -c 'import json, sys; print(json.dumps({"trigger": sys.argv[1], "action": sys.argv[2], "outcome": sys.argv[3], "detail": sys.argv[4], "trace_id": sys.argv[5]}))' \
    "canary_consecutive_failures_${CONSECUTIVE}" "${ACTION}" "${OUTCOME}" "Diagnostics=${BUNDLE_DIR}" "${TRACE_ID}")"
  curl -fsS -X POST "${CURL_AUTH_ARGS[@]}" "${CONTROL_PLANE_URL}/api/v1/remediations" \
    -H "Content-Type: application/json" \
    -d "${REM_PAYLOAD}" >/dev/null || true

  if [ "${RECOVERY_OK}" = "true" ]; then
    WEBHOOK_SECRET="${WEBHOOK_SECRET}" "${PYTHON_BIN}" "${SCRIPT_DIR}/webhook_alert.py" \
      --url "${WEBHOOK_URL}" \
      --event "sre_remediation_recovered" --severity "info" \
      --summary "Target ${TARGET_CONTAINER} restarted and verified healthy via canary probe" \
      --trace-id "${TRACE_ID}" --failures "0" --bundle "${BUNDLE_DIR}" \
      || echo "[auto_remediate] Warning: webhook alert delivery failed" >&2
    echo "[auto_remediate] Remediation succeeded and verified healthy."
    exit 0
  else
    WEBHOOK_SECRET="${WEBHOOK_SECRET}" "${PYTHON_BIN}" "${SCRIPT_DIR}/webhook_alert.py" \
      --url "${WEBHOOK_URL}" \
      --event "sre_remediation_escalated" --severity "critical" \
      --summary "Target ${TARGET_CONTAINER} still failing canary probe after ${ACTION}; escalating to on-call" \
      --trace-id "${TRACE_ID}" --failures "${CONSECUTIVE}" --bundle "${BUNDLE_DIR}" \
      || echo "[auto_remediate] Warning: webhook alert delivery failed" >&2
    echo "[auto_remediate] Remediation did not restore canary health; escalated."
    exit 1
  fi
fi
