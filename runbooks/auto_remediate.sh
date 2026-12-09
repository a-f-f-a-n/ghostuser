#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTROL_PLANE_URL="${CONTROL_PLANE_URL:-http://127.0.0.1:8080}"
TARGET_URL="${TARGET_URL:-http://127.0.0.1:3000}"
TARGET_CONTAINER="${TARGET_CONTAINER:-ghostuser-demo-target-1}"
FAILURE_THRESHOLD="${FAILURE_THRESHOLD:-3}"
WEBHOOK_URL="${WEBHOOK_URL:-${CONTROL_PLANE_URL}/api/v1/webhook/test-receiver}"
WEBHOOK_SECRET="${WEBHOOK_SECRET:-ghostuser-sre-webhook-secret-2026}"
ROLLBACK_IMAGE="${ROLLBACK_IMAGE:-}"

DRY_RUN=false
RESET_DEMO_CHAOS=false
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=true ;;
    --reset-demo-chaos) RESET_DEMO_CHAOS=true ;;
  esac
done

PYTHON_BIN="python3"
if [ -x "${SCRIPT_DIR}/../api-suite/.venv/bin/python" ]; then
  PYTHON_BIN="${SCRIPT_DIR}/../api-suite/.venv/bin/python"
fi

echo "[auto_remediate] Checking canary status at ${CONTROL_PLANE_URL}/api/v1/canary/status"
if [ "${DRY_RUN}" = "true" ]; then
  CONSECUTIVE="${FAILURE_THRESHOLD}"
  TRACE_ID="dry-run-trace-0000"
else
  STATUS_JSON="$(curl -fsS --max-time 5 "${CONTROL_PLANE_URL}/api/v1/canary/status")"
  CONSECUTIVE="$("${PYTHON_BIN}" -c "import json,sys; d=json.loads(sys.stdin.read()); print(d.get('consecutive_failures', 0))" <<< "${STATUS_JSON}")"
  TRACE_ID="$("${PYTHON_BIN}" -c "import json,sys; d=json.loads(sys.stdin.read()); print(d.get('last_trace_id', ''))" <<< "${STATUS_JSON}")"
fi

if [ "${CONSECUTIVE}" -lt "${FAILURE_THRESHOLD}" ]; then
  echo "[auto_remediate] Consecutive failures (${CONSECUTIVE}) < threshold (${FAILURE_THRESHOLD}); no remediation required."
  exit 0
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
  --secret "${WEBHOOK_SECRET}"
  --event "sre_remediation_triggered"
  --severity "critical"
  --summary "Canary threshold breached (${CONSECUTIVE} consecutive failures); executing remediation"
  --trace-id "${TRACE_ID}"
  --failures "${CONSECUTIVE}"
  --bundle "${BUNDLE_DIR}"
)
if [ "${DRY_RUN}" = "true" ]; then
  ALERT_ARGS+=(--dry-run)
fi
"${PYTHON_BIN}" "${SCRIPT_DIR}/webhook_alert.py" "${ALERT_ARGS[@]}"

ACTION="container_restart"
if [ "${DRY_RUN}" = "true" ]; then
  echo "[auto_remediate] [DRY-RUN] Would restart/rollback container ${TARGET_CONTAINER}"
  RECOVERY_OK="true"
else
  if [ -n "${ROLLBACK_IMAGE}" ]; then
    ACTION="container_rollback:${ROLLBACK_IMAGE}"
    echo "[auto_remediate] Rolling back ${TARGET_CONTAINER} to ${ROLLBACK_IMAGE}..."
    NET_NAME="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' "${TARGET_CONTAINER}" 2>/dev/null || true)"
    docker stop "${TARGET_CONTAINER}" || true
    docker rm "${TARGET_CONTAINER}" || true
    RUN_ARGS=(-d --name "${TARGET_CONTAINER}" --restart unless-stopped -p 3000:3000)
    if [ -n "${NET_NAME}" ]; then
      RUN_ARGS+=(--network "${NET_NAME}" --network-alias demo-target)
    fi
    docker run "${RUN_ARGS[@]}" "${ROLLBACK_IMAGE}"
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
    curl -fsS -X POST "${CONTROL_PLANE_URL}/api/v1/chaos/reset" >/dev/null || true
  fi

  echo "[auto_remediate] Verifying recovery via Control Plane canary probe..."
  if "${PYTHON_BIN}" "${SCRIPT_DIR}/verify_recovery.py" --control-plane "${CONTROL_PLANE_URL}" --attempts 2 --delay 2; then
    RECOVERY_OK="true"
  else
    RECOVERY_OK="false"
  fi

  OUTCOME="recovered"
  if [ "${RECOVERY_OK}" != "true" ]; then
    OUTCOME="escalated"
  fi

  REM_PAYLOAD="$("${PYTHON_BIN}" -c 'import json, sys; print(json.dumps({"trigger": sys.argv[1], "action": sys.argv[2], "outcome": sys.argv[3], "detail": sys.argv[4], "trace_id": sys.argv[5]}))' \
    "canary_consecutive_failures_${CONSECUTIVE}" "${ACTION}" "${OUTCOME}" "Diagnostics=${BUNDLE_DIR}" "${TRACE_ID}")"
  curl -fsS -X POST "${CONTROL_PLANE_URL}/api/v1/remediations" \
    -H "Content-Type: application/json" \
    -d "${REM_PAYLOAD}" >/dev/null || true

  if [ "${RECOVERY_OK}" = "true" ]; then
    "${PYTHON_BIN}" "${SCRIPT_DIR}/webhook_alert.py" \
      --url "${WEBHOOK_URL}" --secret "${WEBHOOK_SECRET}" \
      --event "sre_remediation_recovered" --severity "info" \
      --summary "Target ${TARGET_CONTAINER} restarted and verified healthy via canary probe" \
      --trace-id "${TRACE_ID}" --failures "0" --bundle "${BUNDLE_DIR}"
    echo "[auto_remediate] Remediation succeeded and verified healthy."
    exit 0
  else
    "${PYTHON_BIN}" "${SCRIPT_DIR}/webhook_alert.py" \
      --url "${WEBHOOK_URL}" --secret "${WEBHOOK_SECRET}" \
      --event "sre_remediation_escalated" --severity "critical" \
      --summary "Target ${TARGET_CONTAINER} still failing canary probe after ${ACTION}; escalating to on-call" \
      --trace-id "${TRACE_ID}" --failures "${CONSECUTIVE}" --bundle "${BUNDLE_DIR}"
    echo "[auto_remediate] Remediation did not restore canary health; escalated."
    exit 1
  fi
fi
