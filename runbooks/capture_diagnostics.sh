#!/usr/bin/env bash
set -euo pipefail

CONTROL_PLANE_URL="${CONTROL_PLANE_URL:-http://127.0.0.1:8080}"
TARGET_URL="${TARGET_URL:-http://127.0.0.1:3000}"
TARGET_CONTAINER="${TARGET_CONTAINER:-ghostuser-demo-target-1}"
umask 077
DEFAULT_INCIDENTS_BASE="${XDG_RUNTIME_DIR:-${HOME:-/tmp}/.cache}"
INCIDENTS_DIR="${INCIDENTS_DIR:-${DEFAULT_INCIDENTS_BASE}/ghostuser-incidents}"

if [ -L "${INCIDENTS_DIR}" ]; then
  echo "[capture_diagnostics] Refusing symlinked INCIDENTS_DIR: ${INCIDENTS_DIR}" >&2
  exit 1
fi

CURL_AUTH_CFG=""
cleanup_auth_cfg() {
  if [ -n "${CURL_AUTH_CFG}" ]; then
    rm -f "${CURL_AUTH_CFG}"
  fi
}
trap cleanup_auth_cfg EXIT

CURL_AUTH_ARGS=()
if [ -n "${CONTROL_PLANE_API_KEY:-}" ]; then
  SAFE_API_KEY="$(printf '%s' "${CONTROL_PLANE_API_KEY}" | tr -d '\r\n"\\')"
  CURL_AUTH_CFG="$(mktemp)"
  chmod 600 "${CURL_AUTH_CFG}"
  printf 'header = "X-API-Key: %s"\n' "${SAFE_API_KEY}" > "${CURL_AUTH_CFG}"
  CURL_AUTH_ARGS=(-K "${CURL_AUTH_CFG}")
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${INCIDENTS_DIR}"
chmod 700 "${INCIDENTS_DIR}"
BUNDLE_DIR="$(mktemp -d "${INCIDENTS_DIR}/incident-${TS}-XXXXXX")"

echo "[capture_diagnostics] Collecting incident bundle into ${BUNDLE_DIR}" >&2

curl -fsS --max-time 5 "${TARGET_URL}/api/health" > "${BUNDLE_DIR}/target_health.json" 2>/dev/null || echo '{"error":"target health unreachable"}' > "${BUNDLE_DIR}/target_health.json"
curl -fsS --max-time 5 "${TARGET_URL}/api/chaos/flags" > "${BUNDLE_DIR}/target_chaos_flags.json" 2>/dev/null || echo '{"error":"chaos flags unreachable"}' > "${BUNDLE_DIR}/target_chaos_flags.json"
curl -fsS --max-time 5 "${CURL_AUTH_ARGS[@]}" "${CONTROL_PLANE_URL}/api/v1/canary/status" > "${BUNDLE_DIR}/canary_status.json" 2>/dev/null || echo '{"error":"control-plane unreachable"}' > "${BUNDLE_DIR}/canary_status.json"
curl -fsS --max-time 5 "${CURL_AUTH_ARGS[@]}" "${CONTROL_PLANE_URL}/api/v1/defects" > "${BUNDLE_DIR}/recent_defects.json" 2>/dev/null || echo '[]' > "${BUNDLE_DIR}/recent_defects.json"

TIMEOUT_CMD=()
if command -v timeout >/dev/null 2>&1; then
  TIMEOUT_CMD=(timeout 5)
fi

if command -v docker >/dev/null 2>&1; then
  "${TIMEOUT_CMD[@]}" docker logs --tail 200 "${TARGET_CONTAINER}" > "${BUNDLE_DIR}/target_container.log" 2>&1 || echo "container ${TARGET_CONTAINER} logs unavailable" > "${BUNDLE_DIR}/target_container.log"
  "${TIMEOUT_CMD[@]}" docker stats --no-stream "${TARGET_CONTAINER}" > "${BUNDLE_DIR}/target_docker_stats.txt" 2>&1 || echo "docker stats unavailable" > "${BUNDLE_DIR}/target_docker_stats.txt"
else
  echo "docker CLI not available" > "${BUNDLE_DIR}/target_docker_stats.txt"
fi

echo "${BUNDLE_DIR}"
