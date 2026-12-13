#!/usr/bin/env bash
set -euo pipefail

CONTROL_PLANE_URL="${CONTROL_PLANE_URL:-http://127.0.0.1:8080}"
TARGET_URL="${TARGET_URL:-http://127.0.0.1:3000}"
TARGET_CONTAINER="${TARGET_CONTAINER:-ghostuser-demo-target-1}"
umask 077
INCIDENTS_DIR="${INCIDENTS_DIR:-/tmp/ghostuser-incidents}"

CURL_AUTH_ARGS=()
if [ -n "${CONTROL_PLANE_API_KEY:-}" ]; then
  CURL_AUTH_ARGS+=(-H "X-API-Key: ${CONTROL_PLANE_API_KEY}")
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

if command -v docker >/dev/null 2>&1; then
  docker logs --tail 200 "${TARGET_CONTAINER}" > "${BUNDLE_DIR}/target_container.log" 2>&1 || echo "container ${TARGET_CONTAINER} logs unavailable" > "${BUNDLE_DIR}/target_container.log"
  docker stats --no-stream "${TARGET_CONTAINER}" > "${BUNDLE_DIR}/target_docker_stats.txt" 2>&1 || echo "docker stats unavailable" > "${BUNDLE_DIR}/target_docker_stats.txt"
else
  echo "docker CLI not available" > "${BUNDLE_DIR}/target_docker_stats.txt"
fi

echo "${BUNDLE_DIR}"
