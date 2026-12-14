#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIAG_SCRIPT="${SCRIPT_DIR}/capture_diagnostics.sh"

find_ghostuser() {
  if [ -n "${GHOSTUSER_BIN:-}" ] && [ -x "${GHOSTUSER_BIN}" ]; then
    printf '%s\n' "${GHOSTUSER_BIN}"
    return 0
  fi
  if command -v ghostuser >/dev/null 2>&1; then
    command -v ghostuser
    return 0
  fi
  if [ -x "${REPO_ROOT}/control-plane/ghostuser" ]; then
    printf '%s\n' "${REPO_ROOT}/control-plane/ghostuser"
    return 0
  fi
  return 1
}

if BIN="$(find_ghostuser)"; then
  exec "${BIN}" remediate --diagnostics-script "${DIAG_SCRIPT}" "$@"
fi

GO_BIN=""
if command -v go >/dev/null 2>&1; then
  GO_BIN="$(command -v go)"
elif [ -x "/usr/local/go/bin/go" ]; then
  GO_BIN="/usr/local/go/bin/go"
fi

if [ -n "${GO_BIN}" ]; then
  TMP_BIN="$(mktemp "/tmp/ghostuser-remediate-XXXXXX")"
  cleanup() {
    rm -f "${TMP_BIN}"
  }
  trap cleanup EXIT
  "${GO_BIN}" build -C "${REPO_ROOT}/control-plane" -o "${TMP_BIN}" ./cmd/ghostuser
  "${TMP_BIN}" remediate --diagnostics-script "${DIAG_SCRIPT}" "$@"
  exit $?
fi

echo "[auto_remediate] ERROR: ghostuser binary or go toolchain not found (set GHOSTUSER_BIN)" >&2
exit 1
