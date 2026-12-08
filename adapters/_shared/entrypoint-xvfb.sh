#!/bin/sh
set -eu

# Minimal Xvfb wrapper used strictly by adapters with headed=true.
# Launches Xvfb directly on a local Unix socket (no TCP) to avoid Debian
# xvfb-run's SIGUSR1/wait race condition on fast multi-core hosts.
XVFB_DISPLAY="${XVFB_DISPLAY:-:99}"
XVFB_SCREEN="${XVFB_SCREEN:-1280x720x24}"
DISPLAY_NUM="${XVFB_DISPLAY#:}"
LOCK_FILE="/tmp/.X${DISPLAY_NUM}-lock"
SOCKET_FILE="/tmp/.X11-unix/X${DISPLAY_NUM}"

rm -f "${LOCK_FILE}" "${SOCKET_FILE}"

Xvfb "${XVFB_DISPLAY}" -screen 0 "${XVFB_SCREEN}" -nolisten tcp -ac >/dev/null 2>&1 &
XVFB_PID=$!

CHILD_PID=""
cleanup() {
  if [ -n "${CHILD_PID}" ]; then
    kill -TERM "${CHILD_PID}" 2>/dev/null || true
    wait "${CHILD_PID}" 2>/dev/null || true
  fi
  kill -TERM "${XVFB_PID}" 2>/dev/null || true
  wait "${XVFB_PID}" 2>/dev/null || true
}
trap cleanup INT TERM EXIT

i=0
while [ ! -S "${SOCKET_FILE}" ]; do
  if ! kill -0 "${XVFB_PID}" 2>/dev/null; then
    echo "entrypoint-xvfb: Xvfb exited before socket ${SOCKET_FILE} became ready" >&2
    exit 1
  fi
  i=$((i + 1))
  if [ "${i}" -ge 100 ]; then
    echo "entrypoint-xvfb: timed out waiting for ${SOCKET_FILE}" >&2
    exit 1
  fi
  sleep 0.05
done

export DISPLAY="${XVFB_DISPLAY}"
"$@" &
CHILD_PID=$!
set +e
wait "${CHILD_PID}"
RC=$?
CHILD_PID=""
exit "${RC}"
