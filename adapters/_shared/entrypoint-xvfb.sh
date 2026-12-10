#!/bin/sh
set -eu

# Minimal Xvfb wrapper used strictly by adapters with headed=true.
# Launches Xvfb directly on a local Unix socket (no TCP) to avoid Debian
# xvfb-run's SIGUSR1/wait race condition on fast multi-core hosts, and verifies
# readiness via a bounded X11 client setup handshake while monitoring Xvfb PID.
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

x11_ready() {
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$1" <<'PY'
import socket, sys
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(0.2)
try:
    sock.connect(sys.argv[1])
    # Little-endian X11 protocol 11.0 client connection setup (no auth)
    sock.sendall(b"l\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    resp = sock.recv(1)
    # Require strictly X11 Setup Success (0x01); reject Failed (0x00) and Authenticate (0x02).
    sys.exit(0 if resp == b"\x01" else 1)
except OSError:
    sys.exit(1)
finally:
    sock.close()
PY
  elif command -v node >/dev/null 2>&1; then
    node -e '
      const net = require("node:net");
      const sock = net.createConnection(process.argv[1]);
      const timer = setTimeout(() => { sock.destroy(); process.exit(1); }, 200);
      sock.on("connect", () => sock.write(Buffer.from("l\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00", "binary")));
      sock.on("data", (buf) => { clearTimeout(timer); sock.destroy(); process.exit(buf.length > 0 && buf[0] === 1 ? 0 : 1); });
      sock.on("error", () => { clearTimeout(timer); process.exit(1); });
    ' "$1"
  else
    return 1
  fi
}

i=0
while true; do
  if ! kill -0 "${XVFB_PID}" 2>/dev/null; then
    echo "entrypoint-xvfb: Xvfb exited before accepting X11 connections on ${SOCKET_FILE}" >&2
    exit 1
  fi
  if [ -S "${SOCKET_FILE}" ] && x11_ready "${SOCKET_FILE}"; then
    break
  fi
  i=$((i + 1))
  if [ "${i}" -ge 100 ]; then
    echo "entrypoint-xvfb: timed out waiting for X11 handshake on ${SOCKET_FILE}" >&2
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
