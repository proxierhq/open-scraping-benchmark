#!/bin/sh
set -eu

# Minimal Xvfb wrapper used strictly by adapters with headed=true.
# Runs an isolated virtual display without listening on TCP.
XVFB_SCREEN="${XVFB_SCREEN:-1280x720x24}"

exec xvfb-run \
  --auto-servernum \
  --server-args="-screen 0 ${XVFB_SCREEN} -nolisten tcp -ac" \
  "$@"
