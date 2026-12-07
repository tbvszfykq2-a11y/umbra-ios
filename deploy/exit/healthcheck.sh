#!/bin/sh
# Docker healthcheck: read the URL written by entrypoint.sh and require the
# exact JSON body. Called from inside the container, over the tunnel address.
set -eu

url=$(cat /run/umbra/health.url 2>/dev/null) || exit 1
body=$(wget -q -T 2 -O - "$url") || exit 1

[ "$body" = '{"status":"ok"}' ] || {
    echo "unexpected health body: $body" >&2
    exit 1
}
