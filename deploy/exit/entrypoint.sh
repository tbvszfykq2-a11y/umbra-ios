#!/bin/sh
# Umbra exit entrypoint: bring up WireGuard from the generated config, then
# serve /healthz on the tunnel address only.
set -eu

CONFIG="${WG_CONFIG:-/config/wg0.conf}"
HEALTH_PORT="${HEALTH_PORT:-8080}"
RUN_DIR=/run/umbra

log() {
    printf '%s entrypoint: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

[ -r "$CONFIG" ] || {
    log "missing $CONFIG; run 'make exit-key' on the host first"
    exit 1
}

install -d -m 0755 "$RUN_DIR"

# The health listener must never bind 0.0.0.0. Take the first IPv4 address from
# the generated [Interface] block.
addresses=$(sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*//p' "$CONFIG" | head -n 1)
health_addr=$(printf '%s\n' "$addresses" \
    | tr ',' '\n' \
    | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
    | awk -F/ '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')

[ -n "$health_addr" ] || {
    log "no IPv4 Address in $CONFIG"
    exit 1
}

grep -q '^[[:space:]]*PrivateKey[[:space:]]*=' "$CONFIG" || {
    log "no PrivateKey in $CONFIG"
    exit 1
}

cleanup() {
    status=$?
    trap - EXIT INT TERM
    if [ -n "${health_pid:-}" ]; then
        kill "$health_pid" 2>/dev/null || true
        wait "$health_pid" 2>/dev/null || true
    fi
    if [ -n "${dns_pid:-}" ]; then
        kill "$dns_pid" 2>/dev/null || true
        wait "$dns_pid" 2>/dev/null || true
    fi
    wg-quick down "$CONFIG" >/dev/null 2>&1 || true
    exit "$status"
}
trap cleanup EXIT INT TERM

log "bringing up WireGuard from $CONFIG"
wg-quick up "$CONFIG"

# DNS for tunnel clients. Bound to the tunnel address, never a wildcard; the
# upstream is DoH so the exit->resolver leg is encrypted too.
log "serving DoH-backed DNS on $health_addr:53"
/usr/local/bin/umbra-doh --bind "$health_addr" --port 53 --url "${DOH_URL:-https://dns.quad9.net/dns-query}" &
dns_pid=$!

log "serving health on http://$health_addr:$HEALTH_PORT/healthz"
python3 /usr/local/bin/health.py --bind "$health_addr" --port "$HEALTH_PORT" &
health_pid=$!

printf 'http://%s:%s/healthz\n' "$health_addr" "$HEALTH_PORT" > "$RUN_DIR/health.url"

# If either listener dies, exit and let the restart policy restart the pair.
wait -n "$dns_pid" "$health_pid" 2>/dev/null || wait "$health_pid"
