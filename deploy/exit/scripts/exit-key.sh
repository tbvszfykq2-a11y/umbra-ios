#!/usr/bin/env bash
# Mint the Umbra exit server keypair (first run) and a client profile.
#
# The server private key is written only to config/server.conf (mode 0600,
# gitignored). The client private key is printed to stdout and never written
# to disk on the exit host. Every later run mints a new client key and appends
# only its public key to server.conf.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_DIR="$ROOT/config"
SERVER_CONF="$CONFIG_DIR/server.conf"
SERVER_PUB="$CONFIG_DIR/server.pub"
TEMPLATES="$ROOT/templates"

NAME="${NAME:-iPhone}"
ENDPOINT="${ENDPOINT:-}"
EXIT_PORT="${EXIT_PORT:-51820}"
ALLOWED_IPS="${ALLOWED_IPS:-0.0.0.0/0,::/0}"
KEEPALIVE="${KEEPALIVE:-25}"
MTU="${MTU:-1280}"
WG_SUBNET="${WG_SUBNET:-10.66.66.0/24}"
FORCE="${FORCE:-0}"
LISTEN_PORT=51820

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need() {
    command -v "$1" >/dev/null 2>&1 || fail "$1 is required; install wireguard-tools and python3"
}

need wg
need python3

# Keep the profile inside the range ExitProfile.validate() accepts.
[[ "$MTU" =~ ^[0-9]+$ ]] || fail "MTU must be an integer"
(( MTU >= 1280 && MTU <= 1420 )) || fail "MTU must be between 1280 and 1420"
[[ "$KEEPALIVE" =~ ^[0-9]+$ ]] || fail "KEEPALIVE must be an integer"
(( KEEPALIVE >= 0 && KEEPALIVE <= 65535 )) || fail "KEEPALIVE must be 0-65535"
[[ "$EXIT_PORT" =~ ^[0-9]+$ ]] || fail "EXIT_PORT must be an integer"
(( EXIT_PORT >= 1 && EXIT_PORT <= 65535 )) || fail "EXIT_PORT must be 1-65535"

NAME="$(printf '%s' "$NAME" | tr -d '\r\n')"
[[ -n "$NAME" ]] || fail "NAME must not be empty"

# Normalise ALLOWED_IPS once, validating each CIDR.
ALLOWED_CSV="$(ALLOWED_IPS="$ALLOWED_IPS" python3 - <<'PY'
import ipaddress
import os
import sys

parts = [p.strip() for p in os.environ["ALLOWED_IPS"].split(",") if p.strip()]
if not parts:
    sys.exit("ALLOWED_IPS must not be empty")
for value in parts:
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        sys.exit(f"ALLOWED_IPS contains an invalid CIDR: {value}")
print(", ".join(parts))
PY
)" || fail "invalid ALLOWED_IPS"

umask 077
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"

server_private=""
if [[ -f "$SERVER_CONF" && "$FORCE" != "1" ]]; then
    server_private="$(sed -n 's/^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*//p' "$SERVER_CONF" | head -n 1)"
fi

mint_server=0
if [[ -z "$server_private" ]]; then
    if [[ "$FORCE" == "1" && -f "$SERVER_CONF" ]]; then
        printf 'warning: FORCE=1 rotates the server keypair and drops existing peers.\n' >&2
        printf 'warning: every existing client must be re-imported.\n' >&2
    fi
    server_private="$(wg genkey)"
    mint_server=1
fi
server_public="$(printf '%s\n' "$server_private" | wg pubkey)"

if (( mint_server )); then
    server_address="$(WG_SUBNET="$WG_SUBNET" python3 - <<'PY'
import ipaddress
import os
import sys

net = ipaddress.ip_network(os.environ["WG_SUBNET"], strict=True)
if net.version != 4 or net.prefixlen > 30:
    sys.exit("WG_SUBNET must be an IPv4 network with at least two usable hosts")
print(f"{next(net.hosts())}/{net.prefixlen}")
PY
)" || fail "invalid WG_SUBNET"

    UMBRA_SERVER_ADDRESS="$server_address" \
    UMBRA_LISTEN_PORT="$LISTEN_PORT" \
    UMBRA_SERVER_PRIVATE_KEY="$server_private" \
    UMBRA_WG_SUBNET="$WG_SUBNET" \
        python3 "$ROOT/scripts/render.py" "$TEMPLATES/server.conf.template" "$SERVER_CONF"
    chmod 600 "$SERVER_CONF"
    printf '%s\n' "$server_public" > "$SERVER_PUB"
    chmod 644 "$SERVER_PUB"
else
    # Keep the convenience public-key file in sync with the config.
    printf '%s\n' "$server_public" > "$SERVER_PUB"
    chmod 644 "$SERVER_PUB"
fi

# Pick the lowest free host address in the server's subnet.
client_ip="$(SERVER_CONF="$SERVER_CONF" python3 - <<'PY'
import ipaddress
import os
import re
import sys

text = open(os.environ["SERVER_CONF"], encoding="utf-8").read()
match = re.search(r"^[ \t]*Address[ \t]*=[ \t]*([^\s,]+)", text, re.M)
if not match:
    sys.exit("server.conf has no Address")
interface = ipaddress.ip_interface(match.group(1))
if interface.version != 4:
    sys.exit("server.conf Address is not IPv4")
network = interface.network
used = {interface.ip}
for allowed in re.findall(r"^[ \t]*AllowedIPs[ \t]*=[ \t]*(.+)$", text, re.M):
    for item in allowed.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            used.add(ipaddress.ip_interface(item).ip)
        except ValueError:
            sys.exit(f"server.conf has an invalid AllowedIPs entry: {item}")
for host in network.hosts():
    if host not in used:
        print(host)
        break
else:
    sys.exit(f"no free address in {network}")
PY
)" || fail "could not allocate a client address"

CLIENT_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"

# Resolve the endpoint. Prefer an explicit ENDPOINT; otherwise ask the public
# IP service and append the published UDP port.
endpoint="$ENDPOINT"
if [[ -z "$endpoint" ]]; then
    public_ip="$(curl -4 -fsS --max-time 6 https://api.ipify.org 2>/dev/null || true)"
    [[ -n "$public_ip" ]] || fail "ENDPOINT is not set and public IPv4 detection failed; rerun with ENDPOINT=host:port"
    endpoint="$public_ip:$EXIT_PORT"
fi
if [[ "$endpoint" != *:* ]]; then
    endpoint="$endpoint:$EXIT_PORT"
fi
python3 - "$endpoint" <<'PY' || fail "ENDPOINT must be host:port or [v6]:port"
import sys

value = sys.argv[1]
if value.startswith("["):
    close = value.find("]")
    if close < 0 or close + 1 >= len(value) or value[close + 1] != ":":
        sys.exit(1)
    host, port = value[1:close], value[close + 2:]
else:
    host, sep, port = value.rpartition(":")
    if not sep:
        sys.exit(1)
if not host or " " in host or "/" in host or not port.isdigit():
    sys.exit(1)
if not 1 <= int(port) <= 65535:
    sys.exit(1)
PY

client_private="$(wg genkey)"
client_public="$(printf '%s\n' "$client_private" | wg pubkey)"

# Append the peer atomically so an interrupted run never leaves a half block.
tmp="$(mktemp "$CONFIG_DIR/.server.conf.XXXXXX")"
cp "$SERVER_CONF" "$tmp"
{
    printf '\n# %s — %s — added %s\n' "$NAME" "$CLIENT_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "$client_public" "$client_ip"
} >> "$tmp"
mv "$tmp" "$SERVER_CONF"
chmod 600 "$SERVER_CONF"

profile_json="$(PROFILE_ID="$CLIENT_ID" \
    PROFILE_NAME="$NAME" \
    PROFILE_ENDPOINT="$endpoint" \
    PROFILE_SERVER_PUBKEY="$server_public" \
    PROFILE_ALLOWED_IPS="$ALLOWED_CSV" \
    PROFILE_KEEPALIVE="$KEEPALIVE" \
    PROFILE_MTU="$MTU" \
    PROFILE_CLIENT_ADDRESS="$client_ip/32" \
    PROFILE_PRIVATE_KEY="$client_private" \
    python3 - <<'PY'
import json
import os

profile = {
    "id": os.environ["PROFILE_ID"],
    "name": os.environ["PROFILE_NAME"],
    "endpoint": os.environ["PROFILE_ENDPOINT"],
    "serverPubKey": os.environ["PROFILE_SERVER_PUBKEY"],
    "allowedIPs": [p.strip() for p in os.environ["PROFILE_ALLOWED_IPS"].split(",")],
    "persistentKeepalive": int(os.environ["PROFILE_KEEPALIVE"]),
    "mtu": int(os.environ["PROFILE_MTU"]),
    "address": os.environ["PROFILE_CLIENT_ADDRESS"],
}
print(json.dumps(profile, indent=2))
print("---SEPARATOR---")
print(json.dumps(dict(profile, privateKey=os.environ["PROFILE_PRIVATE_KEY"]), indent=2))
PY
)"
public_json="${profile_json%%---SEPARATOR---*}"
import_json="${profile_json#*---SEPARATOR---}"

printf '=== Umbra exit ===\n'
printf 'server public key: %s\n' "$server_public"
printf 'server config:     %s (0600, gitignored)\n' "$SERVER_CONF"
printf 'peer:              %s (%s/32) id=%s\n' "$NAME" "$client_ip" "$CLIENT_ID"
if (( mint_server )); then
    printf 'server keypair:    minted\n'
else
    printf 'server keypair:    reused (FORCE=1 rotates)\n'
fi
printf '\n=== Public profile (no secret; safe to store) ===\n%s\n' "$public_json"
printf '\n=== Import payload (contains the private key; paste into Umbra → Exit → Add exit) ===\n%s\n' "$import_json"
printf '\n=== Client private key (secret; never commit) ===\n%s\n' "$client_private"
printf '\n=== Client WireGuard config (contains the private key) ===\n'

UMBRA_CLIENT_PRIVATE_KEY="$client_private" \
UMBRA_CLIENT_ADDRESS="$client_ip/32" \
UMBRA_MTU="$MTU" \
UMBRA_SERVER_PUBLIC_KEY="$server_public" \
UMBRA_ENDPOINT="$endpoint" \
UMBRA_CLIENT_ALLOWED_IPS="$ALLOWED_CSV" \
UMBRA_PERSISTENT_KEEPALIVE="$KEEPALIVE" \
    python3 "$ROOT/scripts/render.py" "$TEMPLATES/client.conf.template" -

printf '\nThe client private key was not written to disk on this host.\n'
printf 'If the stack is already running, apply the new peer with: make exit-reload\n'
