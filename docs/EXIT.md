# Remote exit

Umbra has two mutually exclusive modes:

| Mode | What leaves the device | What the network sees |
|---|---|---|
| `localOnly` | Only traffic the policy allows, via the in-process userspace stack | Your carrier IP, DNS resolved in-process |
| `remoteExit` | Every packet the tunnel claims, encapsulated in WireGuard to one exit | The exit's IP, DNS resolved by the exit over DoH |

Switching is a state transition inside the running packet tunnel. It is not a
reinstall, and there is no window in which packets take neither path: the
provider drops everything from the first line of `applyExit` until the new
transport is installed. Exactly one mode is active.

## Layout

```
deploy/exit/
  docker-compose.yml        WireGuard + DoH DNS + health, no secrets in the file
  Dockerfile                Alpine + wireguard-tools; DoH forwarder built from Go
  doh/main.go               HTTP/2 DoH forwarder bound to the tunnel address
  entrypoint.sh             wg-quick up, NAT, DNS, health; fail closed
  health.py                 /healthz on the tunnel address only
  scripts/exit-key.sh       server keypair (first run) + client profile
  templates/                server.conf and client.conf templates
  config/                   generated, gitignored, contains the server private key
```

The server's private key lives only in `config/server.conf` (0600, gitignored).
The client profile JSON contains public data; the import payload additionally
contains the client private key and is printed to the terminal only.

## Bring up an exit

```sh
cd deploy/exit
make exit-key ENDPOINT=vpn.example.com:51820 NAME=iPhone
make exit-up
make exit-health
```

`make exit-key` prints three things:

1. **Public profile** — no secret; this is what a QR code would carry.
2. **Import payload** — the same JSON plus `privateKey`. Paste this into
   **Umbra → Exit → Add exit**. The key is stored in the keychain; it is never
   written to the App Group document.
3. A ready-to-use `wg.conf` for a non-Umbra client, and the bare private key.

If UDP 51820 is already taken on the host (for example by an existing
`wg0`), publish the exit on another port:

```sh
EXIT_PORT=51821 make exit-up
# and mint the profile with the port the phone will dial:
EXIT_PORT=51821 make exit-key ENDPOINT=vpn.example.com:51821
```

The `EXIT_PORT` variable only changes the host-side publish; the container
still listens on 51820 internally.

## How the client side works

`UmbraTunnel/WireGuardExit.swift` embeds `wireguard-go` through a gomobile
framework (`WireGuardGo/Makefile`). The Go side implements:

- a fake `tun.Device` whose `Read` is fed by the packet tunnel's read loop and
  whose `Write` hands decrypted packets back to `writePackets`;
- a custom `conn.Bind` over a real UDP socket;
- `device.NewDevice(tun, bind, logger)` — Noise IK, replay protection and
  rekeying are wireguard-go's, not reimplemented here.

The WireGuard private key is a keychain item keyed by profile UUID. It is
separate from the Secure Enclave root key used for at-rest sealing.

## Fail behavior

- **No handshake within 3 probe intervals (45 s):** the exit is marked `down`
  and every outbound packet is dropped. The tunnel stays up, so the system does
  not fall back to the carrier path.
- **Handshake older than 180 s:** treated as down for the same reason.
- **No exit selected while mode is `remoteExit`:** settings still claim the
  default route; the provider has no transport, so everything is dropped.
- **Switch failure:** the old transport is already gone and the new one is not
  installed; the provider keeps dropping until one starts.
- **wireguard-go rejects a packet** (MTU, malformed): `write` returns false and
  the packet is dropped. Nothing is emitted in plaintext.

## Verification performed

Server, on this host, with a real kernel WireGuard client:

```
handshake: latest 5 seconds ago
ping 10.66.66.1: 2/2 packets, 0% loss
GET http://10.66.66.1:8080/healthz -> {"status":"ok"}
DNS to 10.66.66.1:53 -> rcode 0, 2 answers (forwarded over DoH)
full-tunnel egress -> exit's public IP, same as the host's
```

The gomobile shim was tested against that same server:

```
go test ./mobile -run TestLiveExitICMP -v
ICMP reply through the tunnel; status {"handshakeAge":0,"rxBytes":172,...}
```

`TestTwoDevicesExchangePackets` covers the same code path without a server: two
real wireguard-go devices, two fake TUNs, one handshake, one IP packet.

## Limits

- **One client address per exit.** The app configures `10.66.66.2/32` for the
  tunnel; `make exit-key` assigns that address to the first client. A second
  device on the same exit gets `.3` and will be dropped by the server's
  cryptokey routing until the app carries a per-profile address. Treat one
  device per exit for now.
- **No IPv6 exit.** The client claims `::/0` so IPv6 cannot leak, but the
  example server has no IPv6 address; IPv6 is blackholed and apps fall back to
  IPv4 (Happy Eyeballs).
- **No QR import yet.** Paste is the supported path; the public profile is
  already separated so a QR encoder can be added without touching the secret.
- **Host port published on all interfaces.** Put the exit behind a firewall
  that allows only UDP 51820 (or your chosen port). The health endpoint is
  bound to the tunnel address and is not exposed on the host.
