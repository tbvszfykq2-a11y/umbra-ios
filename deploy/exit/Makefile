SHELL := /bin/bash
COMPOSE ?= docker compose
EXIT_IMAGE ?= umbra-exit-wireguard:0.1.0

NAME ?= iPhone
ENDPOINT ?=
EXIT_PORT ?= 51820
ALLOWED_IPS ?= 0.0.0.0/0,::/0
KEEPALIVE ?= 25
MTU ?= 1280
WG_SUBNET ?= 10.66.66.0/24
FORCE ?= 0

export NAME ENDPOINT EXIT_PORT ALLOWED_IPS KEEPALIVE MTU WG_SUBNET FORCE
export EXIT_IMAGE

.PHONY: help exit-key exit-config exit-up exit-down exit-ps exit-logs exit-health exit-reload exit-pubkey

help:
	@printf '%s\n' \
		'Umbra WireGuard exit' \
		'' \
		'  make exit-key [ENDPOINT=host:port] [NAME=label]  mint server key (first run) + client profile' \
		'  make exit-config                                  validate docker compose config' \
		'  make exit-up                                      build and start the stack' \
		'  make exit-ps                                      show container state/health' \
		'  make exit-health                                  query /healthz from inside the container' \
		'  make exit-logs                                    follow container logs' \
		'  make exit-reload                                  apply a newly added peer without downtime' \
		'  make exit-pubkey                                  print the server public key' \
		'  make exit-down                                    stop and remove the stack' \
		'' \
		'Client key material is printed, never written. Server config goes to config/server.conf (gitignored).'

exit-key:
	@./scripts/exit-key.sh

exit-config:
	@$(COMPOSE) config >/dev/null
	@printf '%s\n' 'docker compose config: OK'

exit-up:
	@test -f config/server.conf || { printf '%s\n' 'missing config/server.conf; run: make exit-key ENDPOINT=host:port' >&2; exit 1; }
	@$(COMPOSE) up -d --build
	@$(COMPOSE) ps

exit-down:
	@$(COMPOSE) down

exit-ps:
	@$(COMPOSE) ps

exit-logs:
	@$(COMPOSE) logs --tail=100 -f wireguard

exit-health:
	@$(COMPOSE) exec -T wireguard /usr/local/bin/healthcheck.sh
	@$(COMPOSE) exec -T wireguard sh -c 'wget -qO- "$$(cat /run/umbra/health.url)"' && printf '\n'

exit-reload:
	@$(COMPOSE) exec -T wireguard bash -c 'wg syncconf wg0 <(wg-quick strip /config/wg0.conf)'

exit-pubkey:
	@test -f config/server.pub || { printf '%s\n' 'no config/server.pub; run: make exit-key' >&2; exit 1; }
	@cat config/server.pub
