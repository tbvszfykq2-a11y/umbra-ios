# syntax=docker/dockerfile:1
# Umbra exit: WireGuard server + health endpoint + DoH DNS, all bound to the
# tunnel address. The DoH forwarder is Go because it needs HTTP/2.
FROM golang:1.27-alpine AS doh
WORKDIR /src
COPY doh/go.mod ./
COPY doh/main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /umbra-doh .

FROM alpine:3.22.8

LABEL org.opencontainers.image.title="Umbra WireGuard exit"
LABEL org.opencontainers.image.description="WireGuard exit server with DoH DNS and a tunnel-only health endpoint"
LABEL org.opencontainers.image.version="0.1.0"

RUN apk add --no-cache \
        bash \
        ca-certificates \
        iproute2 \
        iptables \
        ip6tables \
        python3 \
        wireguard-tools

COPY --from=doh /umbra-doh /usr/local/bin/umbra-doh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY health.py /usr/local/bin/health.py
COPY healthcheck.sh /usr/local/bin/healthcheck.sh

RUN chmod 0755 \
        /usr/local/bin/umbra-doh \
        /usr/local/bin/entrypoint.sh \
        /usr/local/bin/health.py \
        /usr/local/bin/healthcheck.sh

EXPOSE 51820/udp 53/udp

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
