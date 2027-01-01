FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=1.2.0-dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/seigo ./cmd/seigo \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/seigo-inspect ./cmd/seigo-inspect

FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates wget \
 && adduser -D -u 10001 seigo \
 && mkdir -p /var/lib/seigo /var/lib/seigo-checkpoint \
 && chown -R seigo:seigo /var/lib/seigo /var/lib/seigo-checkpoint

COPY --from=builder /out/seigo /usr/local/bin/seigo
COPY --from=builder /out/seigo-inspect /usr/local/bin/seigo-inspect

USER seigo
WORKDIR /var/lib/seigo
EXPOSE 7700 7701

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:7700/healthz >/dev/null 2>&1 || wget -qO- --no-check-certificate https://127.0.0.1:7700/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/seigo"]
# This refuses to start as it is: a container is reached from outside, so say how
# the tokens are protected on the way. Append --tls-cert and --tls-key, or
# --trust-upstream-tls (see docker-compose.yml).
CMD ["serve", "--listen", "0.0.0.0:7700", "--state", "/var/lib/seigo"]
