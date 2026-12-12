FROM golang:1.25-alpine AS builder

RUN apk add --no-cache gcc musl-dev sqlite-dev git

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=1 CGO_CFLAGS="-D_LARGEFILE64_SOURCE" GOOS=linux go build -o veritysec ./cmd/server
# Sandbox broker (docs/security/docker-control-plane.md): the only binary that needs docker.sock when
# sandbox.broker.enabled is set. Also used by the app as the helper that talks to the broker.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o docker-broker ./cmd/docker-broker

# --- Runtime ---
FROM alpine:3.20

RUN apk add --no-cache ca-certificates sqlite-libs tzdata docker-cli ripgrep

WORKDIR /app
COPY --from=builder /app/veritysec .
COPY --from=builder /app/docker-broker /usr/local/bin/docker-broker
COPY --from=builder /app/config.example.yaml ./config.yaml
COPY --from=builder /app/web ./web
COPY --from=builder /app/tools ./tools
COPY --from=builder /app/roles ./roles
COPY --from=builder /app/skills ./skills
COPY --from=builder /app/agents ./agents

# The app user must have the SAME uid/gid as the host user that owns the
# bind-mounted dirs (data/, log/, ...), so those can be 0750/0700 instead of
# world-writable. Override: docker build --build-arg APP_UID=$(id -u) --build-arg APP_GID=$(id -g)
# DOCKER_GID should equal the gid of /var/run/docker.sock on the host
# (stat -c %g /var/run/docker.sock); scripts/run-container.sh also passes --group-add.
ARG APP_UID=1000
ARG APP_GID=1000
ARG DOCKER_GID=144
RUN addgroup -S -g ${APP_GID} app && adduser -S -u ${APP_UID} -G app -h /app -s /sbin/nologin app \
 && (addgroup -g ${DOCKER_GID} docker 2>/dev/null || true) \
 && addgroup app docker \
 && mkdir -p /app/data /app/data/evidence /app/log /app/chat_uploads /app/tmp/reduction /app/tmp/workspace /app/tmp/c2 \
 && chown -R app:app /app/data /app/log /app/chat_uploads /app/tmp

ENV GIN_MODE=release \
    TLS_ENABLED=false \
    HOST=0.0.0.0 \
    PORT=8765

USER app
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8765/api/health || exit 1

CMD ["./veritysec", "--http"]
