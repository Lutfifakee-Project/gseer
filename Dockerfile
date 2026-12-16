# GSEER — internet-asset search engine.
# Ported from the upstream repository and adapted for the v0.4.0
# pack-based architecture (owner decision D4: Docker capability retained).
#
# Multi-stage build: compile with the Go toolchain, ship on a minimal
# alpine runtime.  Non-root, no build tools in the final image.  v0.4.0 is
# a single-binary, SQLite-embedded product: all state lives under GSEER_HOME
# (config.toml, data/gseer.db, packs), which is mounted as a volume.  There
# is no external PostgreSQL service to compose.
#
# Build:
#   docker build --build-arg VERSION=0.4.0 --build-arg COMMIT=$(git rev-parse --short HEAD) -t gseer:local .
#
# The updater (`gseer update`) works normally inside the container as long
# as GSEER_HOME is writable; container deployments upgrade by pulling or
# rebuilding a new image — the binary itself is root-owned and read-only for
# the runtime user by design.

# --- build stage -----------------------------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src

# Cache the module graph first.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=0.4.0
ARG COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/Lutfifakee-Project/gseer/internal/version.Commit=${COMMIT}" \
      -o /out/gseer ./cmd/gseer

# --- runtime stage ---------------------------------------------------------
FROM alpine:3.20

# ca-certificates for HTTPS pack sources and update manifest fetches.
RUN apk add --no-cache ca-certificates \
 && adduser -D -H -u 10001 gseer

COPY --from=build /out/gseer /usr/local/bin/gseer

# All mutable state under one volume; owned by the non-root runtime user.
ENV GSEER_HOME=/data
RUN mkdir -p /data && chown gseer:gseer /data
VOLUME /data

USER gseer
ENTRYPOINT ["/usr/local/bin/gseer"]
