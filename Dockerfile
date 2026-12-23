# syntax=docker/dockerfile:1.7

# Build stage runs on the native platform and cross-compiles, so multi-arch builds stay fast.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/ ./cmd/gateway ./cmd/mockupstream ./cmd/demoidp

# Runtime base: static binaries on distroless, no shell, non-root user.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS runtime
# Numeric so Kubernetes can verify runAsNonRoot (distroless "nonroot" is 65532).
USER 65532:65532

# Fake services and a token issuer that signs for anyone. Only for the demo:
#   docker build --target demo -t go-api-gateway-demo .
FROM runtime AS demo
COPY --from=build /out/mockupstream /mockupstream
COPY --from=build /out/demoidp /demoidp

# The image to ship, and the default target. It holds no configuration on purpose:
# without a mounted /etc/gateway/gateway.yaml it refuses to start.
FROM runtime AS gateway
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="go-api-gateway" \
      org.opencontainers.image.description="API gateway in Go: routing, auth, distributed rate limiting, circuit breaking" \
      org.opencontainers.image.source="https://github.com/TheOnemoxh/go-api-gateway" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"
COPY --from=build /out/gateway /gateway
EXPOSE 8080 9090
# Change the URL if server.admin_listen uses another port. Kubernetes ignores this and
# uses its own probes.
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --start-interval=1s \
    CMD ["/gateway", "-healthcheck", "http://127.0.0.1:9090/readyz"]
ENTRYPOINT ["/gateway"]
CMD ["-config", "/etc/gateway/gateway.yaml"]
