# syntax=docker/dockerfile:1.7

# Build stage runs on the native platform and cross-compiles, so multi-arch builds stay fast.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/ ./cmd/gateway ./cmd/mockupstream

# Runtime: static binary on distroless, no shell, non-root user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gateway /gateway
# The demo's fake services run from the same image: --entrypoint /mockupstream
COPY --from=build /out/mockupstream /mockupstream
COPY configs/gateway.yaml /etc/gateway/gateway.yaml
USER nonroot:nonroot
EXPOSE 8080 9090
ENTRYPOINT ["/gateway"]
CMD ["-config", "/etc/gateway/gateway.yaml"]
