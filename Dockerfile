# The kooper8 agent. go.mod replaces the protocol module with ../kooper8-protocol,
# so pass that folder in as the named build context "protocol":
#   docker build --build-context protocol=../kooper8-protocol -t kooper8-agent .
# The build stage runs on the builder's own platform and Go cross-compiles for
# the target, so a multi-arch build needs no QEMU (the final stage has no RUN).
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS build
ARG TARGETOS=linux TARGETARCH
# The agent sits at /src/kooper8-agent so ../kooper8-protocol resolves as on disk.
WORKDIR /src/kooper8-agent
COPY --from=protocol go.mod go.sum ../kooper8-protocol/
COPY go.mod go.sum ./
RUN go mod download
COPY --from=protocol . ../kooper8-protocol/
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOWORK=off go build -trimpath \
    -ldflags="-s -w" -o /out/kooper8 ./cmd/agent

# Run: distroless static, non-root, no shell, no package manager.
# Pin by digest in production and verify the signature (see README).
FROM gcr.io/distroless/static-debian12:nonroot
# Links the ghcr.io package to this repository (access and visibility follow it).
LABEL org.opencontainers.image.source="https://github.com/kooper8/kooper8-agent" \
      org.opencontainers.image.description="kooper8 in-cluster agent" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/kooper8 /kooper8
USER 65532:65532
ENTRYPOINT ["/kooper8"]
