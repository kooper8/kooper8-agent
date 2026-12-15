# The oper8 agent. go.mod replaces the protocol module with ../oper8-protocol,
# so pass that folder in as the named build context "protocol":
#   docker build --build-context protocol=../oper8-protocol -t oper8-agent .
# The build stage runs on the builder's own platform and Go cross-compiles for
# the target, so a multi-arch build needs no QEMU (the final stage has no RUN).
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS build
ARG TARGETOS=linux TARGETARCH
# The agent sits at /src/oper8-agent so ../oper8-protocol resolves as on disk.
WORKDIR /src/oper8-agent
COPY --from=protocol go.mod go.sum ../oper8-protocol/
COPY go.mod go.sum ./
RUN go mod download
COPY --from=protocol . ../oper8-protocol/
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOWORK=off go build -trimpath \
    -ldflags="-s -w" -o /out/oper8 ./cmd/agent

# Run: distroless static, non-root, no shell, no package manager.
# Pin by digest in production and verify the signature (see README).
FROM gcr.io/distroless/static-debian12:nonroot
# Links the ghcr.io package to this repository (access and visibility follow it).
LABEL org.opencontainers.image.source="https://github.com/oper8-live/oper8-agent" \
      org.opencontainers.image.description="oper8 in-cluster agent" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/oper8 /oper8
USER 65532:65532
ENTRYPOINT ["/oper8"]
