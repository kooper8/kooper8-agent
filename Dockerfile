# The oper8 agent:  docker build -t oper8-agent .
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w" -o /out/oper8 ./cmd/agent

# Run: distroless static, non-root, no shell, no package manager.
# Pin by digest in production and verify the signature (see README).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/oper8 /oper8
USER 65532:65532
ENTRYPOINT ["/oper8"]
