# syntax=docker/dockerfile:1

FROM golang:1.27.1-alpine AS build
WORKDIR /src

# Public defaults; override with --build-arg if your network uses a mirror.
ARG GOPROXY=https://proxy.golang.org,direct
ARG GOSUMDB=sum.golang.org
ENV GOPROXY=${GOPROXY} \
    GOSUMDB=${GOSUMDB} \
    GOTOOLCHAIN=local \
    CGO_ENABLED=0

RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/nodescale-crgen ./cmd/nodescale-crgen

# The tool reads /host/etc/shadow, so it runs as root inside the node debug pod.
FROM scratch
LABEL org.opencontainers.image.title="nodescale-crgen" \
      org.opencontainers.image.description="Generate K8sWorkerProfile and K8sWorkerPool manifests from a running worker node" \
      org.opencontainers.image.source="https://github.com/k8s-nodescale/nodescale-crgen" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/nodescale-crgen /nodescale-crgen
USER 0:0
ENTRYPOINT ["/nodescale-crgen"]
