# syntax=docker/dockerfile:1
# Agent image for Linux hosts with Docker or Podman (mode linux).
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/stamp/hafleet/internal/version.Version=${VERSION} -X github.com/stamp/hafleet/internal/version.Commit=${COMMIT}" \
      -o /out/hafleet-agent ./cmd/hafleet-agent

FROM anchore/syft:v1.57.2 AS syft

FROM alpine:3.25
RUN apk add --no-cache ca-certificates tzdata \
 && mkdir -p /var/lib/hafleet-agent
COPY --from=build /out/hafleet-agent /usr/local/bin/hafleet-agent
# syft builds the daily host SBOM.
COPY --from=syft /syft /usr/local/bin/syft
ENV HAFLEET_MODE=linux \
    HAFLEET_HOST_ROOT=/host \
    HAFLEET_STATE_DIR=/var/lib/hafleet-agent
VOLUME /var/lib/hafleet-agent
ENTRYPOINT ["/usr/local/bin/hafleet-agent"]
