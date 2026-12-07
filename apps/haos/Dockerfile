# syntax=docker/dockerfile:1
# Home Assistant app image (mode haos). Built from the repository root:
#   docker build -f apps/haos/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/stamp/hafleet/internal/version.Version=${VERSION} -X github.com/stamp/hafleet/internal/version.Commit=${COMMIT}" \
      -o /out/hafleet-agent ./cmd/hafleet-agent

FROM alpine:3.25
ARG VERSION=dev BUILD_ARCH
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /out/hafleet-agent /usr/local/bin/hafleet-agent
LABEL io.hass.type="addon" \
      io.hass.version="${VERSION}" \
      io.hass.arch="${BUILD_ARCH}" \
      io.hass.name="hafleet agent" \
      io.hass.url="https://github.com/stamp/hafleet"
ENV HAFLEET_MODE=haos
ENTRYPOINT ["/usr/local/bin/hafleet-agent", "-mode", "haos"]
