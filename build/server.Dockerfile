# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/stamp/hafleet/internal/version.Version=${VERSION} -X github.com/stamp/hafleet/internal/version.Commit=${COMMIT}" \
      -o /out/hafleet-server ./cmd/hafleet-server \
 && mkdir -p /out/data

FROM anchore/syft:v1.57.2 AS syft

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hafleet-server /usr/local/bin/hafleet-server
# syft scans container images straight from their registries.
COPY --from=syft /syft /usr/local/bin/syft
# Owned by the nonroot user so a fresh named volume is writable.
COPY --from=build --chown=65532:65532 /out/data /data
ENV HAFLEET_DATABASE_PATH=/data/hafleet.db
VOLUME /data
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hafleet-server"]
CMD ["serve"]
