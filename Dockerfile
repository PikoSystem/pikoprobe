# Builds both binaries. Pick one with --target controller or --target agent.
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/pikoprobe-controller ./cmd/controller \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/pikoprobe-agent ./cmd/agent \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot AS agent
COPY --from=build /out/pikoprobe-agent /usr/local/bin/pikoprobe-agent
COPY --from=build --chown=65532:65532 /out/data /var/lib/pikoprobe-agent
ENTRYPOINT ["/usr/local/bin/pikoprobe-agent"]

FROM gcr.io/distroless/static-debian12:nonroot AS controller
COPY --from=build /out/pikoprobe-controller /usr/local/bin/pikoprobe-controller
# A new named volume copies this directory, so the key can be written as nonroot.
COPY --from=build --chown=65532:65532 /out/data /var/lib/pikoprobe
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pikoprobe-controller"]
