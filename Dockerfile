# The build stage runs on the builder's own platform and cross-compiles, so a multi-platform build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags "-s -w -X main.version=${VERSION}" -o /kubepicket ./cmd/kubepicket

# No shell, no package manager, not root: the image is only the binary.
FROM gcr.io/distroless/static:nonroot
COPY --from=build /kubepicket /kubepicket
ENTRYPOINT ["/kubepicket"]
CMD ["scan", "--pod"]
