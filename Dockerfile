FROM golang:1.27 AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags "-s -w -X main.version=${VERSION}" -o /kubepicket ./cmd/kubepicket

# No shell, no package manager, not root: the image is only the binary.
FROM gcr.io/distroless/static:nonroot
COPY --from=build /kubepicket /kubepicket
ENTRYPOINT ["/kubepicket"]
CMD ["scan", "--pod"]
