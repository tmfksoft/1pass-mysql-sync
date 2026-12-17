FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
# Unit tests only; the integration test skips without TEST_MYSQL_HOST.
RUN go test ./...
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/1pass-mysql-sync .

# distroless/static ships CA certificates (needed for the 1Password API) and
# runs as a non-root user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/1pass-mysql-sync /1pass-mysql-sync
ENTRYPOINT ["/1pass-mysql-sync"]
