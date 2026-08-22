# Build.
#
# CGO is off throughout: the SQLite driver is pure Go, which is what keeps the result a
# single static binary with nothing to link against at runtime. See ADR 0003.
FROM golang:1.27-alpine AS build

WORKDIR /src

# Dependencies first, so an unchanged go.sum keeps the layer cached.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build \
        -trimpath \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/falh-server \
        ./cmd/falh-server

# Run.
#
# distroless static: no shell, no package manager, nothing to pivot to. There is no
# runtime dependency to justify anything larger.
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/falh-server /usr/local/bin/falh-server

# The database lives here. Mount a volume, or the vault is lost on the next deployment.
VOLUME ["/data"]
ENV FALH_DATA_DIR=/data

# Plain HTTP on the loopback-style default; TLS is terminated by the reverse proxy in
# front. See docs/en/operations/deployment.md.
EXPOSE 8080

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/falh-server"]
CMD ["serve"]
