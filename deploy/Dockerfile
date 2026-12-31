FROM golang:1.24-alpine AS build
WORKDIR /src
RUN apk add --no-cache git
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.4.0
RUN CGO_ENABLED=0 go build -ldflags "-s -w -X github.com/warm3snow/praesul/pkg/version.Version=${VERSION}" -o /out/praesul ./cmd/praesul \
 && CGO_ENABLED=0 go build -ldflags "-s -w -X github.com/warm3snow/praesul/pkg/version.Version=${VERSION}" -o /out/praesul-preflight ./cmd/praesul-preflight \
 && CGO_ENABLED=0 go build -ldflags "-s -w -X github.com/warm3snow/praesul/pkg/version.Version=${VERSION}" -o /out/praesul-runtime ./cmd/praesul-runtime

FROM alpine:3.20
RUN apk add --no-cache ca-certificates \
 && adduser -D -u 10001 praesul \
 && mkdir -p /data && chown praesul /data
COPY --from=build /out/praesul /out/praesul-preflight /out/praesul-runtime /usr/local/bin/
USER praesul
WORKDIR /data
EXPOSE 8080
ENTRYPOINT ["praesul"]
CMD ["serve", "--listen", ":8080", "--data", "/data/praesul-data.json"]
