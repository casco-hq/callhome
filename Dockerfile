FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/callhome ./cmd/callhome

FROM alpine:3.24
RUN apk add --no-cache ca-certificates libcap \
  && adduser -D -H -u 10001 callhome
COPY --from=builder /out/callhome /usr/local/bin/callhome
RUN setcap cap_net_bind_service=+ep /usr/local/bin/callhome
USER callhome
EXPOSE 53/udp 53/tcp 80 443 8080 8081
ENTRYPOINT ["/usr/local/bin/callhome"]
CMD ["mcp-server"]
