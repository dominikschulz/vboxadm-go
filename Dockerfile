# Build stage
FROM golang:1.27-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Build static Go binaries into /out
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/vboxadm ./cmd/vboxadm && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/vboxadm-cli ./cmd/cli && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/vboxadm-vacation ./cmd/vacation && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/vboxadm-cleanup ./cmd/cleanup && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/vboxadm-autodiscovery ./cmd/autodiscovery

# Final stage
FROM alpine:3.25

# Add ca-certificates for outbound HTTPS (e.g. ACME TLS) and create non-root user
RUN apk --no-cache add ca-certificates && \
    addgroup -S vboxadm && \
    adduser -S -D -H -G vboxadm vboxadm && \
    mkdir -p /etc/vboxadm /var/lib/vboxadm /usr/share/vboxadm && \
    chown root:vboxadm /etc/vboxadm && \
    chmod 0750 /etc/vboxadm && \
    chown vboxadm:vboxadm /var/lib/vboxadm && \
    chmod 0750 /var/lib/vboxadm

# Install binaries into /usr/bin to align with .deb packages, systemd units, and Postfix master.cf
COPY --from=builder /out/vboxadm /usr/bin/vboxadm
COPY --from=builder /out/vboxadm-cli /usr/bin/vboxadm-cli
COPY --from=builder /out/vboxadm-vacation /usr/bin/vboxadm-vacation
COPY --from=builder /out/vboxadm-cleanup /usr/bin/vboxadm-cleanup
COPY --from=builder /out/vboxadm-autodiscovery /usr/bin/vboxadm-autodiscovery

# Copy runtime assets (templates, static files, and SQL migrations)
COPY web /usr/share/vboxadm/web
COPY sql /usr/share/vboxadm/sql

WORKDIR /usr/share/vboxadm
USER vboxadm

EXPOSE 8080
CMD ["/usr/bin/vboxadm"]
