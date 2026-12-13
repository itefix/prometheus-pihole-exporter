FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /pihole-exporter .

FROM scratch
# Root certificates, for Pi-holes reached over HTTPS
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /pihole-exporter /pihole-exporter
USER 65532:65532
EXPOSE 9617
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s \
    CMD ["/pihole-exporter", "healthcheck"]
ENTRYPOINT ["/pihole-exporter"]
CMD ["serve"]
