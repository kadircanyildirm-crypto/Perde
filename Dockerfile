# VeriKalkanı proxy — çok aşamalı (multi-stage) container imajı.
# Sidecar dağıtımı için: uygulama sunucusunun yanında bu imaj çalışır.
#
# L10 notu: tekrarüretilebilirlik / tedarik-zinciri için base imajları üretimde
# sha256 digest ile pinleyin (ör. golang:1.26@sha256:...); tag'ler değişebilir.

# 1) Derleme aşaması
FROM golang:1.26 AS build
WORKDIR /src
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/verikalkani ./cmd/proxy

# 2) Çalışma aşaması — minimal, kök-olmayan (nonroot), statik binary
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/verikalkani /verikalkani
# PostgreSQL modu :6432, MySQL modu :6433; metrik paneli VK_METRICS ile (ör. :9091)
EXPOSE 6432 6433 9091
# L10: sağlık kontrolü — binary'nin kendi 'healthcheck' alt-komutu /healthz'i yoklar
# (distroless'ta kabuk yok). VK_METRICS tanımlı değilse sağlıklı sayılır.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/verikalkani", "healthcheck"]
ENTRYPOINT ["/verikalkani"]
