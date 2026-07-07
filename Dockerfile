# VeriKalkanı proxy — çok aşamalı (multi-stage) container imajı.
# Sidecar dağıtımı için: uygulama sunucusunun yanında bu imaj çalışır.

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
# PostgreSQL modu :6432, MySQL modu :6433, metrik paneli VK_METRICS ile
EXPOSE 6432 6433
ENTRYPOINT ["/verikalkani"]
