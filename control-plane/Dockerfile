FROM mirror.gcr.io/library/node:22-alpine AS css
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY internal/web/static/input.css ./internal/web/static/input.css
COPY templates ./templates
RUN npm run css

FROM mirror.gcr.io/library/golang:1.26-alpine AS builder
WORKDIR /app
ENV GOTOOLCHAIN=auto
RUN go install github.com/a-h/templ/cmd/templ@v0.3.1118
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=css /app/internal/web/static/app.css ./internal/web/static/app.css
RUN templ generate && CGO_ENABLED=0 GOOS=linux go build -o /out/ghostuser ./cmd/ghostuser

FROM mirror.gcr.io/library/alpine:3.21
RUN apk add --no-cache ca-certificates wget \
  && addgroup -g 10001 -S ghostuser \
  && adduser -u 10001 -S -G ghostuser ghostuser \
  && mkdir -p /data/artifacts \
  && chown -R 10001:10001 /data/artifacts \
  && chmod 750 /data/artifacts
COPY --from=builder /out/ghostuser /usr/local/bin/ghostuser
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["/usr/local/bin/ghostuser", "serve"]
