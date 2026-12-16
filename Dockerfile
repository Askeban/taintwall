# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY src/go.mod src/go.sum ./
RUN go mod download

COPY src/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/taintwall ./cmd/taintwall

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/taintwall /taintwall
COPY src/taintwall.example.yaml /etc/taintwall/taintwall.yaml

EXPOSE 8080 8081
ENTRYPOINT ["/taintwall"]
CMD ["observe", "--listen", "0.0.0.0:8080", "--api-listen", "0.0.0.0:8081", "--db", "/tmp/taintwall.db"]
