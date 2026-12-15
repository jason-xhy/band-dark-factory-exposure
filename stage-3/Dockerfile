FROM golang:1.24-alpine AS builder

ENV CGO_ENABLED=0 GOOS=linux
RUN go build net/http net/http/httptest testing

WORKDIR /src
COPY go.mod ./
COPY *.go dashboard.html ./

RUN go build -ldflags="-s -w" -o /out/exposure .

FROM alpine:3.21

WORKDIR /app
RUN mkdir -p /app/data
COPY --from=builder /out/exposure /app/exposure

ENV PORT=8080
ENV DATA_DIR=/app/data
ENV GOGC=200
ENV GOMEMLIMIT=2500MiB

EXPOSE 8080

ENTRYPOINT ["/app/exposure"]
