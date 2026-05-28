FROM golang:1.25-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/auth-service ./cmd/auth-service

FROM alpine:3.22

RUN apk add --no-cache ca-certificates wget \
	&& addgroup -S app \
	&& adduser -S -G app app

COPY --from=build /out/auth-service /usr/local/bin/auth-service

USER app

ENTRYPOINT ["/usr/local/bin/auth-service"]
