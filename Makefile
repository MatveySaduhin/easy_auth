APP_NAME := easy_auth
COMPOSE := docker compose

ifneq (,$(wildcard .env))
	include .env
	export
endif

.PHONY: run health test fmt vet tidy build clean
.PHONY: db-up db-down db-reset db-logs db-shell migrate-up migrate-version

run:
	go run ./cmd/auth-service

health:
	curl -i http://localhost:$${HTTP_PORT:-8080}/health

test:
	go test ./...

fmt:
	gofmt -w .

vet:
	go vet ./...

tidy:
	go mod tidy

build:
	mkdir -p bin
	go build -o bin/$(APP_NAME) ./cmd/auth-service

clean:
	rm -rf bin

db-up:
	$(COMPOSE) up -d postgres

db-down:
	$(COMPOSE) down

db-reset:
	$(COMPOSE) down -v

db-logs:
	$(COMPOSE) logs -f postgres

db-shell:
	$(COMPOSE) exec postgres psql -U $${POSTGRES_USER:-auth_user} -d $${POSTGRES_DB:-auth_db}

migrate-up:
	$(COMPOSE) run --rm --build migrate

migrate-version:
	$(COMPOSE) run --rm --build migrate \
		-path=/migrations \
		-database="postgres://$${POSTGRES_USER:-auth_user}:$${POSTGRES_PASSWORD:-auth_password}@postgres:5432/$${POSTGRES_DB:-auth_db}?sslmode=disable" \
		version
