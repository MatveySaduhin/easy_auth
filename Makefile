APP_NAME := easy_auth
COMPOSE := docker compose

ifneq (,$(wildcard .env))
	include .env
	export
endif

.PHONY: run health test fmt vet tidy build clean jwt-keys
.PHONY: up down compose-build logs app-logs ps smoke-test
.PHONY: db-up db-down db-reset db-logs db-shell migrate-up migrate-version
.PHONY: redis-up redis-down redis-logs redis-shell redis-ping infra-up infra-down
.PHONY: ai-up ai-pull ai-logs ai-status
.PHONY: docker-build-local docker-save-local docker-load-local deploy-up-local deploy-down-local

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

jwt-keys:
	@command -v openssl >/dev/null 2>&1 || (echo "openssl is required to generate Ed25519 JWT keys" >&2; exit 1)
	@mkdir -p secrets
	@if [ -f secrets/jwt_private.pem ] || [ -f secrets/jwt_public.pem ]; then \
		if [ -f secrets/jwt_private.pem ] && [ -f secrets/jwt_public.pem ]; then \
			echo "JWT key files already exist; leaving them unchanged."; \
		else \
			echo "Only one JWT key file exists in secrets/. Remove it or restore the missing pair before regenerating." >&2; \
			exit 1; \
		fi; \
	else \
		openssl genpkey -algorithm Ed25519 -out secrets/jwt_private.pem; \
		openssl pkey -in secrets/jwt_private.pem -pubout -out secrets/jwt_public.pem; \
		chmod 644 secrets/jwt_private.pem; \
		chmod 644 secrets/jwt_public.pem; \
		echo "Generated Ed25519 JWT keys in secrets/."; \
	fi

clean:
	rm -rf bin

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

compose-build:
	$(COMPOSE) build auth-service

docker-build-local:
	docker build -f docker/app/Dockerfile -t easy-auth:local .

docker-save-local:
	docker save easy-auth:local -o easy-auth-local.tar

docker-load-local:
	docker load -i easy-auth-local.tar

deploy-up-local:
	docker compose -f docker-compose.deploy.yml --env-file .env up -d

deploy-down-local:
	docker compose -f docker-compose.deploy.yml --env-file .env down

logs:
	$(COMPOSE) logs -f

app-logs:
	$(COMPOSE) logs -f auth-service

ps:
	$(COMPOSE) ps

smoke-test:
	curl -i http://localhost:$${HTTP_PORT:-8080}/health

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

redis-up:
	$(COMPOSE) up -d redis

redis-down:
	$(COMPOSE) stop redis

redis-logs:
	$(COMPOSE) logs -f redis

redis-shell:
	$(COMPOSE) exec redis redis-cli

redis-ping:
	$(COMPOSE) exec redis redis-cli ping

infra-up:
	$(COMPOSE) up -d postgres redis

infra-down:
	$(COMPOSE) down

ai-up:
	docker compose --profile ai up -d --build

ai-pull:
	docker compose --profile ai exec ollama ollama pull $${AI_MODEL:-qwen3:4b}

ai-logs:
	docker compose --profile ai logs -f ollama

ai-status:
	docker compose --profile ai ps
