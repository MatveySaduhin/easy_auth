APP_NAME := easy_auth
POSTGRES_CONTAINER := auth-postgres

ifneq (,$(wildcard .env))
	include .env
	export
endif

.PHONY: run db-up db-down db-start db-stop db-logs db-shell db-reset health test fmt vet tidy build clean

run:
	go run ./cmd/auth-service

db-up:
	docker run --name $(POSTGRES_CONTAINER) \
		-e POSTGRES_USER=$(POSTGRES_USER) \
		-e POSTGRES_PASSWORD=$(POSTGRES_PASSWORD) \
		-e POSTGRES_DB=$(POSTGRES_DB) \
		-p $(POSTGRES_PORT):5432 \
		-v auth-postgres-data:/var/lib/postgresql/data \
		-d postgres:16-alpine

db-start:
	docker start $(POSTGRES_CONTAINER)

db-stop:
	docker stop $(POSTGRES_CONTAINER)

db-down:
	docker rm -f $(POSTGRES_CONTAINER)

db-reset:
	docker rm -f $(POSTGRES_CONTAINER)
	docker volume rm -f auth-postgres-data

db-logs:
	docker logs -f $(POSTGRES_CONTAINER)

db-shell:
	docker exec -it $(POSTGRES_CONTAINER) psql -U $(POSTGRES_USER) -d $(POSTGRES_DB)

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
