# Easy Auth

`easy-auth` — микросервис аутентификации и анализа событий безопасности, написанный на Go. Сервис отвечает за регистрацию, вход, refresh-сессии, восстановление пароля, журнал security-событий, детерминированную оценку риска и опциональное AI-объяснение обнаруженных сигналов.

## Возможности

- Регистрация пользователя с хешированием пароля через bcrypt.
- Login с выдачей короткоживущего JWT access token и refresh token.
- Ротация refresh token; в PostgreSQL хранится только hash refresh token.
- Logout, просмотр активных сессий, отзыв отдельной сессии и logout со всех устройств.
- Forgot/reset password flow с одноразовыми reset tokens.
- Audit trail событий безопасности.
- Redis rate limiting для login, операций восстановления пароля и генерации AI security report.
- Просмотр security-событий текущего пользователя.
- Детерминированный `security-summary` с объяснимыми signals и risk score.
- Опциональный AI-report через локальную модель Ollama.
- Полный локальный запуск через Docker Compose.

## Архитектура

```text
Client / External Application
        |
        v
easy-auth HTTP API
        |
        +-- PostgreSQL
        |     users
        |     credentials
        |     sessions
        |     password_reset_tokens
        |     audit_events
        |
        +-- Redis
        |     rate limiting counters, including security-report counters
        |
        +-- Ollama (optional profile)
              explanatory security report generation
```

### Граница ответственности сервиса

`easy-auth` владеет authentication/security-данными:

- email и учетной записью;
- password hash;
- refresh-сессиями и токенами;
- password recovery;
- audit events;
- risk summary и AI security report.

Бизнес-данные внешнего приложения — например nickname, шахматные рейтинги, партии, турниры или подписка — должны храниться в соответствующем доменном сервисе, а связь выполняется через `user_id` из claim `sub` access JWT.

### Роль AI

AI не принимает решения о входе, выдаче токена, отзыве сессий или смене пароля. Сначала обычный Go-код вычисляет детерминированный `SecuritySummary`; только после этого Ollama получает безопасный агрегированный summary и формирует человекочитаемое объяснение и рекомендации.

## Технологии

- Go 1.25
- `net/http`
- PostgreSQL 16
- `pgxpool`
- Redis
- Docker Compose
- bcrypt
- JWT EdDSA / Ed25519 access tokens with JWKS verification
- Ollama + `qwen3:4b` как опциональный локальный AI-provider

## Локальный запуск

### Базовый стек без AI

По умолчанию AI отключен.

```bash
cp .env.example .env
docker compose up -d --build
docker compose ps
curl -i http://localhost:8080/health
```

Базовый стек включает:

```text
postgres
redis
migrate
auth-service
```

`migrate` является одноразовым сервисом: он применяет SQL-миграции перед запуском `auth-service`.

### Стек с локальным AI

В локальном `.env` установите:

```env
AI_ENABLED=true
AI_PROVIDER=ollama
AI_BASE_URL=http://ollama:11434
AI_MODEL=qwen3:4b
AI_TIMEOUT=60s
SECURITY_REPORT_RATE_LIMIT_USER_MAX=5
SECURITY_REPORT_RATE_LIMIT_USER_WINDOW=10m
OLLAMA_PORT=11434
```

Запустите AI-profile и загрузите модель:

```bash
docker compose --profile ai up -d --build
docker compose --profile ai exec ollama ollama pull qwen3:4b
```

Для CPU-запуска локальной модели `AI_TIMEOUT=60s` практичнее базового значения `30s`, особенно на первом запросе после загрузки модели.

### Password reset notifier

По умолчанию reset-link пишется в application logs:

```env
PASSWORD_RESET_NOTIFIER=log
```

Для отправки plain text email включите SMTP:

```env
PASSWORD_RESET_NOTIFIER=smtp
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM=auth@example.com
SMTP_USE_TLS=true
```

`SMTP_HOST` и `SMTP_FROM` обязательны только в режиме `smtp`. Тело письма содержит reset-link и короткое предупреждение, что ссылка истекает.

### Полезные Makefile-команды

```bash
make up             # запустить основной стек
make down           # остановить стек
make ps             # показать состояние контейнеров
make logs           # смотреть все логи
make app-logs       # смотреть логи auth-service
make smoke-test     # проверить /health

make ai-up          # запустить стек с profile ai
make ai-pull        # загрузить модель AI_MODEL в Ollama
make ai-logs        # смотреть логи Ollama
make ai-status      # показать состояние AI-profile

make jwt-keys       # создать локальные Ed25519 PEM keys для access JWT

make docker-build-local  # собрать auth-service image easy-auth:local
make docker-save-local   # сохранить easy-auth:local в easy-auth-local.tar
make docker-load-local   # загрузить easy-auth-local.tar в локальный Docker
make deploy-up-local     # запустить deploy compose из prebuilt local image
make deploy-down-local   # остановить deploy compose
```

## Проверка API

### Healthcheck

```bash
curl -i http://localhost:8080/health
```

### Регистрация

```bash
curl -i -X POST http://localhost:8080/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"player@example.com","password":"password123"}'
```

### Login

```bash
curl -i -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"player@example.com","password":"password123"}'
```

Ответ содержит `access_token` и `refresh_token`. Не публикуйте полученные токены и не добавляйте их в репозиторий.

### Security summary

```bash
curl -i http://localhost:8080/api/v1/auth/security-summary \
  -H "Authorization: Bearer <access_token>"
```

### AI security report

Работает при `AI_ENABLED=true` и запущенном Ollama-profile:

```bash
curl -i -X POST http://localhost:8080/api/v1/auth/security-report \
  -H "Authorization: Bearer <access_token>"
```

## HTTP API

Полный контракт описан в [`docs/openapi.yaml`](docs/openapi.yaml).

### Public endpoints

| Method | Path | Назначение |
|---|---|---|
| GET | `/health` | Проверка работоспособности |
| GET | `/.well-known/jwks.json` | Публичный JWKS для проверки access JWT |
| POST | `/api/v1/auth/register` | Регистрация |
| POST | `/api/v1/auth/login` | Вход |
| POST | `/api/v1/auth/refresh` | Ротация token pair |
| POST | `/api/v1/auth/logout` | Отзыв refresh-сессии |
| POST | `/api/v1/auth/password/forgot` | Запрос восстановления пароля |
| POST | `/api/v1/auth/password/reset` | Установка нового пароля по reset token |

### Bearer-protected endpoints

| Method | Path | Назначение |
|---|---|---|
| GET | `/api/v1/auth/me` | Идентификаторы пользователя и текущей сессии |
| GET | `/api/v1/auth/sessions` | Активные refresh-сессии |
| DELETE | `/api/v1/auth/sessions/{session_id}` | Отзыв одной сессии |
| POST | `/api/v1/auth/logout-all` | Отзыв всех активных сессий |
| GET | `/api/v1/auth/security-events` | История security-событий пользователя |
| GET | `/api/v1/auth/security-summary` | Детерминированная оценка риска |
| POST | `/api/v1/auth/security-report` | AI-объяснение текущего summary |

## Security audit и risk summary

Сервис записывает security-события, среди которых:

```text
user.registered
user.login_success
user.login_failed
refresh_token.rotated
user.logout
user.logout_all
session.revoked_by_user
password.reset_requested
password.reset_completed
```

`GET /api/v1/auth/security-summary` рассчитывает signals в пределах lookback `24h`:

| Signal | Значение |
|---|---|
| `recent_failed_logins` | Несколько неуспешных входов за короткий интервал |
| `successful_login_after_failures` | Успешный вход после серии ошибок |
| `multiple_password_reset_requests` | Несколько запросов восстановления пароля |
| `recent_password_reset_completed` | Недавно завершена смена пароля |
| `recent_logout_all` | Недавно отозваны все сессии |

Score ограничен значением `100`; уровни риска: `low`, `medium`, `high`.

`POST /api/v1/auth/security-report` передает в Ollama только детерминированный summary и возвращает текстовое объяснение. Endpoint защищен per-user Redis rate limiting; лимит проверяется до расчета security summary и до вызова Ollama. В модель не передаются raw IP, user agent, session IDs, email или token material.

## Access JWT и JWKS

Access tokens подписываются алгоритмом EdDSA с ключами Ed25519. `easy-auth` использует private key только внутри auth-service, а внешние сервисы должны проверять access JWT через публичный JWKS:

```text
GET /.well-known/jwks.json
```

JWT header содержит `alg=EdDSA`, `typ=JWT` и настроенный `kid`. Внешний backend должен выбрать публичный ключ по `kid` и проверить подпись, issuer, audience, expiration, `sub` и `sid`.

Для локальной разработки можно оставить `JWT_PRIVATE_KEY_FILE` и `JWT_PUBLIC_KEY_FILE` пустыми. В этом случае auth-service сгенерирует ephemeral Ed25519 key pair при старте; уже выпущенные access tokens станут недействительными после рестарта.

## Persistent local JWT keys

Для интеграции с внешним backend удобнее использовать постоянные локальные Ed25519 keys: JWKS остается стабильным после рестарта auth-service, а уже выпущенные access tokens не инвалидируются из-за смены ключа.

Сгенерируйте PKCS#8 private key и PKIX public key через OpenSSL:

```bash
make jwt-keys
```

Команда создает:

```text
secrets/jwt_private.pem
secrets/jwt_public.pem
```

`secrets/` исключен из Git; приватный ключ не должен попадать в репозиторий. Docker Compose монтирует `./secrets` внутрь auth-service read-only как `/run/secrets/easy-auth`.

Рекомендуемые значения в `.env`:

```env
JWT_PRIVATE_KEY_FILE=/run/secrets/easy-auth/jwt_private.pem
JWT_PUBLIC_KEY_FILE=/run/secrets/easy-auth/jwt_public.pem
JWT_KEY_ID=local-dev-key-1
```

После запуска проверьте JWKS:

```bash
docker compose up -d --build auth-service
curl -s http://localhost:${HTTP_PORT:-8080}/.well-known/jwks.json
```

Поле `keys[0].x` должно оставаться тем же после `docker compose restart auth-service`, если используются persistent keys.

## Deploy from local prebuilt image without registry

Для локального deployment без Docker Hub или GHCR можно собрать `auth-service` image заранее и запустить Compose через `image: easy-auth:local`.

```bash
cp .env.deploy.example .env
make jwt-keys
make docker-build-local
make deploy-up-local
curl -i http://localhost:${HTTP_PORT:-8080}/health
```

`docker-compose.deploy.yml` запускает PostgreSQL, Redis, migration job и `auth-service`. Migrations используют официальный image `migrate/migrate:v4.17.1` и read-only mount `./migrations:/migrations:ro`, поэтому экспортировать нужно только `easy-auth:local`.

Optional export/import flow:

На source machine:

```bash
make docker-build-local
make docker-save-local
```

Передайте на target machine:

```text
easy-auth-local.tar
docker-compose.deploy.yml
.env.deploy.example
Makefile
migrations/
secrets/  # only when reusing an existing local JWT key pair
```

На target machine:

```bash
docker load -i easy-auth-local.tar
cp .env.deploy.example .env
make jwt-keys
docker compose -f docker-compose.deploy.yml --env-file .env up -d
curl -i http://localhost:${HTTP_PORT:-8080}/health
```

Если нужно сохранить стабильный JWKS между машинами, скопируйте существующий `secrets/` вместо генерации новых ключей. Не коммитьте `secrets/` или `easy-auth-local.tar`.

## Интеграция с внешним приложением

Схема подключения шахматного приложения описана в [`docs/INTEGRATION.md`](docs/INTEGRATION.md). Вкратце:

1. Frontend выполняет регистрацию/login через `easy-auth`.
2. Frontend отправляет access JWT в chess backend.
3. Chess backend валидирует JWT и извлекает `sub`.
4. `sub` хранится в шахматной БД как `auth_user_id`.
5. Chess backend хранит только предметные данные игрока.

## Ограничения текущей версии

- При пустых `JWT_PRIVATE_KEY_FILE` и `JWT_PUBLIC_KEY_FILE` локальный стек использует ephemeral Ed25519 key pair; для стабильной интеграции используйте `make jwt-keys`, PEM key files и постоянный `JWT_KEY_ID`.
- Password reset notifier по умолчанию пишет reset-link в application logs; для plain text email можно включить SMTP.
- AI-report носит рекомендательный характер и не является authorization decision.

## Ближайшие улучшения

- Документированная интеграция с шахматным приложением.
- Production-grade email templates, queues and delivery tracking for password reset.
- Refresh token reuse detection.
