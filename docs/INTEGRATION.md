# Интеграция Easy Auth с шахматным приложением

## Цель

Цель интеграции — использовать `easy-auth` как выделенный сервис аутентификации и анализа security-событий, а шахматному приложению оставить только предметные данные: профиль игрока, рейтинги, партии, турниры и пользовательские настройки.

```text
Frontend
   |                    |
   | auth requests      | game requests + Bearer access token
   v                    v
easy-auth          chess backend
   |                    |
PostgreSQL/Redis    chess database
   |
Ollama (optional)
```

## Граница ответственности сервисов

| Данные или функция | Владелец |
|---|---|
| Email пользователя | `easy-auth` |
| Password hash | `easy-auth` |
| Login / refresh / logout | `easy-auth` |
| Refresh sessions | `easy-auth` |
| Password recovery | `easy-auth` |
| Audit events, risk summary, AI-report | `easy-auth` |
| Никнейм / display name | Chess application |
| Аватар | Chess application |
| Рейтинги bullet / blitz / rapid / classical | Chess application |
| Игры, ходы, история матчей | Chess application |
| Турниры, друзья, игровые настройки | Chess application |
| Premium subscription | Chess application, если это часть игрового домена |

Шахматный backend не должен после миграции хранить пароль пользователя, выпускать собственные auth tokens или управлять refresh-сессиями.

## Общий идентификатор пользователя

Связующим идентификатором является UUID пользователя из `easy-auth`.

После login access JWT содержит claim:

```json
{
  "sub": "<easy-auth-user-id>",
  "sid": "<auth-session-id>",
  "iss": "easy-auth",
  "aud": ["easy-auth-api"]
}
```

Шахматный backend после проверки JWT использует `sub` как `auth_user_id`. Это значение следует хранить в таблице игрового профиля.

Пример целевой таблицы:

```sql
CREATE TABLE chess_profiles (
    id UUID PRIMARY KEY,
    auth_user_id UUID NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE,
    rapid_rating INTEGER NOT NULL DEFAULT 1200,
    blitz_rating INTEGER NOT NULL DEFAULT 1200,
    bullet_rating INTEGER NOT NULL DEFAULT 1200,
    classical_rating INTEGER NOT NULL DEFAULT 1200,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

Между базами отдельных микросервисов не создается SQL foreign key. Связь поддерживается через проверенный идентификатор из JWT.

## Базовый authentication flow

### Регистрация

```text
Frontend
  → POST /api/v1/auth/register в easy-auth
  → получает user_id
  → создает chess profile с auth_user_id = user_id
```

В MVP профиль можно создавать либо сразу после регистрации, либо лениво при первом защищенном запросе к chess backend.

### Вход

```text
1. Frontend отправляет email/password в easy-auth /login.
2. easy-auth возвращает access_token и refresh_token.
3. Frontend отправляет access_token в chess backend:
   Authorization: Bearer <access_token>
4. Chess backend валидирует JWT.
5. Chess backend извлекает sub и загружает chess profile по auth_user_id.
```

### Обновление access token

```text
Frontend
  → POST /api/v1/auth/refresh с refresh_token
  → получает новый access_token и новый refresh_token
  → заменяет предыдущую token pair
```

Refresh token ротируется: старый refresh token после успешного refresh больше не должен использоваться.

### Logout

```text
Frontend
  → POST /api/v1/auth/logout с refresh_token
  → easy-auth отзывает refresh-сессию
```

Короткоживущий access JWT может оставаться валидным до истечения `exp`.

## Проверка JWT в chess backend

### EdDSA / JWKS

`easy-auth` подписывает access JWT алгоритмом EdDSA с ключами Ed25519. Chess backend больше не должен получать `JWT_SECRET`; он должен получать и кешировать публичные ключи из JWKS endpoint:

```text
GET /.well-known/jwks.json
```

Chess backend обязан проверять:

- алгоритм подписи — только `EdDSA`;
- `kid` в JWT header и соответствующий публичный ключ из JWKS;
- подпись публичным Ed25519 key;
- issuer (`iss`);
- audience (`aud`);
- expiration (`exp`);
- непустой subject (`sub`).
- непустой session id (`sid`).

После проверки:

```text
sub → auth_user_id игрового профиля
```

Refresh tokens остаются opaque random tokens, принадлежат только `easy-auth` и не должны отправляться в chess backend. Chess backend должен принимать только access JWT.

Перед интеграцией с chess backend рекомендуется сгенерировать постоянные локальные PEM keys:

```bash
make jwt-keys
```

`easy-auth` может генерировать ephemeral Ed25519 key pair, если `JWT_PRIVATE_KEY_FILE` и `JWT_PUBLIC_KEY_FILE` не настроены. Это подходит для быстрых одиночных тестов, но неудобно для multi-service integration: JWKS меняется после рестарта auth-service, и access tokens становятся недействительными. Для стабильной интеграции используйте `secrets/jwt_private.pem`, `secrets/jwt_public.pem` и постоянный `JWT_KEY_ID`.

Chess backend should cache JWKS for normal request validation, but it should be able to refresh JWKS when it sees an unknown `kid` or when cache TTL expires.

## Изменения в chess backend

Минимальный набор изменений:

1. Добавить конфигурацию auth-проверки (`JWT_ISSUER`, `JWT_AUDIENCE`, JWKS URL).
2. Добавить middleware проверки `Authorization: Bearer <access_token>`.
3. Извлекать `sub` и помещать `auth_user_id` в request context.
4. Добавить `auth_user_id` в модель шахматного профиля.
5. Защищенные игровые endpoint’ы должны получать текущего игрока только через проверенный `auth_user_id`.
6. После полного перехода отключить собственные login/register/password-reset механизмы шахматного backend.

Псевдосценарий защищенного endpoint:

```text
GET /api/v1/chess/profile/me
Authorization: Bearer <easy-auth-access-token>

JWT middleware:
  validate JWT
  authUserID = claims.sub

Handler:
  profile = repository.FindByAuthUserID(authUserID)
  return profile
```

## Изменения во frontend

Frontend разделяет запросы:

| Действие | Куда отправлять |
|---|---|
| Register, login, refresh, logout | `easy-auth` |
| Forgot/reset password | `easy-auth` |
| Sessions и security report | `easy-auth`, если эти экраны нужны пользователю |
| Profile, rating, matchmaking, games | Chess backend |

### Хранение токенов

Для локального MVP возможен простой JSON token flow, который уже предоставляет `easy-auth`.

Для browser-oriented production design не рекомендуется хранить долгоживущий refresh token в `localStorage`. Более безопасный следующий вариант:

- refresh token в `HttpOnly`, `Secure`, `SameSite` cookie;
- короткоживущий access token;
- либо backend-for-frontend/session gateway.

Эта доработка не требуется для первой локальной интеграции, но должна быть учтена перед публичным развертыванием.

## Работа с уже существующими аккаунтами

Выбор зависит от состояния шахматного проекта.

### Вариант A: тестовые аккаунты не нужно сохранять

Самый быстрый путь:

1. Очистить тестовые account-данные.
2. Переключить регистрацию/login на `easy-auth`.
3. Создать новые chess profiles, связанные через `auth_user_id`.

### Вариант B: существующие аккаунты нужно сохранить, password hashes совместимы

Если текущий chess backend использует bcrypt и надежную модель email:

1. Перенести email и существующий bcrypt hash в `easy-auth`.
2. Создать связь старого игрового профиля с новым `easy-auth user_id`.
3. Прекратить использование password hash в шахматном приложении.

Пользователь сможет входить со старым паролем без знания plaintext-пароля.

### Вариант C: password hashes или auth-flow несовместимы

1. Перенести только профильные данные.
2. Создать/связать auth identities.
3. Попросить пользователей установить новый пароль через password reset / activation flow.

Password reset delivery is owned by `easy-auth`. Local development uses `PASSWORD_RESET_NOTIFIER=log` by default and writes reset links to auth-service logs. For integration testing with real email delivery, set `PASSWORD_RESET_NOTIFIER=smtp` and configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` and `SMTP_USE_TLS`. The chess backend should not generate or store password reset tokens.

## Рекомендуемая последовательность интеграции

1. Убедиться, что `easy-auth` поднимается через Docker Compose и `/health` возвращает `200`.
2. Проверить register/login/refresh локально.
3. Добавить JWT validation middleware в chess backend.
4. Добавить `auth_user_id` в шахматную модель пользователя/профиля.
5. Реализовать один защищенный endpoint `GET /profile/me`, использующий `sub`.
6. Перевести frontend login/register на `easy-auth`.
7. Проверить прохождение access token от frontend до chess backend.
8. Только после работающего нового flow выбрать стратегию миграции старых аккаунтов.
9. Перед финальной версией настроить постоянные Ed25519 PEM key files вместо ephemeral local keys.

## Security endpoints для интерфейса пользователя

При желании шахматное приложение может показать пользователю security-раздел, используя `easy-auth`:

| Endpoint | Возможное использование в UI |
|---|---|
| `GET /api/v1/auth/sessions` | Экран «Ваши устройства / сессии» |
| `DELETE /api/v1/auth/sessions/{session_id}` | Кнопка «Завершить сессию» |
| `POST /api/v1/auth/logout-all` | Кнопка «Выйти на всех устройствах» |
| `GET /api/v1/auth/security-events` | История действий безопасности |
| `GET /api/v1/auth/security-summary` | Индикатор текущего риска |
| `POST /api/v1/auth/security-report` | Пояснение от AI для пользователя или администратора |

`POST /api/v1/auth/security-report` rate limited per authenticated user. External applications should treat `429 Too Many Requests` as a normal temporary refusal and retry later according to the `Retry-After` header.

AI-report не должен автоматически блокировать пользователя, изменять состояние аккаунта или влиять на authorization.

## Что понадобится для точной интеграции

Для выполнения интеграции потребуется актуальный код шахматного проекта, в частности:

- структура backend;
- текущая модель account/user/profile;
- SQL migrations или schema пользователей;
- текущие login/register handlers;
- frontend auth flow;
- существующий способ хранения tokens/cookies.

После просмотра этих частей можно подготовить точный план изменений и миграции без предположений.
