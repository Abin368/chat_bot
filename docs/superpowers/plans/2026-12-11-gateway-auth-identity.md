# Gateway, Auth and Identity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the api-gateway, auth-service and identity-service of the chatbot platform so an invited person can accept an invite, log in, get a 1-hour access token, refresh and log out through the gateway.

**Architecture:** Nest CLI monorepo with three Fastify apps and four shared libraries. auth-service signs RS256 tokens and owns refresh tokens in `auth_db`; it asks identity-service over gRPC whether a password is right. identity-service owns users, roles and invites in `identity_db` and publishes events through a transactional outbox to Kafka. The gateway is stateless: it verifies tokens with the JWKS and proxies by path.

**Tech Stack:** Node 22, TypeScript 5.9 (`strict`), NestJS 12 with `@nestjs/platform-fastify` (Fastify 5), `@nestjs/microservices` gRPC (`@grpc/grpc-js`, `@grpc/proto-loader`), TypeORM 1.x + `pg`, PostgreSQL 16, kafkajs, `jose`, `argon2`, `zod`, `nestjs-pino`, `@nestjs/swagger`, `@nestjs/terminus`, `@fastify/http-proxy`, `@fastify/cookie`, Jest 30 + ts-jest, Docker.

**Spec:** `docs/superpowers/specs/2026-12-11-gateway-auth-identity-design.md`

## Global Constraints

- Access token: RS256, lifetime exactly 3600 s. Claims `sub, email, roles, permissions, sid, iss, aud, iat, exp, jti`; header `kid` = RFC 7638 thumbprint.
- Refresh token: 32 random bytes, base64url, lifetime 7 days, stored only as SHA-256 hex hash, rotated on every use; reuse of a rotated token revokes the whole family.
- Refresh cookie: name `refresh_token`, `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth`. Mobile mode: request header `X-Client-Type: mobile` → token in JSON body. Cookie-mode refresh and logout require header `X-Requested-With: chatbot`.
- Login failures of every kind return `401 { error: { code: "invalid_credentials" } }`.
- Lockout: 5 failed logins → locked 15 minutes (env `LOCKOUT_MAX_ATTEMPTS=5`, `LOCKOUT_MINUTES=15`).
- Passwords: argon2id; length 12–128 after Unicode NFC normalisation.
- Invites: 32 random bytes base64url token, SHA-256 hash stored, expires 72 hours.
- Emails are trimmed and lower-cased before every compare and store.
- Error body everywhere: `{ "error": { "code": string, "message": string, "requestId": string } }`.
- Every app: `GET /health/live`, `GET /health/ready`, `GET /openapi.json`; HTTP on port 3000, gRPC on 50051.
- Secrets read through `X_FILE` env vars when present, else `X`; never committed. `.env` and `secrets/` are git-ignored.
- One database and login per service; no cross-database foreign keys; TypeORM `synchronize: false`, migrations only.
- gRPC internal calls carry metadata `x-service-name` and `x-service-token`.
- No Redis and no database in api-gateway.
- Permission keys (exact): `dashboard:read, users:read, users:write, users:invite, roles:manage, models:write, conversations:read, feedback:review, reports:review, reports:read, audit:read`.

## Review Focus

1. **Two tabs refresh at the same moment with the same token.** A person expects to stay logged in. Within a 10-second grace after rotation, reuse returns `409 refresh_in_progress` and does not revoke the family; after the grace it is treated as theft. (Task 12)
2. **Email typed with capitals or spaces** (`" Asha@Example.com "`). It must match the invite and the login. (Tasks 7, 9)
3. **An invite link opened after it was accepted, revoked or expired, or accepted twice at once.** Expect `410 invite_unusable`, and exactly one user created. (Task 9)
4. **auth-service down while the gateway is up.** Protected routes with a token whose `kid` is already cached keep working; with an unknown `kid` the gateway returns `503 auth_unavailable`, never a crash or a hang over 3 s. (Task 14)
5. **A huge or odd password** (100 KB string, emoji, combining accents). Expect `400 validation_failed` above 128 characters before hashing, and the same password in NFC and NFD forms to work. (Task 7)

---

## File structure

```
package.json, tsconfig.json, tsconfig.build.json, nest-cli.json, jest.config.ts, .eslintrc.cjs, .prettierrc, .gitignore, .env.example
apps/
  api-gateway/src/{main.ts, app.module.ts, routes.ts, proxy.plugin.ts, auth-hook.ts, docs.controller.ts}
  auth-service/src/{main.ts, app.module.ts, keys/, tokens/, refresh/, http/, identity-client/, migrations/}
  identity-service/src/{main.ts, app.module.ts, entities/, credentials/, invites/, users/, roles/, me/, grpc/, bootstrap/, migrations/}
  */test/ (integration and e2e specs per app)
libs/
  common/src/{config.ts, secrets.ts, logger.module.ts, request-id.ts, error.filter.ts, errors.ts, health.module.ts, bootstrap.ts}
  contracts/{proto/identity/v1/identity.proto, src/events.ts, src/grpc-paths.ts}
  auth/src/{jwks-verifier.ts, jwt.guard.ts, permissions.guard.ts, decorators.ts, service-token.ts}
  outbox/src/{outbox.entity.ts, outbox.service.ts, outbox.relay.ts, kafka.producer.ts}
test/e2e/ (whole slice: three apps in-process + Postgres)
deploy/{Dockerfile, nginx/nginx.conf, postgres/init.sql}, docker-compose.yml
scripts/{keys-dev.ts, invite.ts}
```

Integration tests use a real PostgreSQL 16 at `TEST_DATABASE_URL` (a throwaway database per test file, created and dropped by `libs/common/test/pg-test-db.ts`).

---

### Task 1: Monorepo, tooling and test database helper

**Files:**
- Create: root config files listed above; `libs/common/test/pg-test-db.ts`; `libs/common/test/pg-test-db.spec.ts`

**Interfaces:**
- Produces: `createTestDatabase(): Promise<{ url: string; drop(): Promise<void> }>`; npm scripts `build`, `lint`, `test`, `test:int`, `test:e2e`, `keys:dev`, `invite`; path aliases `@app/common`, `@app/contracts`, `@app/auth`, `@app/outbox`.

- [ ] **Step 1: Write the failing test** `pg-test-db.spec.ts`: `createTestDatabase()` returns a URL whose database answers `SELECT 1` → `1`; after `drop()`, connecting to it rejects.
- [ ] **Step 2: Run** `npm run test:int -- pg-test-db` → FAIL (module not found).
- [ ] **Step 3: Implement** the scaffold (TypeScript 5.9, `strict: true`, `noUncheckedIndexedAccess: true`), Jest projects `unit` (`*.spec.ts`) and `int` (`*.int-spec.ts`, `--runInBand`) and `e2e`, ESLint + Prettier, and `createTestDatabase` (random name `t_<hex>`, connects with `TEST_DATABASE_URL`).
- [ ] **Step 4: Run** `npm run lint && npm run test:int -- pg-test-db` → PASS.
- [ ] **Step 5: Commit** `chore: scaffold monorepo and test database helper`.

### Task 2: libs/common — config, secrets, errors, logging, health, bootstrap

**Files:** Create `libs/common/src/*` as listed; tests `libs/common/src/*.spec.ts`.

**Interfaces:**
- Produces:
  - `readSecret(name: string, env?: NodeJS.ProcessEnv): string` — `${name}_FILE` contents trimmed, else `env[name]`, else throws `ConfigError`.
  - `loadConfig<T extends z.ZodTypeAny>(schema: T, env?: NodeJS.ProcessEnv): z.infer<T>` — throws `ConfigError` listing every bad key.
  - `class AppError extends Error { constructor(code: string, status: number, message: string, details?: unknown) }` and helpers `unauthorized(code)`, `forbidden(code)`, `notFound(code)`, `gone(code)`, `conflict(code)`, `badRequest(code, details?)`, `unavailable(code)`.
  - `AllExceptionsFilter` producing the global error body; maps `ZodError`/class-validator errors to `400 validation_failed`, unknown errors to `500 internal_error` without leaking messages.
  - `REQUEST_ID_HEADER = 'x-request-id'`; Fastify `genReqId` that reuses an incoming valid UUID or makes one.
  - `LoggerModule.forRoot(service: string)` (pino, redacts `authorization`, `cookie`, `password`, `refreshToken`, `token`).
  - `HealthModule.forRoot(checks: HealthIndicatorFn[])` serving `/health/live` and `/health/ready`.
  - `bootstrapHttp(module, opts: { service: string; port: number; swaggerTitle: string; grpc?: { package: string; protoPath: string; url: string } }): Promise<NestFastifyApplication>` — Fastify adapter, helmet, global filter, `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true })`, `/openapi.json`, optional hybrid gRPC microservice, `enableShutdownHooks()`.

- [ ] **Step 1: Write failing tests**: `readSecret` prefers `_FILE` over plain var and trims a trailing newline; `loadConfig` error message names both `PORT` and `DB_URL` when both are bad; filter returns `{error:{code:'validation_failed',…,requestId}}` with 400 for a bad DTO and 500 `internal_error` with message `Internal error` for a thrown `Error('secret detail')`; `genReqId` keeps a valid incoming UUID and replaces `"../x"`.
- [ ] **Step 2: Run** `npm test -- libs/common` → FAIL.
- [ ] **Step 3: Implement** the signatures above.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(common): config, secrets, errors, logging, health, bootstrap`.

### Task 3: libs/contracts — identity proto and event types

**Files:** Create `libs/contracts/proto/identity/v1/identity.proto`, `libs/contracts/src/events.ts`, `libs/contracts/src/grpc-paths.ts`; test `libs/contracts/src/contracts.spec.ts`.

**Interfaces:**
- Produces: proto package `identity.v1`, service `IdentityService` with rpcs `VerifyCredentials(VerifyCredentialsRequest{email,password}) → AuthProfile`, `GetAuthProfile(GetAuthProfileRequest{user_id}) → AuthProfile`, `CreateInvite{email,role_id} → Invite`, `ListInvites{page,limit,status} → InviteList`, `RevokeInvite{invite_id} → Invite`, `ResendInvite{invite_id} → Invite`, `ListUsers{page,limit,search,status} → UserList`, `GetUser{user_id} → User`, `UpdateUser{user_id,name} → User`, `DisableUser{user_id} → User`, `EnableUser{user_id} → User`, `AssignRoles{user_id, role_ids} → User`, `ListRoles{} → RoleList`, `CreateRole{name,description,permission_keys} → Role`, `UpdateRole{role_id,name,description,permission_keys} → Role`, `DeleteRole{role_id} → Empty`, `GetContact{user_id} → Contact{email,name}`. `AuthProfile{user_id,email,name,status,roles[],permissions[]}`.
- Produces: `IDENTITY_PROTO_PATH: string`; event types `EventEnvelope<T>{ id: string (uuid), type: string, version: 1, occurredAt: string (ISO), requestId?: string, data: T }` and data types `UserInvited{inviteId,email,roleId,invitedBy}`, `UserUpdated{userId,name,status,roleIds}`, `UserDisabled{userId}`, `NotificationEmailRequested{template:'invite',to,inviteUrl,expiresAt}`, `AuditEvent{actorId|null,action,entityType,entityId,before|null,after|null,ip|null,userAgent|null}`; `TOPICS = { userInvited:'user.invited', userUpdated:'user.updated', userDisabled:'user.disabled', userDeleted:'user.deleted', emailRequested:'notification.email.requested', audit:'audit.event' } as const`; `makeEvent<T>(type, data, requestId?) : EventEnvelope<T>`.

- [ ] **Step 1: Write failing test**: loading the proto with `@grpc/proto-loader` exposes all 17 rpc names above; `makeEvent('user.invited', {...})` has `version: 1`, a UUID `id` and an ISO `occurredAt`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(contracts): identity proto and event envelopes`.

### Task 4: libs/auth — JWKS verifier, guards, service token

**Files:** Create `libs/auth/src/*`; tests `libs/auth/src/*.spec.ts`.

**Interfaces:**
- Consumes: `AppError` helpers (Task 2).
- Produces:
  - `type AccessClaims = { sub: string; email: string; roles: string[]; permissions: string[]; sid: string; jti: string; iat: number; exp: number }`.
  - `class JwksVerifier { constructor(opts: { jwksUrl: string; issuer: string; audience: string; timeoutMs?: number /*3000*/; cooldownMs?: number /*30000*/ }); verify(token: string): Promise<AccessClaims> }` — uses `jose.createRemoteJWKSet`; invalid/expired → `unauthorized('invalid_token')`; JWKS unreachable → `unavailable('auth_unavailable')`; algorithms limited to `RS256`.
  - `JwtAuthGuard` (reads `Authorization: Bearer`, skips `@Public()`, sets `req.user`), `PermissionsGuard` + `@Permissions(...keys)` (all keys required, else `forbidden('missing_permission')`), `@CurrentUser()`.
  - `ServiceTokenGuard` for gRPC: `@AllowServices('auth-service', ...)`; compares `x-service-token` with the token configured for that `x-service-name` using `crypto.timingSafeEqual`; failure → gRPC `UNAUTHENTICATED`.
  - `serviceMetadata(name: string, token: string, userJwt?: string): Metadata`.

- [ ] **Step 1: Write failing tests** with a local `http.createServer` serving a JWKS made by `jose.generateKeyPair('RS256')`: valid token verifies; `exp` in the past → `invalid_token`; HS256 token signed with the public key text → `invalid_token`; wrong `aud` → `invalid_token`; server stopped and new `kid` → `auth_unavailable` within 3.5 s; `PermissionsGuard` with `['users:invite']` rejects a user holding only `users:read`; `ServiceTokenGuard` rejects `x-service-name: chat-service` for an rpc allowing only `auth-service`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(auth-lib): JWKS verifier, guards and service tokens`.

### Task 5: libs/outbox — transactional outbox and Kafka relay

**Files:** Create `libs/outbox/src/*`; test `libs/outbox/test/outbox.int-spec.ts`.

**Interfaces:**
- Consumes: `EventEnvelope` (Task 3), `createTestDatabase` (Task 1).
- Produces:
  - Entity `OutboxEntry` table `outbox(id uuid pk, topic text, key text, payload jsonb, created_at timestamptz default now(), published_at timestamptz null, attempts int default 0, last_error text null)` + index on `(published_at) WHERE published_at IS NULL`; migration factory `createOutboxTable1700000000000`.
  - `OutboxService.add(manager: EntityManager, topic: string, key: string, event: EventEnvelope<unknown>): Promise<void>` — must use the caller's transaction manager.
  - `interface EventPublisher { publish(topic: string, key: string, value: string, headers: Record<string,string>): Promise<void> }`; `KafkaEventPublisher` (kafkajs, idempotent producer, `acks: -1`).
  - `OutboxRelay.runOnce(batchSize = 100): Promise<number>` — in one transaction `SELECT … WHERE published_at IS NULL ORDER BY created_at LIMIT $1 FOR UPDATE SKIP LOCKED`, publishes in order, sets `published_at`; on publish failure increments `attempts`, stores `last_error`, stops the batch. `OutboxRelay` polls every `OUTBOX_POLL_MS` (default 500) when `OUTBOX_RELAY_ENABLED=true`.

- [ ] **Step 1: Write failing integration tests**: an `add` inside a rolled-back transaction leaves no row; `runOnce` publishes 3 rows in `created_at` order and marks them; two relays running `runOnce` concurrently publish each row exactly once (fake publisher records calls); a publisher that throws leaves the row unpublished with `attempts = 1`.
- [ ] **Step 2: Run** `npm run test:int -- outbox` → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(outbox): transactional outbox with SKIP LOCKED relay`.

### Task 6: identity — schema, seed roles and bootstrap admin

**Files:** Create `apps/identity-service/src/entities/*.ts`, `src/migrations/1733900000000-init.ts`, `src/migrations/1733900000001-seed-roles.ts`, `src/bootstrap/bootstrap-admin.service.ts`, `src/config.ts`, `src/app.module.ts`, `src/main.ts`; test `apps/identity-service/test/schema.int-spec.ts`.

**Interfaces:**
- Produces entities: `User{id, email (unique, citext-free: stored lower-case), name, passwordHash, status: 'active'|'disabled', failedLogins, lockedUntil|null, lastLoginAt|null, createdAt, updatedAt}`, `Role{id, name unique, description, isSystem}`, `Permission{id, key unique, description}`, join tables `role_permissions`, `user_roles`, `Invite{id, email, roleId, tokenHash unique, invitedBy, status: 'pending'|'accepted'|'revoked'|'expired', expiresAt, acceptedAt|null, createdAt}`, plus `outbox`, `processed_events`.
- Produces `IdentityConfig` (zod): `PORT, GRPC_URL, IDENTITY_DB_URL, KAFKA_BROKERS, JWKS_URL, JWT_ISSUER, JWT_AUDIENCE, PUBLIC_APP_URL, INVITE_TTL_HOURS=72, LOCKOUT_MAX_ATTEMPTS=5, LOCKOUT_MINUTES=15, BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_PASSWORD (secret), SERVICE_TOKENS (secret, JSON {"auth-service":"…"}), OUTBOX_RELAY_ENABLED`.
- Produces `BootstrapAdminService.ensure(): Promise<'created'|'exists'>` running on start with a Postgres advisory lock.

- [ ] **Step 1: Write failing tests**: after migrations, roles `super_admin`, `admin`, `user` exist with `isSystem = true`; `super_admin` has all 11 keys; `admin` has the 10 keys without `roles:manage`; `user` has none; `ensure()` twice yields `created` then `exists` and exactly one super admin; two concurrent `ensure()` calls create one user.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** (migrations run at start under advisory lock `hashtext('identity_migrations')`). **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(identity): schema, seeded roles and bootstrap admin`.

### Task 7: identity — passwords, credentials check and lockout

**Files:** Create `src/credentials/password.service.ts`, `src/credentials/credentials.service.ts`, `src/common/email.ts`; tests `credentials.spec.ts`, `test/credentials.int-spec.ts`.

**Interfaces:**
- Produces: `normalizeEmail(raw: string): string`; `PasswordService.hash(plain: string): Promise<string>`, `PasswordService.verify(hash: string, plain: string): Promise<boolean>`, `PasswordService.validate(plain: string): string` (NFC; throws `badRequest('validation_failed')` outside 12–128); `CredentialsService.verify(email: string, password: string, ctx: {ip?, userAgent?, requestId?}): Promise<AuthProfile>` throwing `unauthorized('invalid_credentials')` for unknown email, wrong password, locked or disabled; `CredentialsService.getProfile(userId: string): Promise<AuthProfile>` (`notFound('user_not_found')`).
- Wrong password increments `failed_logins`; at 5 sets `locked_until = now + 15 min` and resets the counter; success resets both and sets `last_login_at`. Unknown email still runs one argon2 verify against a fixed dummy hash (equal timing).

- [ ] **Step 1: Write failing tests** (unit + int): NFC and NFD forms of `"Café-password-1"` both verify; 129 chars → `validation_failed`; 100 000-char string → `validation_failed` without calling argon2 (spy); `" Asha@Example.com "` logs in as `asha@example.com`; 5 wrong tries then the right password → `invalid_credentials` and `locked_until` about 15 min ahead; disabled user with right password → `invalid_credentials`; profile carries roles and permission keys sorted.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(identity): password hashing, credential check and lockout`.

### Task 8: identity — gRPC server for auth

**Files:** Create `src/grpc/identity.grpc.controller.ts`; test `test/grpc-auth.int-spec.ts`.

**Interfaces:**
- Consumes: Tasks 3, 4, 7.
- Produces: gRPC `VerifyCredentials` and `GetAuthProfile` on `GRPC_URL`, allowed only for `x-service-name: auth-service`. Error mapping: `invalid_credentials` → `UNAUTHENTICATED`, `user_not_found` → `NOT_FOUND`, validation → `INVALID_ARGUMENT`, with the code string in metadata `x-error-code`.

- [ ] **Step 1: Write failing test** using a real `@grpc/grpc-js` client: correct metadata + right password → `AuthProfile`; missing service token → `UNAUTHENTICATED`; `chat-service` caller → `UNAUTHENTICATED`; wrong password → `UNAUTHENTICATED` with `x-error-code: invalid_credentials`.
- [ ] **Step 2–4:** Run → FAIL, implement, run → PASS.
- [ ] **Step 5: Commit** `feat(identity): gRPC VerifyCredentials and GetAuthProfile`.

### Task 9: identity — invites (create, view, accept) and the invite script

**Files:** Create `src/invites/invites.service.ts`, `src/invites/invites.http.controller.ts`, `src/invites/dto/*.ts`, grpc methods in `identity.grpc.controller.ts`, `scripts/invite.ts`; tests `invites.spec.ts`, `test/invites.int-spec.ts`.

**Interfaces:**
- Produces:
  - `InvitesService.create(actor: AccessClaims, email: string, roleId: string, ctx): Promise<{ invite: Invite; token: string }>` — needs `users:invite`; `conflict('user_exists')` if an active user has the email; revokes an older pending invite for the same email; writes outbox `user.invited`, `notification.email.requested` (with `inviteUrl = ${PUBLIC_APP_URL}/accept-invite?token=…`), `audit.event` in the same transaction; in `NODE_ENV=development` logs the URL at info level.
  - `InvitesService.view(token: string): Promise<{ email: string; roleName: string; expiresAt: string }>`.
  - `InvitesService.accept(token: string, name: string, password: string, ctx): Promise<{ userId: string }>` — one transaction, `SELECT … FOR UPDATE` on the invite; creates the user (status `active`), assigns the role, marks invite `accepted`; outbox `user.updated`, `audit.event`.
  - Unusable token (unknown, accepted, revoked, expired — expired ones are also marked `expired`) → `gone('invite_unusable')`.
  - REST (public): `GET /api/v1/auth/invites/:token`, `POST /api/v1/auth/invites/:token/accept` body `{ name: string (1–100), password: string }` → `201 { userId }`.
  - gRPC: `CreateInvite`, `ListInvites`, `RevokeInvite`, `ResendInvite` (user JWT in `authorization` metadata, verified with `JwksVerifier`).
  - `npm run invite -- --email <e> --role <name>`: logs in as the bootstrap admin through auth-service, then calls `CreateInvite` and prints the link.

- [ ] **Step 1: Write failing tests**: create writes exactly 3 outbox rows in one transaction and stores only the SHA-256 hash; actor without `users:invite` → `forbidden`; view of a valid token returns email and role; accept creates one active user; second accept → `410 invite_unusable`; two concurrent accepts → one `201`, one `410`, one user row; token past 72 h → `410` and status `expired`; invite email `" New@Example.com"` accepted, then login works with `new@example.com`.
- [ ] **Step 2–4:** Run → FAIL, implement, run → PASS.
- [ ] **Step 5: Commit** `feat(identity): invite-only onboarding`.

### Task 10: identity — users, roles, me and contact

**Files:** Create `src/users/*`, `src/roles/*`, `src/me/me.http.controller.ts`; extend the gRPC controller; tests `test/users-roles.int-spec.ts`.

**Interfaces:**
- Produces gRPC `ListUsers, GetUser, UpdateUser, DisableUser, EnableUser, AssignRoles` (`users:read` / `users:write`), `ListRoles, CreateRole, UpdateRole, DeleteRole` (`roles:manage`; system roles: rename and delete → `conflict('system_role')`, permissions editable), `GetContact` (callers: `notification-service` only). REST `GET /api/v1/me` → `{ id, email, name, roles, permissions }`, `PATCH /api/v1/me` `{ name }`. List responses `{ data, meta: { page, limit, total } }`, `limit` max 100. Disable writes `user.disabled` + `audit.event`; updates write `user.updated` + `audit.event`.

- [ ] **Step 1: Write failing tests**: admin lists users page 2 of 3 with correct `total`; `limit=1000` → `validation_failed`; disabling a user writes `user.disabled`; an admin cannot disable themselves (`conflict('self_action')`); deleting `super_admin` → `system_role`; `PATCH /me` with `{ "email": "x" }` → `400` (non-whitelisted); `GetContact` from `auth-service` → `UNAUTHENTICATED`.
- [ ] **Step 2–4:** Run → FAIL, implement, run → PASS.
- [ ] **Step 5: Commit** `feat(identity): users, roles, me and contact`.

### Task 11: auth — signing keys and JWKS

**Files:** Create `apps/auth-service/src/keys/key-store.ts`, `src/keys/jwks.controller.ts`, `scripts/keys-dev.ts`; test `key-store.spec.ts`.

**Interfaces:**
- Produces: `KeyStore.fromFiles(privateKeyPath: string, previousPublicKeysPath?: string): Promise<KeyStore>`; `keyStore.active: { kid: string; privateKey: KeyLike }`; `keyStore.jwks(): { keys: JWK[] }` (active + previous, each with `kid`, `alg: 'RS256'`, `use: 'sig'`, no private members); `GET /.well-known/jwks.json` with `Cache-Control: public, max-age=300`. `npm run keys:dev` writes `secrets/jwt_private_key.pem` (RSA 2048) only if absent.

- [ ] **Step 1: Write failing tests**: two `KeyStore` instances from the same file have the same `kid`; JWKS contains no `d`, `p`, `q` fields; a previous-keys bundle with 2 PEMs yields 3 JWKS keys; a 1024-bit key → `ConfigError('JWT key must be RSA ≥ 2048')`.
- [ ] **Step 2–4:** Run → FAIL, implement, run → PASS.
- [ ] **Step 5: Commit** `feat(auth): file-based signing keys and JWKS`.

### Task 12: auth — access tokens and rotating refresh tokens

**Files:** Create `src/tokens/access-token.service.ts`, `src/refresh/refresh-token.entity.ts`, `src/refresh/refresh-token.service.ts`, `src/migrations/1733900000100-init.ts`, `src/config.ts`; tests `access-token.spec.ts`, `test/refresh.int-spec.ts`.

**Interfaces:**
- Produces:
  - `AccessTokenService.issue(profile: AuthProfile, sid: string): Promise<{ accessToken: string; expiresIn: 3600 }>`.
  - Table `refresh_tokens(id uuid pk, user_id uuid, family_id uuid, token_hash text unique, expires_at, created_at, rotated_at null, revoked_at null, replaced_by uuid null)` + `outbox`.
  - `RefreshTokenService.start(userId: string): Promise<{ token: string; familyId: string }>`; `rotate(token: string): Promise<{ token: string; familyId: string; userId: string }>`; `revokeFamily(familyId: string, reason: string): Promise<void>`; `revokeByToken(token: string): Promise<void>` (idempotent).
  - `rotate` rules, all in one transaction with `FOR UPDATE`: unknown or expired → `unauthorized('invalid_refresh_token')`; revoked family → same; already rotated less than `REFRESH_REUSE_GRACE_SECONDS` (10) ago → `conflict('refresh_in_progress')`, family untouched; already rotated earlier → revoke family, write `audit.event` action `auth.refresh_reuse_detected`, throw `invalid_refresh_token`.
  - `AuthConfig` (zod): `PORT, AUTH_DB_URL, IDENTITY_GRPC_URL, KAFKA_BROKERS, JWT_ISSUER, JWT_AUDIENCE, JWT_PRIVATE_KEY_FILE, JWT_PREVIOUS_PUBLIC_KEYS_FILE?, ACCESS_TOKEN_TTL_SECONDS=3600, REFRESH_TOKEN_TTL_DAYS=7, REFRESH_REUSE_GRACE_SECONDS=10, SERVICE_TOKEN (secret), COOKIE_SECURE=true, OUTBOX_RELAY_ENABLED`.

- [ ] **Step 1: Write failing tests**: issued token verifies with the store's JWKS and has `exp - iat = 3600`, all 10 claims, header `kid`; `rotate` returns a new token and the old one is marked rotated; reuse at +5 s → `refresh_in_progress` and family alive; reuse at +11 s (fake clock) → `invalid_refresh_token`, every token in the family revoked, one audit outbox row; token at day 7 + 1 s → `invalid_refresh_token`; two concurrent `rotate` calls on one token → one success, one `refresh_in_progress`.
- [ ] **Step 2–4:** Run → FAIL, implement, run → PASS.
- [ ] **Step 5: Commit** `feat(auth): access tokens and rotating refresh tokens`.

### Task 13: auth — login, refresh and logout endpoints

**Files:** Create `src/identity-client/identity.client.ts`, `src/http/auth.controller.ts`, `src/http/dto/*.ts`, `src/http/refresh-transport.ts`, `src/app.module.ts`, `src/main.ts`; tests `refresh-transport.spec.ts`, `test/auth-http.int-spec.ts` (identity gRPC faked with a local grpc server).

**Interfaces:**
- Consumes: Tasks 3, 11, 12; identity gRPC `VerifyCredentials`, `GetAuthProfile`.
- Produces:
  - `IdentityClient.verifyCredentials(email, password, requestId): Promise<AuthProfile>`, `getAuthProfile(userId, requestId)`, deadline 3 s; identity unreachable → `unavailable('identity_unavailable')`.
  - `POST /api/v1/auth/login` `{ email, password }` → `200 { accessToken, expiresIn: 3600, tokenType: 'Bearer' }` plus cookie, or plus `refreshToken` in body when `X-Client-Type: mobile`.
  - `POST /api/v1/auth/refresh` → same shape; reads cookie (requires `X-Requested-With: chatbot`, else `403 csrf_check_failed`) or body `{ refreshToken }` in mobile mode. Reloads the profile; a disabled user → revoke family, `401 invalid_refresh_token`.
  - `POST /api/v1/auth/logout` (bearer required) → `204`, revokes the family, clears the cookie (`Max-Age=0`).
  - Audit outbox rows: `auth.login_succeeded`, `auth.login_failed` (with reason from identity metadata, never the password), `auth.logout`.

- [ ] **Step 1: Write failing tests**: web login sets `Set-Cookie` with `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/api/v1/auth` and no `refreshToken` in the body; mobile login has `refreshToken` in the body and no cookie; refresh via cookie without `X-Requested-With` → 403; refresh after the user is disabled in the fake identity → 401; identity fake throws `UNAUTHENTICATED` → `401 invalid_credentials`; identity fake down → `503 identity_unavailable`; logout then refresh with the same token → 401.
- [ ] **Step 2–4:** Run → FAIL, implement, run → PASS.
- [ ] **Step 5: Commit** `feat(auth): login, refresh and logout endpoints`.

### Task 14: api-gateway — routing, token check, request ids, merged docs

**Files:** Create `apps/api-gateway/src/*`; tests `routes.spec.ts`, `test/gateway.int-spec.ts` (upstreams are local Fastify stubs).

**Interfaces:**
- Consumes: `JwksVerifier` (Task 4), `bootstrapHttp` (Task 2).
- Produces:
  - `ROUTES: ReadonlyArray<{ prefix: string; upstream: 'auth' | 'identity'; public: boolean }>` in match order: `/api/v1/auth/invites/` → identity public; `/api/v1/auth/login`, `/api/v1/auth/refresh` → auth public; `/api/v1/auth/logout` → auth protected; `/.well-known/jwks.json` → auth public; `/api/v1/me` → identity protected. `matchRoute(path: string)` returns the first match or `undefined` → `404 route_not_found`.
  - Protected routes: missing/invalid bearer → `401 invalid_token` before proxying; verifier unavailable → `503 auth_unavailable`.
  - Forwards `authorization`, `cookie`, `x-request-id`, `x-client-type`, `x-requested-with`, `x-forwarded-for`; strips hop-by-hop headers; upstream timeout 10 s → `504 upstream_timeout`; upstream down → `502 upstream_unavailable`.
  - `GET /docs` (Swagger UI) and `GET /docs/openapi.json` merging upstream `/openapi.json` documents (a failing upstream is skipped, not fatal).
  - Env: `PORT, AUTH_URL, IDENTITY_URL, JWKS_URL, JWT_ISSUER, JWT_AUDIENCE`. No database, no Redis.

- [ ] **Step 1: Write failing tests**: `matchRoute('/api/v1/auth/invites/abc/accept')` → identity; `matchRoute('/api/v1/authx')` → undefined; `/api/v1/me` without token → 401 and the stub saw no request; with a valid token → stub receives the same `authorization` and an `x-request-id`; incoming `x-request-id` is kept; JWKS server down + unknown `kid` → 503 in under 3.5 s; stub sleeping 11 s → 504; merged docs list paths from both stubs when one stub is down only its paths are missing.
- [ ] **Step 2–4:** Run → FAIL, implement, run → PASS.
- [ ] **Step 5: Commit** `feat(gateway): stateless routing, token check and merged docs`.

### Task 15: Docker, compose and whole-slice end-to-end tests

**Files:** Create `deploy/Dockerfile`, `deploy/nginx/nginx.conf`, `deploy/postgres/init.sql`, `docker-compose.yml`, `.env.example`, `test/e2e/slice.e2e-spec.ts`, `README.md`.

**Interfaces:**
- Consumes: everything above.
- Produces: `docker compose up -d` starts `load-balancer` (only published port 80), `api-gateway` (2 replicas), `auth-service`, `identity-service`, `postgres` (creates `identity_db` and `auth_db` with logins `identity` and `auth`), `kafka` (single node, KRaft). Dockerfile as in the architecture doc (`node:22-alpine`, `APP` arg, `USER node`). README covers setup on Windows (Docker Desktop), `npm run keys:dev`, `docker compose up`, `npm run invite`, curl examples.
- e2e harness starts identity, auth and gateway in-process on random ports against throwaway `identity_db` and `auth_db`, real gRPC, outbox relay disabled.

- [ ] **Step 1: Write failing e2e tests** through the gateway only: bootstrap admin logs in; admin creates an invite via the gRPC client; the invitee views and accepts it; invitee logs in (mobile mode), calls `/api/v1/me`, refreshes, refreshes again with the first token after 11 s fake time → 401 and the family is revoked; admin disables the invitee → next refresh 401; web-mode login + cookie refresh with `X-Requested-With: chatbot` works; logout returns 204.
- [ ] **Step 2: Run** `npm run test:e2e` → FAIL. **Step 3: Implement** the harness and the deploy files. **Step 4: Run** `npm run test:e2e` → PASS; then `docker compose build` and `docker compose up -d` and `curl -s localhost/health/ready` style smoke for each service through `docker compose ps` showing all healthy (skipped with a note if Docker is not available where the build runs).
- [ ] **Step 5: Commit** `feat: docker setup and whole-slice e2e tests`.

### Task 16: Final verification and review

- [ ] **Step 1:** `npm run lint && npm run build && npm test && npm run test:int && npm run test:e2e` → all pass; coverage of `apps/*/src` ≥ 90% lines (`npm test -- --coverage`).
- [ ] **Step 2:** Request a whole-branch code review (superpowers:requesting-code-review) and fix findings.
- [ ] **Step 3:** Commit `chore: verification fixes` and copy the repository to the owner's `chat_bot` folder.
