# Gateway, auth and identity: design

Date: 2026-12-11
Status: approved by the owner on 2026-12-11
Source of truth: [Chatbot Platform Architecture](https://claude.ai/artifact/WF17itgughi66fZTgz1Tb7)

## 1. Intent

This is the first slice of the chatbot platform. It builds the front door and sign-in so every later
service (chat, conversation, AI gateway, admin) can plug into a working, secured entry point.

Built now, and nothing else:

1. **api-gateway**: stateless front door. Checks the token, routes each path to its service.
2. **auth-service** (new, split out of identity by the owner's decision on 2026-12-11): login,
   1-hour access tokens, rotating refresh tokens, logout, signing keys and JWKS.
3. **identity-service**: users, roles, permissions and invites, in its own `identity_db`.

The owner asked for production-grade, highly scalable code with best coding standards, built
test-first, and following the architecture doc exactly.

## 2. Goals, non-goals, anti-goals

**Goals**
- A user who has an account can log in, get a 1-hour access token and a refresh token, refresh,
  and log out, all through the gateway.
- An invited person can open an invite link, set a password and become an active user.
- Any service can verify a token by itself with the public keys (JWKS), without calling auth.
- Every service is stateless and can run as several replicas behind the load balancer.
- One command starts the whole slice in Docker.

**Non-goals (later slices)**
- admin-service and the admin portal. Identity exposes the gRPC methods admin will call, but no
  admin UI or BFF is built now.
- notification-service. Identity writes `notification.email.requested` to Kafka; nothing sends the
  email yet. For local testing the invite link is also logged in development.
- chat, conversation, translation, AI gateway, audit, analytics.
- MFA (in the architecture, but not asked for in this slice; the data model leaves room for it).
- Kubernetes, Swarm stack file, OpenTelemetry exporters (request ids and structured logs are in now).

**Anti-goals (would be a failure even if it works)**
- The gateway holding state (Redis sessions, a database). It must stay stateless.
- One service reading another service's database.
- Secrets in git, images or code.
- Code without tests, or tests written after the code.

## 3. Constraints from the architecture doc

| Area | Rule |
| --- | --- |
| Framework | NestJS on the Fastify adapter, TypeScript, Nest CLI monorepo (`apps/`, `libs/`) |
| Sync calls | gRPC between services, REST/JSON only at the edge |
| Async | Kafka events through a transactional outbox; consumers idempotent |
| Data | One PostgreSQL server, one database and login per service |
| Tokens | RS256 JWTs, verified at the gateway and again in every service with cached JWKS |
| Gateway | Stateless: no Redis, no database. Per-IP limits live in NGINX |
| Docs | Swagger per service at `/openapi.json`, merged by the gateway at `/docs` |
| Health | `GET /health/live` and `GET /health/ready` on every service |
| Config | Env vars validated at start-up; secrets via `*_FILE` files in production |
| Runtime | One multi-stage Dockerfile with `APP` build arg; docker-compose for local |
| Invites | Invite-only. Hashed one-time token, 72-hour expiry |

## 4. Approaches considered (auth / identity split)

The owner chose to split auth from identity. The open question was where the password lives.

| Approach | How login works | Trade-off |
| --- | --- | --- |
| **A. Identity keeps users and password hashes; auth owns tokens and keys** (chosen) | auth calls identity `VerifyCredentials` over gRPC, then signs tokens | Invite acceptance stays one transaction in identity. One extra gRPC hop on login and refresh only. |
| B. Auth owns credentials, identity owns profiles | auth checks its own password table | Accepting an invite writes to two databases (identity user + auth password), needing a saga or compensation. More moving parts for no gain. |
| C. Keep one identity-service | as the doc had it | Rejected by the owner. |

A is chosen: each service has one clear job. Identity answers "who is this person and what may they
do"; auth answers "prove it and give them a token".

## 5. Design

### 5.1 Request flow

```
Browser ─HTTPS─▶ NGINX ─▶ api-gateway ─HTTP─▶ auth-service      (/api/v1/auth/login|refresh|logout, /.well-known/jwks.json)
                                     └─HTTP─▶ identity-service  (/api/v1/auth/invites/*, /api/v1/me)
auth-service ─gRPC─▶ identity-service  (VerifyCredentials, GetAuthProfile)
api-gateway, identity-service ─HTTP(cached)─▶ auth-service JWKS
identity-service, auth-service ─outbox─▶ Kafka
```

### 5.2 api-gateway

- Routes by path prefix with `@fastify/http-proxy`:
  - `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/logout`, `/.well-known/jwks.json` → auth-service
  - `/api/v1/auth/invites/*`, `/api/v1/me` → identity-service
  - later slices add chat, conversation and admin routes to the same table.
- Public routes (no token): login, refresh, invite view and accept, JWKS, health, docs. Every other
  route needs a valid access token, else `401` before the request reaches a service.
- Verifies RS256 JWTs with `jose` and a remote JWKS cached in memory (refetch on unknown `kid`,
  cooldown so a bad `kid` cannot flood auth).
- Adds or passes through `x-request-id` and forwards the original `Authorization` header.
- Merges each service's `/openapi.json` into one Swagger UI at `/docs`.
- No Redis, no database, no sessions. Login rate limits sit in NGINX (per IP) and auth-service
  (per account, through identity's lockout).

### 5.3 auth-service

**Owns** `auth_db` (PostgreSQL): `refresh_tokens`, `outbox`. Private keys are never stored in a
database.

**REST (through the gateway)**

| Method | Path | Body | Result |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/login` | `{ email, password }` | `{ accessToken, expiresIn: 3600, tokenType: "Bearer" }` + refresh token (see below) |
| POST | `/api/v1/auth/refresh` | refresh token (cookie or body) | new access and refresh token pair |
| POST | `/api/v1/auth/logout` | refresh token (cookie or body) | `204`; revokes that token family and clears the cookie |
| GET | `/.well-known/jwks.json` | none | public keys |

**Access token**: RS256, 1 hour. Claims: `sub` (user id), `email`, `roles`, `permissions`, `sid`
(refresh family id), `iss`, `aud`, `iat`, `exp`, `jti`, header `kid`.

**Refresh token delivery**: web and mobile differ. By default the refresh token is set as an
`httpOnly; Secure; SameSite=Strict` cookie scoped to `/api/v1/auth`, so browser JavaScript can never
read it. A client that sends `X-Client-Type: mobile` gets it in the JSON body instead
(`refreshToken`) and sends it back in the body. Refresh and logout through the cookie also require
the `X-Requested-With: chatbot` header, a CSRF guard on top of `SameSite=Strict`.

**Refresh token**: opaque 256-bit random value, 7 days, stored only as a SHA-256 hash. Rotated on
every use. Reuse of an already-rotated token revokes the whole family (theft detection). On refresh,
auth calls identity `GetAuthProfile` so a disabled user or changed role takes effect at the next
refresh.

**Signing keys**: RSA 2048. The active private key comes from a file (`JWT_PRIVATE_KEY_FILE`, a
Swarm secret in production); its `kid` is the RFC 7638 thumbprint, so every replica computes the same
`kid` from the same file. Retired public keys come from `JWT_PREVIOUS_PUBLIC_KEYS_FILE` (a PEM bundle).
JWKS publishes the active key plus the retired ones. Rotation is an operator step: create a new key,
move the old public key into the retired bundle, deploy, and drop it from the bundle after one
access-token lifetime (1 hour). Development keys are created once by `npm run keys:dev` into the
git-ignored `secrets/` folder, never by the service at start-up, so replicas always share one key.

**Revocation window (accepted trade-off)**: access tokens are not checked against a list, so a
disabled user, a removed role or a logout takes full effect when the current access token expires, at
most 1 hour later. Refresh is blocked immediately. This keeps the gateway stateless, as the
architecture requires. If faster cut-off is needed later, chat-service already consumes
`user.disabled` and can end that user's streams at once.

**Login errors**: wrong email, wrong password, a locked account and a disabled account all give the
same `401 invalid_credentials`, so the API never reveals which emails exist. The real reason is
written to the audit event and the log.

**Events (outbox → Kafka)**: `audit.event` for login success, login failure, refresh reuse detected,
logout.

### 5.4 identity-service

**Owns** `identity_db` (PostgreSQL), tables exactly as the architecture doc lists them: `users`,
`roles`, `permissions`, `role_permissions`, `user_roles`, `invites`, `outbox`, `processed_events`.
`refresh_tokens` moves to `auth_db`.

**Passwords**: argon2id. Lockout after 5 failed logins for 15 minutes (`failed_logins`,
`locked_until`), both configurable.

**REST (through the gateway)**

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/api/v1/auth/invites/{token}` | shows email and role if the invite is valid |
| POST | `/api/v1/auth/invites/{token}/accept` | `{ name, password }`; one transaction creates the user, assigns the role, closes the invite |
| GET | `/api/v1/me` | own profile, roles and permissions |
| PATCH | `/api/v1/me` | change own name |

**gRPC (internal)**

| Method | Caller | Purpose |
| --- | --- | --- |
| `VerifyCredentials` | auth | check email and password, apply lockout, return the auth profile |
| `GetAuthProfile` | auth | current status, roles and permissions for a user id |
| `CreateInvite`, `ListInvites`, `RevokeInvite`, `ResendInvite` | admin (later) | invite-only onboarding |
| `ListUsers`, `GetUser`, `UpdateUser`, `DisableUser`, `EnableUser`, `AssignRoles` | admin (later) | user management |
| `ListRoles`, `CreateRole`, `UpdateRole`, `DeleteRole` | admin (later) | roles and permissions |
| `GetContact` | notification (later) | a user's email for sending |

Each admin method checks the caller's permission from the forwarded user token itself
(`users:invite`, `users:write`, `roles:manage`), as the architecture requires.

**Seeded roles and permissions** (system roles: their permissions can be edited, the roles cannot be
renamed or deleted):

| Role | Permissions |
| --- | --- |
| `super_admin` | every permission key |
| `admin` | `dashboard:read`, `users:read`, `users:write`, `users:invite`, `models:write`, `conversations:read`, `feedback:review`, `reports:review`, `reports:read`, `audit:read` (everything except `roles:manage`) |
| `user` | none (chat access only needs a valid token) |

**Invited people**: an invite lives in `invites` until accepted; the `users` row is created at
acceptance with status `active`. The `invited` user status in the doc is therefore not used.

**Creating invites in this slice**: there is no admin-service yet, so invites are created with a dev
script, `npm run invite -- --email a@b.com --role user`, which calls identity `CreateInvite` over gRPC
as the bootstrap admin. The admin portal will call the same method later through admin-service.

**Events (outbox → Kafka)**: `user.invited`, `user.updated`, `user.disabled`,
`notification.email.requested`, `audit.event`. `user.deleted` is defined in the contracts but no
delete flow is built in this slice.

**Bootstrap**: invite-only means someone must exist first. On start, if no user has the
`super_admin` role, identity creates one from `BOOTSTRAP_ADMIN_EMAIL` and
`BOOTSTRAP_ADMIN_PASSWORD_FILE`. Seeded roles: `super_admin`, `admin`, `user`, with the permission
keys from the architecture doc.

### 5.5 Service-to-service security

- gRPC calls carry metadata `x-service-name` and `x-service-token`. Identity accepts
  `VerifyCredentials` and `GetAuthProfile` only from `auth-service`. Tokens come from secret files.
- Calls made on behalf of a user also carry the user's JWT in `authorization`, which the callee
  verifies with JWKS.
- In production, mTLS on the overlay network replaces the shared token (architecture doc). The code
  keeps the check behind one interceptor so it can be swapped.

### 5.6 Shared libraries

| Library | Contents |
| --- | --- |
| `libs/contracts` | `.proto` files, generated TS types, event payload types with a `version` field |
| `libs/auth` | JWKS-backed JWT verifier, `JwtAuthGuard`, `PermissionsGuard`, `@Public()`, `@Permissions()`, `@CurrentUser()` |
| `libs/common` | config loading with validation and `*_FILE` secrets, pino logging with request id, health module, error filter that returns `{ error: { code, message, requestId } }`, Fastify bootstrap |
| `libs/outbox` | outbox entity, `OutboxService.add(tx, event)`, relay that publishes to Kafka with retries and marks rows published |

### 5.7 Data and migrations

- TypeORM with explicit migrations per service (no `synchronize`). Each service runs its own
  migrations at start-up, with an advisory lock so only one replica migrates.
- `init.sql` in docker creates `identity_db` and `auth_db` with their own logins.
- Ids are UUIDs. Cross-service ids (`user_id` in `auth_db`) are plain columns, not foreign keys.

### 5.8 Scaling

- All three services are stateless; state lives in PostgreSQL and in the token itself.
- The outbox relay runs in every replica and claims rows with `FOR UPDATE SKIP LOCKED`, so replicas
  never publish the same row twice.
- JWKS is cached in each process; a key rotation is picked up on the first unknown `kid`.

### 5.9 Testing (test-first)

| Level | Tool | What |
| --- | --- | --- |
| Unit | Jest | token signing and claims, refresh rotation and reuse detection, password hashing and lockout, invite rules, route table, guards |
| Integration | Jest + a real PostgreSQL | repositories, transactions, outbox rows written with the data, migrations |
| End-to-end | Jest + Fastify `inject` and real gRPC between the services | login → refresh → logout through the gateway; invite → accept → login; disabled user cannot refresh |

Coverage target: 90% lines on `apps/*/src` domain code. Lint with ESLint and Prettier; TypeScript
`strict`.

### 5.10 Docker

- `deploy/Dockerfile` (multi-stage, `APP` arg) as in the architecture doc.
- `docker-compose.yml`: nginx load balancer (port 80 only), api-gateway, auth-service,
  identity-service, PostgreSQL 16, Kafka (single node, KRaft), Kafka UI is not included.
- `.env.example` committed, `.env` ignored.

## 6. Decisions made by the builder (check these)

1. Refresh tokens last 7 days: an httpOnly cookie for the web app, the JSON body for mobile.
2. TypeORM for PostgreSQL (the doc allowed TypeORM or Prisma; TypeORM fits Nest's dependency
   injection and per-service migrations best).
3. argon2id for passwords; lockout 5 tries / 15 minutes.
4. Bootstrap super admin from env, since there is no admin-service yet.
5. Invite and auth paths keep the architecture doc's `/api/v1/auth/...` names; the gateway sends
   invite paths to identity and token paths to auth.
6. MFA left for later.
7. Up to 1 hour before a disable or logout fully cuts off an access token (section 5.3).
8. Locked and disabled accounts get the same 401 as a wrong password.
9. Invites are created with a dev script until admin-service exists.
10. Seeded role permissions as in section 5.4.

## 7. Changes to the architecture doc

- Add auth-service to the services table, request path table, diagrams, compose and env.
- Add `auth_db` (refresh_tokens, outbox) to the database layout; PostgreSQL goes to
  seven databases.
- Move `refresh_tokens` from `identity_db` to `auth_db`; `JWKS_URL` points at auth-service.
- `audit.event` publishers gain auth-service.
