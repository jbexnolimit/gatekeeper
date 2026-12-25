# Gatekeeper

A REST API for authentication and role-based access control (RBAC), built with Rust, Axum, Tokio, and PostgreSQL.

Gatekeeper is a backend portfolio project focused on secure authentication, permission management, and maintainable API design.

## Features

- **Authentication** — User registration and login with Argon2 password hashing.
- **JWT authentication** — Short-lived access tokens using HS256.
- **Refresh tokens** — Refresh-token rotation and logout support.
- **Role-based access control** — Manage roles, permissions, and user-role assignments.
- **Permission enforcement** — Protect API endpoints based on assigned permissions.
- **PostgreSQL** — Relational storage for users, roles, permissions, and refresh tokens.
- **Database migrations** — SQLx checks and applies pending migrations at application startup.
- **Security audit events** — Persist authentication outcomes and RBAC assignment changes with actor/target attribution and request correlation where available.
- **Automated testing** — Unit tests and integration tests for authentication, health checks, RBAC, and security audit persistence.

## Tech Stack

- Rust
- Axum
- Tokio
- PostgreSQL
- SQLx
- JSON Web Tokens (JWT)
- Argon2
- Cargo

## Requirements

Install the following before running the project:

- Rust and Cargo
- PostgreSQL, for host-based development
- Git
- Docker Engine and the Docker Compose plugin, for containerized development

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/jbexnolimit/gatekeeper.git
cd gatekeeper
```

### 2. Configure environment variables

Create a `.env` file in the project root:

```env
BIND_ADDR=127.0.0.1:8001
DATABASE_URL=postgresql://gatekeeper_user:YOUR_PASSWORD@localhost:5433/gatekeeper
JWT_SECRET=replace-with-a-random-secret
TEST_DATABASE_URL=postgresql://gatekeeper_user:YOUR_PASSWORD@localhost:5433/gatekeeper_test
```

Update the database credentials and connection settings to match your local PostgreSQL configuration.

Keep `.env` private and never commit real credentials or secrets. The test database should be separate from the live development database.

### 3. Prepare the databases

Create the application database and test database in PostgreSQL, and ensure the configured database role has the necessary permissions.

The application uses SQLx migrations from the `migrations/` directory. Pending migrations are checked and applied when the server starts.

**Important:** Use a dedicated test database when running integration tests. Do not point `TEST_DATABASE_URL` at a database containing data you want to preserve.

### 4. Run the application

```bash
cargo run --bin gatekeeper
```

The API defaults to:

```text
http://127.0.0.1:8001
```

### 5. Check application health

Health check:

```bash
curl -i http://127.0.0.1:8001/health
```

Readiness check:

```bash
curl -i http://127.0.0.1:8001/ready
```

The readiness endpoint checks whether the application can connect to PostgreSQL.

### Docker Compose Setup

Docker Compose can run Gatekeeper and PostgreSQL in containers. Before starting, verify that `.env.docker` and `.env.postgres` exist and contain the settings required by `compose.yaml`. These ignored files are not generated automatically; keep credentials and secrets private.

Compose expects the external volume `orderrecon-local_postgres_data` and network `app_auth_shared`. Inspect them with `docker volume inspect orderrecon-local_postgres_data` and `docker network inspect app_auth_shared`. The volume may contain existing database data; do not remove or recreate it during setup.

Start with `docker compose up --build -d`, then inspect with `docker compose ps` and `docker compose logs --tail=100 gatekeeper`. The API is exposed at `127.0.0.1:8003` on the host and port `8001` in the container. Verify `/health` and `/ready` at `http://127.0.0.1:8003`. Gatekeeper checks and applies pending SQLx migrations at startup, so verify the target database first. Stop services with `docker compose down`; avoid `-v` or `--volumes` when preserving database data matters.

## API Endpoints

All endpoints return JSON unless otherwise indicated. Protected endpoints require a valid access token in the `Authorization` header.

### Authentication

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/register` | Register a user |
| POST | `/api/auth/login` | Authenticate a user |
| GET | `/api/auth/me` | Get the authenticated user's information |
| POST | `/api/auth/refresh` | Refresh access credentials |
| POST | `/api/auth/logout` | Log out and invalidate the refresh token |

| GET | `/api/auth/permission-check` | Check the `users.read` permission |

| POST | `/api/auth/authorize` | Check a requested permission for the authenticated user |

### Roles and Permissions

| Method | Endpoint | Required permission |
|---|---|---|
| GET | `/api/rbac/roles` | `roles.read` |
| POST | `/api/rbac/roles` | `roles.create` |
| GET | `/api/rbac/permissions` | `permissions.read` |
| POST | `/api/rbac/permissions` | `permissions.create` |
| GET | `/api/rbac/users/{user_id}/roles` | `roles.read` |
| POST | `/api/rbac/users/{user_id}/roles` | `roles.assign` |
| DELETE | `/api/rbac/users/{user_id}/roles/{role_id}` | `roles.assign` |
| GET | `/api/rbac/roles/{role_id}/permissions` | `permissions.read` |
| POST | `/api/rbac/roles/{role_id}/permissions` | `permissions.assign` |
| DELETE | `/api/rbac/roles/{role_id}/permissions/{permission_id}` | `permissions.assign` |

Protected endpoints require authentication and the corresponding permission. Assignment endpoints modify the relationship between existing records; they do not delete the underlying users, roles, or permissions.

## Security Audit Events

Gatekeeper records security-relevant events in the `security_audit_events` PostgreSQL table. The audit foundation covers:

- Authentication: `auth.login.success`, `auth.login.failure`, `auth.login.rate_limited`, `auth.refresh.success`, `auth.refresh.failure`, and `auth.logout.success`.
- RBAC changes: `rbac.role.assigned`, `rbac.role.removed`, `rbac.permission.assigned`, and `rbac.permission.removed`.

Each event includes its timestamp, event type, JSON metadata, and optional actor user, target user, target role, and request ID fields. Anonymous authentication failures have no authenticated actor. Where practical, audit writes share a database transaction with the state change they record, so a failed audit write prevents that transaction from committing.

Audit metadata must not contain passwords, password hashes, access tokens, or refresh tokens. Failure events use generic reason metadata rather than storing submitted credentials. The migration is managed through SQLx and is applied as a pending migration when the application starts; verify the target database before starting the service.

Authorized operators can read audit events through `GET /api/security/audit-events`, which requires the `security_audit.read` permission. The permission is seeded by `20261226000000_seed_security_audit_read_permission.sql` and is not automatically assigned to any role.

Supported query parameters are `limit` (default 50, maximum 100), `offset` (default 0), `event_type`, `actor_user_id`, `target_user_id`, `from`, and `to`. UUID filters must be valid UUIDs; time filters must be RFC 3339 timestamps, and `from` cannot be later than `to`. Results are ordered newest first with a stable ID tie-breaker. The response contains `events`, `limit`, `offset`, and `has_more`. Invalid filters return HTTP 400; database failures return a generic error without exposing database details.

Audit metadata must not contain passwords, password hashes, access tokens, or refresh tokens. The read API returns the explicitly defined audit fields rather than arbitrary table columns. A retention job is not included in this milestone.

## Bootstrap Administrator

The project includes a `bootstrap_admin` binary for assigning the administrator role and its configured permissions to the existing `admin` user.

Run it when the database and admin user are ready:

```bash
cargo run --bin bootstrap_admin
```

Use this administrative operation carefully and only in an environment you intend to manage.

## Running Tests

Configure `TEST_DATABASE_URL` in `.env` to point to your dedicated test database, then run:

```bash
cargo test
```

The integration tests use `TEST_DATABASE_URL` rather than `DATABASE_URL`.

Run Clippy for additional checks:

```bash
cargo clippy --all-targets --all-features -- -D warnings
```

## Project Structure

```text
gatekeeper/
├── migrations/       # SQLx database migrations
├── src/
│   ├── auth/         # Authentication logic and handlers
│   ├── bin/          # Auxiliary binaries
│   ├── db.rs         # Database connection pool
│   ├── lib.rs        # Application state and router
│   └── main.rs       # Application entry point
├── tests/            # Integration tests
├── .env.example      # Environment variable template
├── Cargo.toml
└── README.md
```

## OrderRecon Integration

Gatekeeper provides authorization for the OrderRecon API. OrderRecon sends the caller's bearer access token and required permission to `POST /api/auth/authorize`. Gatekeeper validates the token, checks that the user is active, and loads current permissions from PostgreSQL.

The authorization request contains a permission key:

```json
{
  "permission": "orders.read"
}
```

Successful authorization returns `allowed: true`. Missing or invalid authentication returns HTTP 401; an authenticated user without the permission receives HTTP 403. OrderRecon fails closed when Gatekeeper is unavailable or returns an unexpected response.

OrderRecon uses these permission keys:

- `orders.read`, `orders.create`
- `payments.read`, `payments.import`
- `reconciliation.read`, `reconciliation.execute`
- `discrepancies.read`, `discrepancies.resolve`
- `reports.read`

The migration `20261027000000_seed_orderrecon_permissions.sql` inserts these permission records without duplicating existing keys. Run administrator bootstrap operations only against the intended database.

For local development, start Gatekeeper at its configured address (default `127.0.0.1:8001`) before testing authenticated OrderRecon routes. Keep both services on loopback for local-only use. For remote deployment, use HTTPS between services and protect secrets and database credentials.

## Integration Validation (2026-12-02)

Gatekeeper and OrderRecon completed a local integration validation on
2026-12-02.

### Automated verification

- `cargo test`: 82 tests passed, 0 failed.
- `cargo check --all-targets`: passed.
- OrderRecon `ORDERRECON_TEST_DATABASE=orderrecon_test cargo test`:
  55 tests passed, 0 failed.
- OrderRecon `cargo check --all-targets`: passed.

### Live integration checks

- Gatekeeper readiness returned HTTP 200 with PostgreSQL connected.
- OrderRecon health returned HTTP 200 with MongoDB connected.
- Authorization requests without a bearer token were rejected with HTTP 401.
- An authorized account successfully read OrderRecon orders (HTTP 200).
- An authenticated account without the required permission was denied
  (HTTP 403, `PERMISSION_DENIED`).
- With Gatekeeper stopped, an authenticated OrderRecon orders request
  returned HTTP 503 with `AUTHORIZATION_UNAVAILABLE`.
- After Gatekeeper restarted, readiness and health returned HTTP 200,
  and unauthenticated OrderRecon access remained blocked with HTTP 401.

These checks validate the tested local authentication, authorization,
fail-closed, and recovery paths. They are not a production security
certification. Review deployment configuration, HTTPS for remote service
communication, secret management, network exposure, monitoring, and
operational safeguards before production deployment.

Reproduce the automated checks from each repository root:

```bash
# Gatekeeper
cargo test
cargo check --all-targets

# OrderRecon
ORDERRECON_TEST_DATABASE=orderrecon_test cargo test
cargo check --all-targets
```

## Current Status

Gatekeeper currently includes authentication, refresh-token management, RBAC endpoints, database migrations, and automated tests.

The project includes authentication, refresh-token management, database-backed RBAC, and an authorization endpoint used by OrderRecon. Production deployment still requires environment-specific security review, secure transport for remote connections, monitoring, and appropriate abuse controls. Further improvements to documentation, security hardening, and production readiness remain planned.

## License

This project is licensed under the Apache License, Version 2.0.
You may obtain a copy of the License at:

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
either express or implied. See the License for the specific
language governing permissions and limitations under the License.

## HookRelay Platform Super Admin

HookRelay platform administration uses the reserved Gatekeeper permission
`hookrelay.platform_admin`. This permission is intended only for trusted platform
operators. Ordinary RBAC endpoints reject attempts to create, grant, or remove this
reserved permission through regular role-management operations.

The migration file
`migrations/20261215000000_seed_hookrelay_platform_admin.sql` seeds the permission.
Creating this file does not apply it to any database. Review the target database and
obtain explicit approval before applying migrations.

### Grant or revoke platform access

The `hookrelay_platform_admin` CLI grants or revokes the dedicated
`hookrelay_platform_super_admin` role for an existing Gatekeeper account identified
by email. Ensure the target account already exists and is active before granting.

```bash
# From the Gatekeeper repository, with DATABASE_URL configured for the intended DB:
cargo run --bin hookrelay_platform_admin -- grant admin@example.com

# Remove only the dedicated platform-admin role assignment:
cargo run --bin hookrelay_platform_admin -- revoke admin@example.com
```

Replace the example email with the exact intended account. These commands perform
database writes: inspect the resolved database target and obtain explicit approval
before running either command. Do not use an ordinary application administrator
role as a substitute for this dedicated permission.

The grant command refuses to reuse a role with unrelated permissions or other user
assignments. Revocation removes only the dedicated role assignment and leaves the
user's other roles intact. Treat platform-admin access as highly privileged and
grant it only to explicitly authorized operators.
