use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use validator::Validate;

use crate::{
    AppState,
    auth::audit,
    auth::password::{hash_password, verify_password_for_login},
    auth::refresh_token::{generate_refresh_token, hash_refresh_token},
    auth::token::{create_access_token, validate_access_token},
};

const REFRESH_TOKEN_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Debug, Deserialize, Validate)]
pub struct RegisterRequest {
    #[validate(email)]
    pub email: String,

    #[validate(length(min = 8, max = 128))]
    pub password: String,
}

#[derive(Debug, Deserialize, Validate)]
pub struct LoginRequest {
    #[validate(email)]
    pub email: String,

    #[validate(length(min = 1, max = 128))]
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct RefreshTokenRequest {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeRequest {
    pub permission: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/refresh", post(refresh))
        .route("/logout", post(logout))
        .route("/permission-check", get(permission_check))
        .route("/authorize", post(authorize_permission))
        .route("/me", axum::routing::get(me))
        .route("/users/{user_id}", get(user_details))
}

async fn register(
    State(state): State<AppState>,
    Json(payload): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    payload.validate().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_request",
                "message": "Provide a valid email and a password between 8 and 128 characters."
            })),
        )
    })?;

    let email = payload.email.trim().to_lowercase();

    let password_hash = hash_password(&payload.password).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": "password_hashing_failed"
            })),
        )
    })?;

    let result = sqlx::query(
        "INSERT INTO users (email, password_hash) \
         VALUES ($1, $2) \
         RETURNING id, email, is_active, created_at",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&state.db)
    .await;

    match result {
        Ok(row) => {
            let id: uuid::Uuid = row.get("id");
            let email: String = row.get("email");
            let is_active: bool = row.get("is_active");
            let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");

            Ok((
                StatusCode::CREATED,
                Json(json!({
                    "id": id,
                    "email": email,
                    "is_active": is_active,
                    "created_at": created_at
                })),
            ))
        }
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("23505") => Err((
            StatusCode::CONFLICT,
            Json(json!({
                "error": "email_already_exists",
                "message": "An account with this email already exists."
            })),
        )),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": "registration_failed"
            })),
        )),
    }
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    payload.validate().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_request",
                "message": "Provide a valid email and password."
            })),
        )
    })?;

    let email = payload.email.trim().to_lowercase();

    let retry_after = login_blocked_for(&state.db, &email).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "login_failed"})),
        )
    })?;

    if let Some(seconds) = retry_after {
        record_login_audit(
            &state,
            &headers,
            "auth.login.rate_limited",
            None,
            None,
            json!({"retry_after_seconds": seconds}),
        )
        .await?;
        return Err(login_rate_limit_error(seconds));
    }

    let row = sqlx::query("SELECT id, password_hash, is_active FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "login_failed"})),
            )
        })?;

    let Some(row) = row else {
        let _ = verify_password_for_login(&payload.password, None);

        record_failed_login(&state.db, &email).await.map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "login_failed"})),
            )
        })?;

        record_login_audit(
            &state,
            &headers,
            "auth.login.failure",
            None,
            None,
            json!({"reason": "invalid_credentials"}),
        )
        .await?;
        return Err(authentication_error());
    };

    let user_id: uuid::Uuid = row.get("id");
    let password_hash: String = row.get("password_hash");
    let is_active: bool = row.get("is_active");

    let password_matches = verify_password_for_login(&payload.password, Some(&password_hash));

    if !password_matches || !is_active {
        record_failed_login(&state.db, &email).await.map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "login_failed"})),
            )
        })?;

        record_login_audit(
            &state,
            &headers,
            "auth.login.failure",
            None,
            Some(user_id),
            json!({"reason": "invalid_credentials"}),
        )
        .await?;
        return Err(authentication_error());
    }

    sqlx::query("DELETE FROM login_rate_limits WHERE email = $1")
        .bind(&email)
        .execute(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "login_failed"})),
            )
        })?;

    let secret = std::env::var("JWT_SECRET").map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "authentication_configuration_error"})),
        )
    })?;

    let access_token = create_access_token(user_id, &secret).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "token_creation_failed"})),
        )
    })?;

    let refresh_token = generate_refresh_token();
    let refresh_token_hash = hash_refresh_token(&refresh_token);

    let mut tx = state.db.begin().await.map_err(|error| {
        tracing::error!(operation = "login_transaction", error = %error, "Database operation failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "login_failed"})),
        )
    })?;

    let refresh_expiry = sqlx::query(
        "INSERT INTO refresh_tokens (user_id, token_hash, expires_at) \
        VALUES ($1, $2, NOW() + ($3 * INTERVAL '1 second'))",
    )
    .bind(user_id)
    .bind(&refresh_token_hash)
    .bind(REFRESH_TOKEN_TTL_SECONDS)
    .execute(&mut *tx)
    .await;

    if let Err(error) = refresh_expiry {
        tracing::error!(operation = "refresh_token_insert", error = %error, "Database operation failed");
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "refresh_token_creation_failed"})),
        ));
    }

    audit::record_event_in_transaction(
        &mut tx,
        "auth.login.success",
        Some(user_id),
        Some(user_id),
        None,
        audit::request_id(&headers),
        json!({}),
    )
    .await
    .map_err(|error| {
        tracing::error!(
            operation = "security_audit_write",
            event_type = "auth.login.success",
            error = %error,
            "Failed to persist security audit event"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "login_failed"})),
        )
    })?;

    tx.commit().await.map_err(|error| {
        tracing::error!(operation = "login_transaction_commit", error = %error, "Database operation failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "login_failed"})),
        )
    })?;

    Ok(Json(json!({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "expires_in": 900,
        "refresh_expires_in": REFRESH_TOKEN_TTL_SECONDS
    })))
}

async fn record_login_audit(
    state: &AppState,
    headers: &HeaderMap,
    event_type: &str,
    actor_user_id: Option<uuid::Uuid>,
    target_user_id: Option<uuid::Uuid>,
    metadata: Value,
) -> Result<(), (StatusCode, Json<Value>)> {
    audit::record_event(
        &state.db,
        event_type,
        actor_user_id,
        target_user_id,
        None,
        audit::request_id(headers),
        metadata,
    )
    .await
    .map_err(|error| {
        tracing::error!(
            operation = "security_audit_write",
            event_type,
            error = %error,
            "Failed to persist security audit event"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "login_failed"})),
        )
    })
}

async fn record_refresh_failure(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<Value>)> {
    audit::record_event(
        &state.db,
        "auth.refresh.failure",
        None,
        None,
        None,
        audit::request_id(headers),
        json!({"reason": "invalid_refresh_token"}),
    )
    .await
    .map_err(|error| {
        tracing::error!(
            operation = "security_audit_write",
            event_type = "auth.refresh.failure",
            error = %error,
            "Failed to persist security audit event"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "refresh_failed"})),
        )
    })
}

async fn refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RefreshTokenRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if payload.refresh_token.trim().is_empty() {
        record_refresh_failure(&state, &headers).await?;
        return Err(refresh_token_error());
    }

    let old_hash = hash_refresh_token(&payload.refresh_token);
    let mut tx = state.db.begin().await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "refresh_failed"})),
        )
    })?;

    let row = sqlx::query(
        "SELECT rt.id, rt.user_id \
         FROM refresh_tokens rt \
         JOIN users u ON u.id = rt.user_id \
         WHERE rt.token_hash = $1 \
           AND rt.revoked_at IS NULL \
           AND rt.expires_at > NOW() \
           AND u.is_active = TRUE \
         FOR UPDATE OF rt",
    )
    .bind(&old_hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "refresh_failed"})),
        )
    })?;

    let Some(row) = row else {
        tx.rollback().await.map_err(|error| {
            tracing::error!(operation = "refresh_failure_rollback", error = %error, "Database operation failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "refresh_failed"})),
            )
        })?;
        record_refresh_failure(&state, &headers).await?;
        return Err(refresh_token_error());
    };

    let old_id: uuid::Uuid = row.get("id");
    let user_id: uuid::Uuid = row.get("user_id");

    let secret = std::env::var("JWT_SECRET").map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "authentication_configuration_error"})),
        )
    })?;

    let access_token = create_access_token(user_id, &secret).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "token_creation_failed"})),
        )
    })?;

    let new_refresh_token = generate_refresh_token();
    let new_hash = hash_refresh_token(&new_refresh_token);

    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW() \
         WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(old_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "refresh_failed"})),
        )
    })?;

    sqlx::query(
        "INSERT INTO refresh_tokens (user_id, token_hash, expires_at) \
         VALUES ($1, $2, NOW() + ($3 * INTERVAL '1 second'))",
    )
    .bind(user_id)
    .bind(&new_hash)
    .bind(REFRESH_TOKEN_TTL_SECONDS)
    .execute(&mut *tx)
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "refresh_failed"})),
        )
    })?;

    audit::record_event_in_transaction(
        &mut tx,
        "auth.refresh.success",
        Some(user_id),
        Some(user_id),
        None,
        audit::request_id(&headers),
        json!({}),
    )
    .await
    .map_err(|error| {
        tracing::error!(
            operation = "security_audit_write",
            event_type = "auth.refresh.success",
            error = %error,
            "Failed to persist security audit event"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "refresh_failed"})),
        )
    })?;

    tx.commit().await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "refresh_failed"})),
        )
    })?;

    Ok(Json(json!({
        "access_token": access_token,
        "refresh_token": new_refresh_token,
        "token_type": "Bearer",
        "expires_in": 900,
        "refresh_expires_in": REFRESH_TOKEN_TTL_SECONDS
    })))
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LogoutRequest>,
) -> Result<StatusCode, (StatusCode, Json<Value>)> {
    if payload.refresh_token.trim().is_empty() {
        return Err(refresh_token_error());
    }

    let token_hash = hash_refresh_token(&payload.refresh_token);

    let mut tx = state.db.begin().await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "logout_failed"})),
        )
    })?;

    let revoked_user_id = sqlx::query_scalar::<_, uuid::Uuid>(
        "UPDATE refresh_tokens SET revoked_at = NOW() \
         WHERE token_hash = $1 AND revoked_at IS NULL \
         RETURNING user_id",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "logout_failed"})),
        )
    })?;

    if let Some(user_id) = revoked_user_id {
        audit::record_event_in_transaction(
            &mut tx,
            "auth.logout.success",
            Some(user_id),
            Some(user_id),
            None,
            audit::request_id(&headers),
            json!({}),
        )
        .await
        .map_err(|error| {
            tracing::error!(
                operation = "security_audit_write",
                event_type = "auth.logout.success",
                error = %error,
                "Failed to persist security audit event"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "logout_failed"})),
            )
        })?;
    }

    tx.commit().await.map_err(|error| {
        tracing::error!(operation = "logout_transaction_commit", error = %error, "Database operation failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "logout_failed"})),
        )
    })?;

    Ok(StatusCode::NO_CONTENT)
}

fn refresh_token_error() -> (StatusCode, Json<Value>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "invalid_refresh_token",
            "message": "The refresh token is invalid, expired, or revoked."
        })),
    )
}

fn authentication_error() -> (StatusCode, Json<Value>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "invalid_credentials",
            "message": "Invalid email or password."
        })),
    )
}

async fn me(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "unauthorized",
                "message": "A valid bearer token is required."
            })),
        )
    };

    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or_else(unauthorized)?;

    let secret = std::env::var("JWT_SECRET").map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "authentication_configuration_error"})),
        )
    })?;

    let claims = validate_access_token(token, &secret).map_err(|_| unauthorized())?;

    let user_id = uuid::Uuid::parse_str(&claims.sub).map_err(|_| unauthorized())?;

    let row = sqlx::query("SELECT id, email, is_active, created_at FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "user_lookup_failed"})),
            )
        })?;

    let Some(row) = row else {
        return Err(unauthorized());
    };

    let is_active: bool = row.get("is_active");

    if !is_active {
        return Err(unauthorized());
    }

    Ok(Json(json!({
        "id": row.get::<uuid::Uuid, _>("id"),
        "email": row.get::<String, _>("email"),
        "is_active": is_active,
        "created_at": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at")
    })))
}

async fn user_details(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<uuid::Uuid>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    crate::auth::authorization::authorize(&state, &headers, "hookrelay.platform_admin").await?;

    let row =
        sqlx::query("SELECT id, email, is_active FROM users WHERE id = $1 AND is_active = TRUE")
            .bind(user_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "user_lookup_failed"})),
                )
            })?;

    let Some(row) = row else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": "user_not_found"})),
        ));
    };

    Ok(Json(json!({
        "id": row.get::<uuid::Uuid, _>("id"),
        "email": row.get::<String, _>("email"),
        "is_active": row.get::<bool, _>("is_active")
    })))
}

async fn permission_check(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user = crate::auth::authorization::authorize(&state, &headers, "users.read").await?;

    Ok(Json(json!({
        "message": "Permission granted.",
        "user_id": user.id,
        "permission": "users.read"
    })))
}

async fn authorize_permission(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<AuthorizeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if payload.permission.is_empty()
        || payload.permission.trim() != payload.permission
        || payload.permission.len() > 128
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_request",
                "message": "Provide a valid permission key."
            })),
        ));
    }

    let user = crate::auth::authorization::authorize(&state, &headers, &payload.permission).await?;

    Ok(Json(json!({
        "allowed": true,
        "message": "Permission granted.",
        "user_id": user.id,
        "permission": payload.permission
    })))
}

const DEFAULT_LOGIN_MAX_FAILED_ATTEMPTS: i32 = 5;
const DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECONDS: i64 = 900;
const DEFAULT_LOGIN_RATE_LIMIT_COOLDOWN_SECONDS: i64 = 900;

const MIN_LOGIN_MAX_FAILED_ATTEMPTS: i32 = 1;
const MAX_LOGIN_MAX_FAILED_ATTEMPTS: i32 = 100;
const MIN_LOGIN_RATE_LIMIT_SECONDS: i64 = 1;
const MAX_LOGIN_RATE_LIMIT_SECONDS: i64 = 86_400;

fn login_rate_limit_setting<T>(name: &str, default: T, min: T, max: T) -> T
where
    T: std::str::FromStr + PartialOrd,
{
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<T>().ok())
        .filter(|value| *value >= min && *value <= max)
        .unwrap_or(default)
}

async fn login_blocked_for(pool: &sqlx::PgPool, email: &str) -> Result<Option<i64>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT GREATEST(
            1,
            CEIL(EXTRACT(EPOCH FROM (blocked_until - NOW())))::BIGINT
         ) AS retry_after
         FROM login_rate_limits
         WHERE email = $1 AND blocked_until > NOW()",
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|row| row.get::<i64, _>("retry_after")))
}

async fn record_failed_login(pool: &sqlx::PgPool, email: &str) -> Result<(), sqlx::Error> {
    let max_attempts = login_rate_limit_setting(
        "LOGIN_MAX_FAILED_ATTEMPTS",
        DEFAULT_LOGIN_MAX_FAILED_ATTEMPTS,
        MIN_LOGIN_MAX_FAILED_ATTEMPTS,
        MAX_LOGIN_MAX_FAILED_ATTEMPTS,
    );
    let window_seconds = login_rate_limit_setting(
        "LOGIN_RATE_LIMIT_WINDOW_SECONDS",
        DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECONDS,
        MIN_LOGIN_RATE_LIMIT_SECONDS,
        MAX_LOGIN_RATE_LIMIT_SECONDS,
    );
    let cooldown_seconds = login_rate_limit_setting(
        "LOGIN_RATE_LIMIT_COOLDOWN_SECONDS",
        DEFAULT_LOGIN_RATE_LIMIT_COOLDOWN_SECONDS,
        MIN_LOGIN_RATE_LIMIT_SECONDS,
        MAX_LOGIN_RATE_LIMIT_SECONDS,
    );

    sqlx::query(
        "INSERT INTO login_rate_limits (
            email, failed_attempts, window_started_at, blocked_until, updated_at
        )
        VALUES (
            $1, 1, NOW(),
            CASE WHEN $2 <= 1
                THEN NOW() + ($3 * INTERVAL '1 second')
                ELSE NULL
            END,
            NOW()
        )
        ON CONFLICT (email) DO UPDATE SET
            failed_attempts = CASE
                WHEN login_rate_limits.window_started_at
                        <= NOW() - ($4 * INTERVAL '1 second')
                OR (
                        login_rate_limits.blocked_until IS NOT NULL
                        AND login_rate_limits.blocked_until <= NOW()
                )
                THEN 1
                ELSE login_rate_limits.failed_attempts + 1
            END,
            window_started_at = CASE
                WHEN login_rate_limits.window_started_at
                        <= NOW() - ($4 * INTERVAL '1 second')
                OR (
                        login_rate_limits.blocked_until IS NOT NULL
                        AND login_rate_limits.blocked_until <= NOW()
                )
                THEN NOW()
                ELSE login_rate_limits.window_started_at
            END,
            blocked_until = CASE
                WHEN (
                    CASE
                        WHEN login_rate_limits.window_started_at
                                <= NOW() - ($4 * INTERVAL '1 second')
                        OR (
                                login_rate_limits.blocked_until IS NOT NULL
                                AND login_rate_limits.blocked_until <= NOW()
                        )
                        THEN 1
                        ELSE login_rate_limits.failed_attempts + 1
                    END
                ) >= $2
                THEN NOW() + ($3 * INTERVAL '1 second')
                ELSE NULL
            END,
            updated_at = NOW()",
    )
    .bind(email)
    .bind(max_attempts)
    .bind(cooldown_seconds)
    .bind(window_seconds)
    .execute(pool)
    .await?;

    Ok(())
}

fn login_rate_limit_error(retry_after_seconds: i64) -> (StatusCode, Json<Value>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "error": "too_many_login_attempts",
            "message": "Too many failed login attempts. Please try again later.",
            "retry_after_seconds": retry_after_seconds
        })),
    )
}
