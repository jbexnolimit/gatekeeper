use axum::http::HeaderMap;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

pub fn request_id(headers: &HeaderMap) -> Option<Uuid> {
    headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value).ok())
}

pub async fn record_event(
    pool: &PgPool,
    event_type: &str,
    actor_user_id: Option<Uuid>,
    target_user_id: Option<Uuid>,
    target_role_id: Option<Uuid>,
    request_id: Option<Uuid>,
    metadata: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO security_audit_events
            (event_type, actor_user_id, target_user_id, target_role_id, request_id, metadata)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(event_type)
    .bind(actor_user_id)
    .bind(target_user_id)
    .bind(target_role_id)
    .bind(request_id)
    .bind(metadata)
    .execute(pool)
    .await?;

    Ok(())
}

pub async fn record_event_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor_user_id: Option<Uuid>,
    target_user_id: Option<Uuid>,
    target_role_id: Option<Uuid>,
    request_id: Option<Uuid>,
    metadata: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO security_audit_events
            (event_type, actor_user_id, target_user_id, target_role_id, request_id, metadata)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(event_type)
    .bind(actor_user_id)
    .bind(target_user_id)
    .bind(target_role_id)
    .bind(request_id)
    .bind(metadata)
    .execute(&mut **tx)
    .await?;

    Ok(())
}
