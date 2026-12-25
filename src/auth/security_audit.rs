use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{AppState, auth::authorization::authorize};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 100;

pub fn router() -> Router<AppState> {
    Router::new().route("/audit-events", get(list_audit_events))
}

#[derive(Debug, Deserialize)]
struct AuditEventQuery {
    limit: Option<u32>,
    offset: Option<u32>,
    event_type: Option<String>,
    actor_user_id: Option<String>,
    target_user_id: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Debug, Serialize, FromRow)]
struct AuditEvent {
    id: Uuid,
    occurred_at: DateTime<Utc>,
    event_type: String,
    actor_user_id: Option<Uuid>,
    target_user_id: Option<Uuid>,
    target_role_id: Option<Uuid>,
    request_id: Option<Uuid>,
    metadata: Value,
}

fn invalid_query() -> (StatusCode, Json<Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "invalid_audit_event_query",
            "message": "Provide valid filters, RFC 3339 timestamps, and a limit between 1 and 100."
        })),
    )
}

fn parse_uuid(value: &Option<String>) -> Result<Option<Uuid>, (StatusCode, Json<Value>)> {
    value
        .as_deref()
        .map(|value| Uuid::parse_str(value).map_err(|_| invalid_query()))
        .transpose()
}

fn parse_timestamp(
    value: &Option<String>,
) -> Result<Option<DateTime<Utc>>, (StatusCode, Json<Value>)> {
    value
        .as_deref()
        .map(|value| {
            DateTime::parse_from_rfc3339(value)
                .map(|timestamp| timestamp.with_timezone(&Utc))
                .map_err(|_| invalid_query())
        })
        .transpose()
}

async fn list_audit_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditEventQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    authorize(&state, &headers, "security_audit.read").await?;

    let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
    let offset = query.offset.unwrap_or(0);

    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(invalid_query());
    }

    if query
        .event_type
        .as_deref()
        .is_some_and(|value| value.trim() != value || value.is_empty() || value.len() > 100)
    {
        return Err(invalid_query());
    }

    let actor_user_id = parse_uuid(&query.actor_user_id)?;
    let target_user_id = parse_uuid(&query.target_user_id)?;
    let from = parse_timestamp(&query.from)?;
    let to = parse_timestamp(&query.to)?;

    if let (Some(from_value), Some(to_value)) = (from.as_ref(), to.as_ref())
        && from_value > to_value
    {
        return Err(invalid_query());
    }

    let fetch_limit = i64::from(limit) + 1;
    let rows = sqlx::query_as::<_, AuditEvent>(
        "SELECT id, occurred_at, event_type, actor_user_id, target_user_id,
                target_role_id, request_id, metadata
         FROM security_audit_events
         WHERE ($1::text IS NULL OR event_type = $1)
           AND ($2::uuid IS NULL OR actor_user_id = $2)
           AND ($3::uuid IS NULL OR target_user_id = $3)
           AND ($4::timestamptz IS NULL OR occurred_at >= $4)
           AND ($5::timestamptz IS NULL OR occurred_at <= $5)
         ORDER BY occurred_at DESC, id DESC
         LIMIT $6 OFFSET $7",
    )
    .bind(query.event_type.as_deref())
    .bind(actor_user_id)
    .bind(target_user_id)
    .bind(from)
    .bind(to)
    .bind(fetch_limit)
    .bind(i64::from(offset))
    .fetch_all(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(
            operation = "security_audit_event_lookup",
            error = %error,
            "Database operation failed"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "audit_events_lookup_failed"})),
        )
    })?;

    let has_more = rows.len() > limit as usize;
    let events: Vec<AuditEvent> = rows.into_iter().take(limit as usize).collect();

    Ok(Json(json!({
        "events": events,
        "limit": limit,
        "offset": offset,
        "has_more": has_more
    })))
}
