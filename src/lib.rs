pub mod auth;
pub mod db;

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower_http::trace::{DefaultOnResponse, TraceLayer};

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
}

pub fn app(pool: PgPool) -> Router {
    let state = AppState { db: pool };

    Router::new()
        .route("/health", get(health_check))
        .route("/ready", get(readiness_check))
        .nest("/api/auth", auth::routes::router())
        .nest("/api/rbac", auth::rbac::router())
        .nest("/api/security", auth::security_audit::router())
        .with_state(state)
        .layer(
            TraceLayer::new_for_http()
                .on_response(DefaultOnResponse::new().level(tracing::Level::INFO))
                .make_span_with(|request: &Request<Body>| {
                    let request_id = request
                        .headers()
                        .get("x-request-id")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("missing");

                    tracing::info_span!(
                        "http_request",
                        method = %request.method(),
                        path = %request.uri().path(),
                        request_id = %request_id,
                    )
                }),
        )
        .layer(middleware::from_fn(add_request_id))
}

async fn add_request_id(request: Request<Body>, next: Next) -> Response {
    let request_id = uuid::Uuid::new_v4().to_string();
    let request_id =
        HeaderValue::from_str(&request_id).expect("UUID request IDs are valid HTTP header values");

    let mut request = request;
    request
        .headers_mut()
        .insert("x-request-id", request_id.clone());

    let mut response = next.run(request).await;
    response.headers_mut().insert("x-request-id", request_id);
    response
}

async fn health_check() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "gatekeeper"
    }))
}

async fn readiness_check(
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    sqlx::query("SELECT 1")
        .execute(&state.db)
        .await
        .map_err(|error| {
            tracing::error!(operation = "readiness_database_check", error = %error, "Database operation failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "status": "not_ready",
                    "service": "gatekeeper",
                    "reason": "database_unavailable"
                })),
            )
        })?;

    Ok(Json(json!({
        "status": "ready",
        "service": "gatekeeper",
        "database": "connected"
    })))
}
