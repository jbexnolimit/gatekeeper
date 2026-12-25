use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::env;
use tower::ServiceExt;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    dotenvy::dotenv().ok();
    let database_url =
        env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set in .env");
    gatekeeper::db::create_pool(&database_url)
        .await
        .expect("test database connection should succeed")
}

async fn app_with_permission(permission: &str) -> (axum::Router, String, PgPool) {
    let pool = test_pool().await;
    let app = gatekeeper::app(pool.clone());
    let email = format!("{}@example.com", Uuid::new_v4());
    let password = "SecurityAuditTest123!";

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"email": email, "password": password}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let role_id: Uuid = sqlx::query_scalar("INSERT INTO roles (name) VALUES ($1) RETURNING id")
        .bind(format!("security-audit-test-{}", Uuid::new_v4()))
        .fetch_one(&pool)
        .await
        .unwrap();

    let permission_id: Uuid = sqlx::query_scalar(
        "INSERT INTO permissions (key) VALUES ($1) \
         ON CONFLICT (key) DO UPDATE SET key = EXCLUDED.key RETURNING id",
    )
    .bind(permission)
    .fetch_one(&pool)
    .await
    .unwrap();

    let user_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .unwrap();

    sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
        .bind(user_id)
        .bind(role_id)
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query("INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)")
        .bind(role_id)
        .bind(permission_id)
        .execute(&pool)
        .await
        .unwrap();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"email": email, "password": password}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let login: Value = serde_json::from_slice(&body).unwrap();
    let token = login["access_token"]
        .as_str()
        .expect("login should return an access token")
        .to_owned();

    (gatekeeper::app(pool.clone()), token, pool)
}

async fn get_events(
    app: axum::Router,
    token: Option<&str>,
    query: &str,
) -> axum::response::Response {
    let mut request = Request::builder().uri(format!("/api/security/audit-events{query}"));
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn audit_event_list_rejects_missing_token() {
    let pool = test_pool().await;
    let response = get_events(gatekeeper::app(pool), None, "").await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn audit_event_list_rejects_missing_permission() {
    let (app, token, _) = app_with_permission("security_audit.other").await;
    let response = get_events(app, Some(&token), "").await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn audit_event_list_filters_and_paginates_results() {
    let (app, token, pool) = app_with_permission("security_audit.read").await;
    let event_type = format!("test.audit.{}", Uuid::new_v4());

    for _ in 0..2 {
        sqlx::query("INSERT INTO security_audit_events (event_type, metadata) VALUES ($1, $2)")
            .bind(&event_type)
            .bind(json!({"source": "security_audit_integration_test"}))
            .execute(&pool)
            .await
            .unwrap();
    }

    let first = get_events(
        app.clone(),
        Some(&token),
        &format!("?event_type={event_type}&limit=1"),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let body = to_bytes(first.into_body(), usize::MAX).await.unwrap();
    let page: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(page["limit"], 1);
    assert_eq!(page["offset"], 0);
    assert_eq!(page["has_more"], true);
    assert_eq!(page["events"].as_array().unwrap().len(), 1);
    assert_eq!(page["events"][0]["event_type"], event_type);
    assert_eq!(
        page["events"][0]["metadata"]["source"],
        "security_audit_integration_test"
    );
    assert!(page["events"][0].get("password_hash").is_none());
    assert!(page["events"][0].get("access_token").is_none());

    let second = get_events(
        app,
        Some(&token),
        &format!("?event_type={event_type}&limit=1&offset=1"),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let body = to_bytes(second.into_body(), usize::MAX).await.unwrap();
    let page: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(page["offset"], 1);
    assert_eq!(page["has_more"], false);
    assert_eq!(page["events"].as_array().unwrap().len(), 1);
    assert_ne!(page["events"][0]["id"], json!(null));
}

#[tokio::test]
async fn audit_event_list_rejects_invalid_filters() {
    let (app, token, _) = app_with_permission("security_audit.read").await;

    for query in [
        "?limit=0",
        "?limit=101",
        "?actor_user_id=not-a-uuid",
        "?target_user_id=not-a-uuid",
        "?from=not-a-timestamp",
        "?from=2026-12-27T00%3A00%3A00Z&to=2026-12-26T00%3A00%3A00Z",
        "?event_type=%20bad",
    ] {
        let response = get_events(app.clone(), Some(&token), query).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "query should be rejected: {query}"
        );
    }
}
