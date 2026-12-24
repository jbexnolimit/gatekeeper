use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::json;
use std::env;
use tower::ServiceExt;

#[tokio::test]
async fn health_check_returns_ok() {
    dotenvy::dotenv().ok();

    let database_url =
        env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set in .env");

    let pool = gatekeeper::db::create_pool(&database_url)
        .await
        .expect("test database connection should succeed");

    let response = gatekeeper::app(pool)
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let request_id = response
        .headers()
        .get("x-request-id")
        .expect("response should include a request ID")
        .to_str()
        .expect("request ID should be valid text");
    uuid::Uuid::parse_str(request_id).expect("request ID should be a UUID");

    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

    let actual: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(
        actual,
        json!({
            "status": "ok",
            "service": "gatekeeper"
        })
    );
}

#[tokio::test]
async fn request_id_is_replaced_when_client_supplies_one() {
    dotenvy::dotenv().ok();

    let database_url =
        env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set in .env");

    let pool = gatekeeper::db::create_pool(&database_url)
        .await
        .expect("test database connection should succeed");

    let response = gatekeeper::app(pool)
        .oneshot(
            Request::builder()
                .uri("/health?token=must-not-appear-in-tracing")
                .header("x-request-id", "client-controlled-id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let request_id = response
        .headers()
        .get("x-request-id")
        .expect("response should include a request ID")
        .to_str()
        .expect("request ID should be valid text");

    assert_ne!(request_id, "client-controlled-id");
    uuid::Uuid::parse_str(request_id).expect("request ID should be a server-generated UUID");
}
