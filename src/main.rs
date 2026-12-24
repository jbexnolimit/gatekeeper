use std::{env, net::SocketAddr};

use tokio::net::TcpListener;
use tracing::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    let jwt_secret = env::var("JWT_SECRET").map_err(|_| "JWT_SECRET must be set")?;
    gatekeeper::auth::token::validate_jwt_secret(&jwt_secret).map_err(std::io::Error::other)?;

    drop(jwt_secret);

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let addr: SocketAddr = env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8001".to_string())
        .parse()
        .map_err(|error| format!("BIND_ADDR must be a valid socket address: {error}"))?;

    let database_url = env::var("DATABASE_URL")
        .map_err(|_| "DATABASE_URL must be set in the environment or .env file")?;

    let pool = gatekeeper::db::create_pool(&database_url).await?;
    info!("Connected to PostgreSQL");

    sqlx::migrate!("./migrations").run(&pool).await?;
    info!("Database migrations checked successfully");

    let listener = TcpListener::bind(addr).await?;

    info!("Gatekeeper listening on {}", listener.local_addr()?);

    // Keep the pool available for future database-backed routes.

    axum::serve(listener, gatekeeper::app(pool))
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    info!("Gatekeeper shutdown complete");

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    info!("Shutdown signal received; draining in-flight requests");
}
