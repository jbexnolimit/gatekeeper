use sqlx::PgPool;
use std::{env, error::Error};
use uuid::Uuid;

const PERMISSION_KEY: &str = "hookrelay.platform_admin";
const ROLE_NAME: &str = "hookrelay_platform_super_admin";
const ROLE_DESCRIPTION: &str = "HookRelay Platform Super Admin role";
const PERMISSION_DESCRIPTION: &str = "Manage HookRelay platform administration";

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    dotenvy::dotenv().ok();

    let mut args = env::args().skip(1);
    let action = args.next().ok_or(
        "Usage: cargo run --bin hookrelay_platform_admin -- <grant|revoke> <existing-user-email>",
    )?;
    let email = args.next().ok_or(
        "Usage: cargo run --bin hookrelay_platform_admin -- <grant|revoke> <existing-user-email>",
    )?;

    if args.next().is_some() {
        return Err("Unexpected extra arguments.".into());
    }

    if !matches!(action.as_str(), "grant" | "revoke") {
        return Err("Action must be either 'grant' or 'revoke'.".into());
    }

    if email.trim().is_empty() || email.len() > 255 {
        return Err("A valid existing user's email is required.".into());
    }

    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set in .env");
    let pool = gatekeeper::db::create_pool(&database_url).await?;

    match action.as_str() {
        "grant" => grant_platform_admin(&pool, &email).await?,
        "revoke" => revoke_platform_admin(&pool, &email).await?,
        _ => unreachable!(),
    }

    println!("HookRelay platform-admin {action} operation completed for {email}.");
    Ok(())
}

async fn grant_platform_admin(pool: &PgPool, email: &str) -> Result<(), Box<dyn Error>> {
    let mut tx = pool.begin().await?;

    // Lock the target user row and require an active account.
    let user_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM users
         WHERE lower(email) = lower($1) AND is_active = TRUE
         FOR UPDATE",
    )
    .bind(email.trim())
    .fetch_optional(&mut *tx)
    .await?;

    let user_id = user_id
        .ok_or("Active user not found. Register the account and ensure it is active first.")?;

    let permission_id: Uuid = sqlx::query_scalar(
        "INSERT INTO permissions (key, description)
         VALUES ($1, $2)
         ON CONFLICT (key) DO UPDATE
         SET description = COALESCE(permissions.description, EXCLUDED.description)
         RETURNING id",
    )
    .bind(PERMISSION_KEY)
    .bind(PERMISSION_DESCRIPTION)
    .fetch_one(&mut *tx)
    .await?;

    // Never turn a pre-existing general-purpose role into a platform-admin
    // role if it has other users or unrelated permissions attached.
    let existing_role_id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM roles WHERE name = $1")
        .bind(ROLE_NAME)
        .fetch_optional(&mut *tx)
        .await?;

    if let Some(existing_role_id) = existing_role_id {
        let other_user_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_roles
             WHERE role_id = $1 AND user_id <> $2",
        )
        .bind(existing_role_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;

        let unrelated_permission_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM role_permissions rp
             JOIN permissions p ON p.id = rp.permission_id
             WHERE rp.role_id = $1 AND p.key <> $2",
        )
        .bind(existing_role_id)
        .bind(PERMISSION_KEY)
        .fetch_one(&mut *tx)
        .await?;

        if other_user_count > 0 || unrelated_permission_count > 0 {
            return Err(
                "Refusing to reuse the platform-admin role: it has other user assignments or unrelated permissions."
                    .into(),
            );
        }
    }

    let role_id: Uuid = sqlx::query_scalar(
        "INSERT INTO roles (name, description)
         VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE
         SET description = COALESCE(roles.description, EXCLUDED.description)
         RETURNING id",
    )
    .bind(ROLE_NAME)
    .bind(ROLE_DESCRIPTION)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id)
         VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(role_id)
    .bind(permission_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO user_roles (user_id, role_id)
         VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(user_id)
    .bind(role_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

async fn revoke_platform_admin(pool: &PgPool, email: &str) -> Result<(), Box<dyn Error>> {
    let mut tx = pool.begin().await?;

    // Lock the user row so concurrent operations for this user serialize.
    let user_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM users
         WHERE lower(email) = lower($1)
         FOR UPDATE",
    )
    .bind(email.trim())
    .fetch_optional(&mut *tx)
    .await?;

    let user_id = user_id.ok_or("User not found.")?;

    // Revocation must not create a role or change the user's other roles.
    let role_id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM roles WHERE name = $1")
        .bind(ROLE_NAME)
        .fetch_optional(&mut *tx)
        .await?;

    if let Some(role_id) = role_id {
        sqlx::query(
            "DELETE FROM user_roles
             WHERE user_id = $1 AND role_id = $2",
        )
        .bind(user_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(())
}
