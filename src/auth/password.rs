use std::sync::OnceLock;

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};

static DUMMY_PASSWORD_HASH: OnceLock<String> = OnceLock::new();

pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let password_hash = Argon2::default()
        .hash_password(password.as_bytes())?
        .to_string();

    Ok(password_hash)
}

pub fn verify_password(
    password: &str,
    password_hash: &str,
) -> Result<bool, argon2::password_hash::Error> {
    let parsed_hash = PasswordHash::new(password_hash)?;

    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

pub fn verify_password_for_login(password: &str, password_hash: Option<&str>) -> bool {
    match password_hash {
        Some(hash) => verify_password(password, hash).unwrap_or(false),
        None => {
            let _ = verify_password(password, dummy_password_hash());
            false
        }
    }
}

fn dummy_password_hash() -> &'static str {
    DUMMY_PASSWORD_HASH
        .get_or_init(|| {
            hash_password("gatekeeper-dummy-password-never-used")
                .expect("dummy password hash generation should succeed")
        })
        .as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_can_be_verified() {
        let password = "TestPassword123!";
        let hash = hash_password(password).unwrap();

        assert_ne!(hash, password);
        assert!(verify_password(password, &hash).unwrap());
        assert!(!verify_password("WrongPassword123!", &hash).unwrap());
    }

    #[test]
    fn unknown_user_password_verification_uses_dummy_hash_and_fails() {
        assert!(!verify_password_for_login("TestPassword123!", None,));
        assert!(DUMMY_PASSWORD_HASH.get().is_some());
    }

    #[test]
    fn login_password_verification_checks_existing_hash() {
        let hash = hash_password("TestPassword123!").unwrap();

        assert!(verify_password_for_login("TestPassword123!", Some(&hash),));
        assert!(!verify_password_for_login("WrongPassword123!", Some(&hash),));
    }

    #[test]
    fn each_password_hash_uses_a_unique_salt() {
        let password = "TestPassword123!";

        let first = hash_password(password).unwrap();
        let second = hash_password(password).unwrap();

        assert_ne!(first, second);
        assert!(verify_password(password, &first).unwrap());
        assert!(verify_password(password, &second).unwrap());
    }
}
