use argon2::Argon2;
use async_trait::async_trait;
use password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use rand::rngs::OsRng;
use serde::Deserialize;
use std::collections::HashMap;
use std::convert::Infallible;

use crate::claims::{UserClaims, UserClaimsProvider};

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    password_hash: String,
}

pub struct UserStore {
    users: HashMap<String, User>,
}

impl UserStore {
    pub fn new() -> Self {
        let password = "test_password";
        let salt = SaltString::generate(&mut OsRng);

        let password_hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .expect("failed to hash password")
            .to_string();

        let user = User {
            id: "user-1".to_string(),
            username: "test-user".to_string(),
            password_hash: password_hash,
        };

        let mut users = HashMap::new();
        users.insert(user.id.clone(), user);

        Self { users }
    }

    pub fn get(&self, id: &str) -> Option<&User> {
        self.users.get(id)
    }

    pub fn authenticate(&self, username: &str, password: &str) -> Option<&User> {
        let user = self.users.values().find(|user| user.username == username)?;

        let password_hash = PasswordHash::new(&user.password_hash).ok()?;

        Argon2::default()
            .verify_password(password.as_bytes(), &password_hash)
            .ok()?;

        Some(user)
    }
}

#[async_trait]
impl UserClaimsProvider for UserStore {
    type Error = Infallible;

    async fn claims_for(
        &self,
        subject: &str,
        requested_claims: &[String],
    ) -> Result<Option<UserClaims>, Self::Error> {
        let Some(user) = self.users.get(subject) else {
            return Ok(None);
        };

        let mut claims = serde_json::Map::new();

        if requested_claims
            .iter()
            .any(|claim| claim == "preferred_username")
        {
            claims.insert(
                "preferred_username".to_string(),
                serde_json::Value::String(user.username.clone()),
            );
        }

        Ok(Some(UserClaims { claims }))
    }
}

pub fn login_request(body: &str) -> Result<LoginRequest, serde_urlencoded::de::Error> {
    serde_urlencoded::from_str(body)
}
