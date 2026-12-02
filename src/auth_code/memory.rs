use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{
    AuthorizationCode, AuthorizationCodeRedemption, AuthorizationCodeStore, AuthorizationGrant,
};

pub struct InMemoryAuthorizationCodeStore {
    codes: Mutex<HashMap<String, AuthorizationCode>>,
}

#[derive(Debug)]
pub struct InMemoryAuthorizationCodeStoreError;

impl std::fmt::Display for InMemoryAuthorizationCodeStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authorization code store lock was poisoned")
    }
}

impl std::error::Error for InMemoryAuthorizationCodeStoreError {}

impl InMemoryAuthorizationCodeStore {
    pub fn new() -> Self {
        Self {
            codes: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl AuthorizationCodeStore for InMemoryAuthorizationCodeStore {
    type Error = InMemoryAuthorizationCodeStoreError;

    async fn save(&self, authorization_code: AuthorizationCode) -> Result<(), Self::Error> {
        let mut codes = self
            .codes
            .lock()
            .map_err(|_| InMemoryAuthorizationCodeStoreError)?;

        codes.insert(authorization_code.code.clone(), authorization_code);

        Ok(())
    }

    async fn redeem(
        &self,
        redemption: &AuthorizationCodeRedemption,
        now: u64,
    ) -> Result<Option<AuthorizationGrant>, Self::Error> {
        let mut codes = self
            .codes
            .lock()
            .map_err(|_| InMemoryAuthorizationCodeStoreError)?;

        let Some(authorization_code) = codes.get(&redemption.code) else {
            return Ok(None);
        };

        if authorization_code.expires_at <= now {
            codes.remove(&redemption.code);
            return Ok(None);
        }

        if authorization_code.client_id != redemption.client_id
            || authorization_code.redirect_uri != redemption.redirect_uri
            || !verify_code_verifier(
                &redemption.code_verifier,
                &authorization_code.code_challenge,
            )
        {
            return Ok(None);
        }

        let authorization_code = codes
            .remove(&redemption.code)
            .expect("authorization code was present while its lock was held");

        Ok(Some(AuthorizationGrant {
            client_id: authorization_code.client_id,
            subject: authorization_code.subject,
            scope: authorization_code.scope,
            nonce: authorization_code.nonce,
        }))
    }
}

fn verify_code_verifier(code_verifier: &str, code_challenge: &str) -> bool {
    let is_valid = (43..=128).contains(&code_verifier.len())
        && code_verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'));

    if !is_valid {
        return false;
    }

    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

    challenge.as_bytes().ct_eq(code_challenge.as_bytes()).into()
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;

    fn authorization_code(verifier: &str, expires_at: u64) -> AuthorizationCode {
        AuthorizationCode {
            code: "code-value".to_string(),
            client_id: "client-a".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            nonce: Some("nonce-value".to_string()),
            scope: "openid profile".to_string(),
            subject: "user-1".to_string(),
            expires_at,
        }
    }

    fn redemption(verifier: &str) -> AuthorizationCodeRedemption {
        AuthorizationCodeRedemption {
            code: "code-value".to_string(),
            client_id: "client-a".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            code_verifier: verifier.to_string(),
        }
    }

    #[tokio::test]
    async fn redeems_a_matching_code_once() {
        let store = InMemoryAuthorizationCodeStore::new();
        let verifier = "v".repeat(43);
        store
            .save(authorization_code(&verifier, 200))
            .await
            .unwrap();

        let grant = store.redeem(&redemption(&verifier), 100).await.unwrap();

        assert_eq!(
            grant,
            Some(AuthorizationGrant {
                client_id: "client-a".to_string(),
                subject: "user-1".to_string(),
                scope: "openid profile".to_string(),
                nonce: Some("nonce-value".to_string()),
            })
        );
        assert_eq!(
            store.redeem(&redemption(&verifier), 100).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn wrong_verifier_does_not_consume_a_code() {
        let store = InMemoryAuthorizationCodeStore::new();
        let verifier = "v".repeat(43);
        store
            .save(authorization_code(&verifier, 200))
            .await
            .unwrap();

        assert_eq!(
            store
                .redeem(&redemption(&"w".repeat(43)), 100)
                .await
                .unwrap(),
            None
        );
        assert!(
            store
                .redeem(&redemption(&verifier), 100)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn expired_code_is_removed() {
        let store = InMemoryAuthorizationCodeStore::new();
        let verifier = "v".repeat(43);
        store
            .save(authorization_code(&verifier, 100))
            .await
            .unwrap();

        assert_eq!(
            store.redeem(&redemption(&verifier), 100).await.unwrap(),
            None
        );
        assert_eq!(
            store.redeem(&redemption(&verifier), 99).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn mismatching_client_or_redirect_uri_does_not_consume_a_code() {
        let store = InMemoryAuthorizationCodeStore::new();
        let verifier = "v".repeat(43);
        store
            .save(authorization_code(&verifier, 200))
            .await
            .unwrap();

        let mut wrong_client = redemption(&verifier);
        wrong_client.client_id = "client-b".to_string();
        assert_eq!(store.redeem(&wrong_client, 100).await.unwrap(), None);

        let mut wrong_redirect_uri = redemption(&verifier);
        wrong_redirect_uri.redirect_uri = "https://other.example/callback".to_string();
        assert_eq!(store.redeem(&wrong_redirect_uri, 100).await.unwrap(), None);

        assert!(
            store
                .redeem(&redemption(&verifier), 100)
                .await
                .unwrap()
                .is_some()
        );
    }
}
