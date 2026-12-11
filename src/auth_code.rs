use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};

use crate::BoxError;
use crate::authorize::{self, ValidatedAuthorizeRequest};

#[derive(Debug)]
pub enum AuthCodeError {
    ExpiryOverflow,
}

impl std::fmt::Display for AuthCodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExpiryOverflow => f.write_str("authorization code expiration overflow"),
        }
    }
}

impl std::error::Error for AuthCodeError {}

#[derive(Clone, Debug)]
pub struct AuthorizationCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub nonce: Option<String>,
    pub scope: String,
    pub subject: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct AuthorizationCodeRedemption {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_verifier: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationGrant {
    pub client_id: String,
    pub subject: String,
    pub scope: String,
    pub nonce: Option<String>,
}

#[async_trait]
pub trait AuthorizationCodeStore: Send + Sync {
    async fn save(&self, authorization_code: AuthorizationCode) -> Result<(), BoxError>;

    /// Atomically attempts to exchange an authorization code for its grant.
    ///
    /// Returns `Ok(None)` when the code does not exist, has expired, or does
    /// not match the client, redirect URI, or PKCE verifier.
    ///
    /// An expired code must be deleted before returning `Ok(None)`.
    ///
    /// A code with mismatching client, redirect URI, or PKCE verifier must
    /// remain available for a later valid redemption attempt.
    ///
    /// A matching, unexpired code must be deleted before returning
    /// `Ok(Some(grant))`. A code can therefore be redeemed only once.
    async fn redeem(
        &self,
        redemption: &AuthorizationCodeRedemption,
        now: u64,
    ) -> Result<Option<AuthorizationGrant>, BoxError>;
}

pub fn issue(
    request: &ValidatedAuthorizeRequest,
    subject: &str,
    now: u64,
    lifetime_seconds: u64,
) -> Result<AuthorizationCode, AuthCodeError> {
    let expires_at = now
        .checked_add(lifetime_seconds)
        .ok_or(AuthCodeError::ExpiryOverflow)?;

    Ok(AuthorizationCode {
        code: generate_code(),
        client_id: request.client_id.clone(),
        redirect_uri: request.redirect_uri.clone(),
        code_challenge: request.code_challenge.clone(),
        nonce: request.nonce.clone(),
        scope: authorize::granted_scopes(&request.scope).join(" "),
        subject: subject.to_string(),
        expires_at,
    })
}

pub fn generate_code() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn is_valid_code_verifier(code_verifier: &str) -> bool {
    (43..=128).contains(&code_verifier.len())
        && code_verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

pub mod memory;
#[cfg(test)]
mod tests {
    use super::{AuthCodeError, issue};
    use crate::authorize::ValidatedAuthorizeRequest;

    fn validated_request() -> ValidatedAuthorizeRequest {
        ValidatedAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "client-a".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid profile openid".to_string(),
            state: Some("state-value".to_string()),
            nonce: Some("nonce-value".to_string()),
            prompts: Vec::new(),
            code_challenge: "A".repeat(43),
        }
    }

    #[test]
    fn issue_binds_code_to_validated_request_and_sets_expiration() {
        let request = validated_request();

        let authorization_code = issue(&request, "user-1", 100, 60)
            .expect("expiration should fit in the timestamp range");

        assert_eq!(authorization_code.code.len(), 43);
        assert_eq!(authorization_code.client_id, "client-a");
        assert_eq!(
            authorization_code.redirect_uri,
            "https://client.example/callback"
        );
        assert_eq!(authorization_code.code_challenge, "A".repeat(43));
        assert_eq!(authorization_code.nonce.as_deref(), Some("nonce-value"));
        assert_eq!(authorization_code.scope, "openid profile");
        assert_eq!(authorization_code.subject, "user-1");
        assert_eq!(authorization_code.expires_at, 160);
    }

    #[test]
    fn issue_rejects_expiration_overflow() {
        let result = issue(&validated_request(), "user-1", u64::MAX, 1);

        assert!(matches!(result, Err(AuthCodeError::ExpiryOverflow)));
    }

    #[test]
    fn accepts_code_verifier_at_minimum_length() {
        assert!(super::is_valid_code_verifier(&"v".repeat(43)));
    }

    #[test]
    fn accepts_code_verifier_at_maximum_length() {
        assert!(super::is_valid_code_verifier(&"v".repeat(128)));
    }

    #[test]
    fn rejects_code_verifier_shorter_than_43_characters() {
        assert!(!super::is_valid_code_verifier(&"v".repeat(42)));
    }

    #[test]
    fn rejects_code_verifier_longer_than_128_characters() {
        assert!(!super::is_valid_code_verifier(&"v".repeat(129)));
    }

    #[test]
    fn rejects_code_verifier_with_invalid_characters() {
        assert!(!super::is_valid_code_verifier(&format!(
            "{}=",
            "v".repeat(42)
        )));
    }
}
