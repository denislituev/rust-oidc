use std::fmt;
use std::sync::Arc;
use url::Url;

use crate::auth_code::AuthorizationCodeStore;
use crate::authorize::{self, AuthorizationError, AuthorizeRequest, ValidatedAuthorizeRequest};
use crate::claims::UserClaimsProvider;
use crate::client::ClientRepository;
use crate::config::ProviderConfig;
use crate::crypto::SigningKeyProvider;
use crate::discovery::{self, ProviderMetadata};
use crate::interaction::{
    InteractionKind, InteractionManager, InteractionRequired, InteractionStore,
    InteractionStoreError, PendingInteraction,
};
use crate::jwks::Jwks;

pub struct AuthorizationRedirect {
    url: String,
}

impl AuthorizationRedirect {
    pub fn url(&self) -> &str {
        &self.url
    }
}

#[derive(Debug)]
pub enum CompleteInteractionError {
    InvalidSubject,
    InteractionNotFound,
    InteractionStore(InteractionStoreError),
    AuthorizationCode(crate::auth_code::AuthCodeError),
    AuthorizationCodeStore(crate::BoxError),
    InvalidRedirectUri(url::ParseError),
}

impl fmt::Display for CompleteInteractionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubject => f.write_str("subject must not be empty"),
            Self::InteractionNotFound => f.write_str("interaction not found or expired"),
            Self::InteractionStore(error) => write!(f, "interaction store error: {error}"),
            Self::AuthorizationCode(error) => {
                write!(f, "authorization code error: {error}")
            }
            Self::AuthorizationCodeStore(error) => {
                write!(f, "authorization code store error: {error}")
            }
            Self::InvalidRedirectUri(error) => {
                write!(f, "invalid redirect URI: {error}")
            }
        }
    }
}

impl std::error::Error for CompleteInteractionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InteractionStore(error) => Some(error),
            Self::AuthorizationCode(error) => Some(error),
            Self::AuthorizationCodeStore(error) => Some(error.as_ref()),
            Self::InvalidRedirectUri(error) => Some(error),
            Self::InvalidSubject | Self::InteractionNotFound => None,
        }
    }
}

pub struct OidcProvider {
    config: ProviderConfig,
    clients: Arc<dyn ClientRepository>,
    authorization_codes: Arc<dyn AuthorizationCodeStore>,
    signing_keys: Arc<dyn SigningKeyProvider>,
    user_claims: Arc<dyn UserClaimsProvider>,
    interactions: Arc<dyn InteractionStore>,
}

impl OidcProvider {
    pub fn new(
        config: ProviderConfig,
        clients: Arc<dyn ClientRepository>,
        authorization_codes: Arc<dyn AuthorizationCodeStore>,
        signing_keys: Arc<dyn SigningKeyProvider>,
        user_claims: Arc<dyn UserClaimsProvider>,
        interactions: Arc<dyn InteractionStore>,
    ) -> Self {
        Self {
            config,
            clients,
            authorization_codes,
            signing_keys,
            user_claims,
            interactions,
        }
    }
    pub fn config(&self) -> &ProviderConfig {
        &self.config
    }

    /// Returns OpenID Provider Metadata.
    pub fn discovery(&self) -> ProviderMetadata {
        discovery::metadata(&self.config)
    }

    /// Returns the public keys used to verify the provider's tokens.
    pub async fn jwks(&self) -> Result<Jwks, crate::BoxError> {
        self.signing_keys.jwks().await
    }

    pub async fn validate_authorize_request(
        &self,
        request: &AuthorizeRequest,
    ) -> Result<ValidatedAuthorizeRequest, AuthorizeError> {
        // 1. Validate the request itself.
        let validated = authorize::validate(request).map_err(AuthorizeError::InvalidRequest)?;

        // 2. Load the registered client.
        let client = self
            .clients
            .get(&validated.client_id)
            .await
            .map_err(AuthorizeError::ClientRepository)?
            .ok_or(AuthorizeError::ClientNotFound)?;

        // 3. Validate client registration and permissions.
        authorize::validate_for_client(&validated, &client)
            .map_err(AuthorizeError::InvalidRequest)?;

        Ok(validated)
    }

    /// Starts an interaction for a validated authorization request.
    pub fn begin_interaction(
        &self,
        request: ValidatedAuthorizeRequest,
        kind: InteractionKind,
        now: u64,
    ) -> Result<InteractionRequired, InteractionStoreError> {
        let manager = InteractionManager::new(
            Arc::clone(&self.interactions),
            self.config.interaction_lifetime_seconds,
        )?;

        manager.begin(request, kind, now)
    }

    /// Resumes and consumes a pending interaction.
    pub fn resume_interaction(
        &self,
        id: &str,
        browser_binding: &str,
        now: u64,
    ) -> Result<Option<PendingInteraction>, InteractionStoreError> {
        let manager = InteractionManager::new(
            Arc::clone(&self.interactions),
            self.config.interaction_lifetime_seconds,
        )?;

        manager.resume(id, browser_binding, now)
    }

    /// Completes an interaction and issues an authorization code.
    pub async fn complete_interaction(
        &self,
        id: &str,
        browser_binding: &str,
        subject: &str,
        now: u64,
    ) -> Result<AuthorizationRedirect, CompleteInteractionError> {
        if subject.trim().is_empty() {
            return Err(CompleteInteractionError::InvalidSubject);
        }

        let manager = InteractionManager::new(
            Arc::clone(&self.interactions),
            self.config.interaction_lifetime_seconds,
        )
        .map_err(CompleteInteractionError::InteractionStore)?;

        let pending = manager
            .resume(id, browser_binding, now)
            .map_err(CompleteInteractionError::InteractionStore)?
            .ok_or(CompleteInteractionError::InteractionNotFound)?;

        let authorization_code = crate::auth_code::issue(
            &pending.request,
            subject,
            now,
            self.config.authorization_code_lifetime_seconds,
        )
        .map_err(CompleteInteractionError::AuthorizationCode)?;

        // Build the redirect URL from the already validated redirect URI.
        let mut redirect_url = Url::parse(&pending.request.redirect_uri)
            .map_err(CompleteInteractionError::InvalidRedirectUri)?;

        {
            let mut query = redirect_url.query_pairs_mut();

            query.append_pair("code", &authorization_code.code);

            if let Some(state) = pending.request.state.as_deref() {
                query.append_pair("state", state);
            }
        }

        self.authorization_codes
            .save(authorization_code)
            .await
            .map_err(CompleteInteractionError::AuthorizationCodeStore)?;

        Ok(AuthorizationRedirect {
            url: redirect_url.into(),
        })
    }
}

#[derive(Debug)]
pub enum AuthorizeError {
    InvalidRequest(AuthorizationError),
    ClientNotFound,
    ClientRepository(crate::BoxError),
}

impl fmt::Display for AuthorizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(error) => {
                write!(f, "authorization request rejected: {}", error.oauth_code())
            }
            Self::ClientNotFound => f.write_str("client not found"),
            Self::ClientRepository(error) => {
                write!(f, "client repository error: {error}")
            }
        }
    }
}

impl std::error::Error for AuthorizeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidRequest(error) => Some(error),
            Self::ClientRepository(error) => Some(error.as_ref()),
            Self::ClientNotFound => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;

    use super::OidcProvider;
    use crate::auth_code::memory::InMemoryAuthorizationCodeStore;
    use crate::authorize::AuthorizeRequest;
    use crate::claims::{UserClaims, UserClaimsProvider};
    use crate::client::{Client, InMemoryClientRepository, TokenEndpointAuthMethod};
    use crate::config::ProviderConfig;
    use crate::crypto::KeyManager;
    use crate::interaction::{InteractionKind, memory::InMemoryInteractionStore};

    struct TestClaimsProvider;

    #[async_trait]
    impl UserClaimsProvider for TestClaimsProvider {
        async fn claims_for(
            &self,
            _subject: &str,
            _requested_claims: &[String],
        ) -> Result<Option<UserClaims>, crate::BoxError> {
            Ok(None)
        }
    }

    fn authorize_request(client_id: &str) -> AuthorizeRequest {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        AuthorizeRequest {
            response_type: "code".to_string(),
            client_id: client_id.to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid profile".to_string(),
            state: Some("state-value".to_string()),
            nonce: Some("nonce-value".to_string()),
            prompt: None,
            code_challenge: Some(URL_SAFE_NO_PAD.encode([7_u8; 32])),
            code_challenge_method: Some("S256".to_string()),
        }
    }

    fn test_client() -> Client {
        Client {
            client_id: "client-a".to_string(),
            redirect_uris: vec!["https://client.example/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            scopes: vec!["openid".to_string(), "profile".to_string()],
            token_endpoint_auth_method: TokenEndpointAuthMethod::None,
            client_secret: None,
        }
    }

    fn provider() -> OidcProvider {
        OidcProvider::new(
            ProviderConfig::new("https://id.example.com").expect("test issuer should be valid"),
            Arc::new(
                InMemoryClientRepository::new(vec![test_client()])
                    .expect("test client should be valid"),
            ),
            Arc::new(InMemoryAuthorizationCodeStore::new()),
            Arc::new(KeyManager::new()),
            Arc::new(TestClaimsProvider),
            Arc::new(InMemoryInteractionStore::new()),
        )
    }

    #[tokio::test]
    async fn validates_authorization_request_for_registered_client() {
        let provider = provider();

        let validated = provider
            .validate_authorize_request(&authorize_request("client-a"))
            .await
            .expect("registered client request should validate");

        assert_eq!(validated.client_id, "client-a");
        assert_eq!(validated.scope, "openid profile");
    }

    #[tokio::test]
    async fn rejects_authorization_request_for_unknown_client() {
        let provider = provider();

        let error = provider
            .validate_authorize_request(&authorize_request("unknown-client"))
            .await
            .expect_err("unknown client should be rejected");

        assert!(matches!(error, super::AuthorizeError::ClientNotFound));
    }

    #[tokio::test]
    async fn validates_and_resumes_authorization_interaction() {
        let provider = provider();

        let validated = provider
            .validate_authorize_request(&authorize_request("client-a"))
            .await
            .expect("authorization request should validate");

        let required = provider
            .begin_interaction(validated, InteractionKind::Login, 100)
            .expect("interaction should start");

        let pending = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .expect("interaction storage should work")
            .expect("interaction should be found");

        assert_eq!(pending.kind, InteractionKind::Login);
        assert_eq!(pending.request.client_id, "client-a");
        assert_eq!(pending.request.scope, "openid profile");
        assert_eq!(pending.request.state.as_deref(), Some("state-value"));
        assert_eq!(pending.request.nonce.as_deref(), Some("nonce-value"));
    }

    #[tokio::test]
    async fn interaction_cannot_be_resumed_twice() {
        let provider = provider();

        let validated = provider
            .validate_authorize_request(&authorize_request("client-a"))
            .await
            .expect("authorization request should validate");

        let required = provider
            .begin_interaction(validated, InteractionKind::Login, 100)
            .expect("interaction should start");

        let first = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .expect("interaction storage should work");

        assert!(first.is_some());

        let second = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 102)
            .expect("interaction storage should work");

        assert!(second.is_none());
    }

    #[tokio::test]
    async fn wrong_browser_binding_does_not_consume_interaction() {
        let provider = provider();

        let validated = provider
            .validate_authorize_request(&authorize_request("client-a"))
            .await
            .expect("authorization request should validate");

        let required = provider
            .begin_interaction(validated, InteractionKind::Login, 100)
            .expect("interaction should start");

        let wrong_binding = provider
            .resume_interaction(required.id.as_str(), "invalid-binding", 101)
            .expect("interaction storage should work");

        assert!(wrong_binding.is_none());

        let correct_binding = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 102)
            .expect("interaction storage should work");

        assert!(correct_binding.is_some());
    }
}
