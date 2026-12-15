use std::fmt;
use std::sync::Arc;
use url::Url;

use crate::auth_code::{AuthorizationCodeRedemption, AuthorizationCodeStore};
use crate::authorize::{
    self, AuthorizationError, AuthorizeRequest, Prompt, ValidatedAuthorizeRequest,
};
use crate::claims::UserClaimsProvider;
use crate::client::ClientRepository;
use crate::config::ProviderConfig;
use crate::crypto::SigningKeyProvider;
use crate::discovery::{self, ProviderMetadata};
use crate::interaction::{
    AuthorizationProgress, InteractionContext, InteractionKind, InteractionManager,
    InteractionRequired, InteractionStore, InteractionStoreError,
};
use crate::jwks::Jwks;
use crate::token::{
    self, BasicClientCredentials, ClientAuthenticationError, TokenError, TokenRequest,
    TokenResponse,
};

#[derive(Debug)]
pub enum AuthorizationOutcome {
    Redirect(AuthorizationRedirect),
    InteractionRequired(AuthorizationProgress),
}

#[derive(Debug)]
pub struct AuthorizationRedirect {
    url: String,
}

impl AuthorizationRedirect {
    pub fn url(&self) -> &str {
        &self.url
    }
}

#[derive(Debug)]
pub enum AuthorizationCompletionError {
    InvalidSubject,
    AuthorizationCode(crate::auth_code::AuthCodeError),
    AuthorizationCodeStore(crate::BoxError),
    InvalidRedirectUri(url::ParseError),
    InteractionRequired,
    UnexpectedInteraction,
}

impl fmt::Display for AuthorizationCompletionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubject => f.write_str("subject must not be empty"),
            Self::AuthorizationCode(error) => {
                write!(f, "authorization code error: {error}")
            }
            Self::AuthorizationCodeStore(error) => {
                write!(f, "authorization code store error: {error}")
            }
            Self::InvalidRedirectUri(error) => {
                write!(f, "invalid redirect URI: {error}")
            }
            Self::InteractionRequired => f.write_str("authorization requires user interaction"),
            Self::UnexpectedInteraction => {
                f.write_str("interaction does not satisfy the authorization request")
            }
        }
    }
}

impl std::error::Error for AuthorizationCompletionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AuthorizationCode(error) => Some(error),
            Self::AuthorizationCodeStore(error) => Some(error.as_ref()),
            Self::InvalidRedirectUri(error) => Some(error),
            Self::InvalidSubject => None,
            Self::InteractionRequired => None,
            Self::UnexpectedInteraction => None,
        }
    }
}

/// Backwards-compatible name for authorization completion errors.
pub type CompleteInteractionError = AuthorizationCompletionError;

#[derive(Debug)]
pub enum UserInfoError {
    InvalidToken,
    ClaimsProvider(crate::BoxError),
}

impl UserInfoError {
    pub fn oauth_code(&self) -> &'static str {
        match self {
            Self::InvalidToken => "invalid_token",
            Self::ClaimsProvider(_) => "server_error",
        }
    }
}

impl fmt::Display for UserInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.oauth_code())
    }
}

impl std::error::Error for UserInfoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ClaimsProvider(error) => Some(error.as_ref()),
            Self::InvalidToken => None,
        }
    }
}

#[derive(Debug)]
pub enum TokenEndpointError {
    InvalidClient,
    UnauthorizedClient,
    InvalidGrant,
    InvalidRequest,
    UnsupportedGrantType,
    ClientRepository(crate::BoxError),
    AuthorizationCodeStore(crate::BoxError),
    TokenGeneration(TokenError),
}

impl TokenEndpointError {
    pub fn oauth_code(&self) -> &'static str {
        match self {
            Self::InvalidClient => "invalid_client",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidRequest => "invalid_request",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::ClientRepository(_)
            | Self::AuthorizationCodeStore(_)
            | Self::TokenGeneration(_) => "server_error",
        }
    }
}

impl fmt::Display for TokenEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.oauth_code())
    }
}

impl std::error::Error for TokenEndpointError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ClientRepository(error) | Self::AuthorizationCodeStore(error) => {
                Some(error.as_ref())
            }
            Self::TokenGeneration(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum BeginInteractionError {
    LoginRequired,
    ConsentRequired,
    AccountSelectionRequired,
    Store(InteractionStoreError),
    UnexpectedInteraction,
}

impl BeginInteractionError {
    pub fn oauth_code(&self) -> &'static str {
        match self {
            Self::LoginRequired => "login_required",
            Self::ConsentRequired => "consent_required",
            Self::AccountSelectionRequired => "account_selection_required",
            Self::Store(_) => "server_error",
            Self::UnexpectedInteraction => "invalid_request",
        }
    }
}

impl fmt::Display for BeginInteractionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.oauth_code())
    }
}

impl std::error::Error for BeginInteractionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            _ => None,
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
        // 1. Load the registered client.
        let client = self
            .clients
            .get(&request.client_id)
            .await
            .map_err(AuthorizeError::ClientRepository)?
            .ok_or(AuthorizeError::ClientNotFound)?;

        // 2. Verify the redirect URI before processing other request parameters.
        if !client
            .redirect_uris
            .iter()
            .any(|uri| uri == &request.redirect_uri)
        {
            return Err(AuthorizeError::InvalidRedirectUri);
        }

        // 3. Validate the authorization request.
        let validated = authorize::validate(request).map_err(AuthorizeError::InvalidRequest)?;

        // 4. Validate the client's grant types and allowed scopes.
        authorize::validate_for_client(&validated, &client)
            .map_err(AuthorizeError::InvalidRequest)?;

        Ok(validated)
    }

    /// Starts an interaction for a validated authorization request.
    pub async fn begin_interaction(
        &self,
        request: ValidatedAuthorizeRequest,
        kind: InteractionKind,
        now: u64,
    ) -> Result<InteractionRequired, BeginInteractionError> {
        if request.prompts().contains(&Prompt::None) {
            return Err(match kind {
                InteractionKind::Login | InteractionKind::Reauthenticate => {
                    BeginInteractionError::LoginRequired
                }
                InteractionKind::Consent => BeginInteractionError::ConsentRequired,
                InteractionKind::SelectAccount => BeginInteractionError::AccountSelectionRequired,
            });
        }

        let progress = AuthorizationProgress::new(request);

        if !progress.can_start_with(&kind) {
            return Err(BeginInteractionError::UnexpectedInteraction);
        }

        let manager = InteractionManager::new(
            Arc::clone(&self.interactions),
            self.config.interaction_lifetime_seconds,
        )
        .map_err(BeginInteractionError::Store)?;

        manager
            .begin(progress, kind, now)
            .await
            .map_err(BeginInteractionError::Store)
    }

    pub async fn begin_next_interaction(
        &self,
        progress: AuthorizationProgress,
        kind: InteractionKind,
        now: u64,
    ) -> Result<InteractionRequired, BeginInteractionError> {
        if !progress.can_continue_with(&kind) {
            return Err(BeginInteractionError::UnexpectedInteraction);
        }

        let manager = InteractionManager::new(
            Arc::clone(&self.interactions),
            self.config.interaction_lifetime_seconds,
        )
        .map_err(BeginInteractionError::Store)?;

        manager
            .begin(progress, kind, now)
            .await
            .map_err(BeginInteractionError::Store)
    }

    /// Resumes and consumes a pending interaction.
    pub async fn resume_interaction(
        &self,
        id: &str,
        browser_binding: &str,
        now: u64,
    ) -> Result<Option<InteractionContext>, InteractionStoreError> {
        let manager = InteractionManager::new(
            Arc::clone(&self.interactions),
            self.config.interaction_lifetime_seconds,
        )?;

        manager.resume(id, browser_binding, now).await
    }

    /// Completes an authorization request and issues an authorization code.
    ///
    /// This method can be used both after an interaction and when the user
    /// is already authenticated and no interaction is required.
    pub async fn complete_authorization(
        &self,
        request: &ValidatedAuthorizeRequest,
        subject: &str,
        now: u64,
    ) -> Result<AuthorizationRedirect, AuthorizationCompletionError> {
        if request.requires_interaction() {
            return Err(AuthorizationCompletionError::InteractionRequired);
        }

        self.issue_authorization(request, subject, now).await
    }

    /// Completes an interaction and issues an authorization code.
    pub async fn complete_interaction(
        &self,
        context: InteractionContext,
        subject: &str,
        now: u64,
    ) -> Result<AuthorizationOutcome, AuthorizationCompletionError> {
        if subject.trim().is_empty() {
            return Err(AuthorizationCompletionError::InvalidSubject);
        }

        let (kind, mut progress) = context.into_parts();

        let completed = progress.complete_interaction(&kind);

        let is_authentication_prerequisite = matches!(
            kind,
            InteractionKind::Login | InteractionKind::Reauthenticate
        );

        if !completed && !progress.is_complete() && !is_authentication_prerequisite {
            return Err(AuthorizationCompletionError::UnexpectedInteraction);
        }

        if !progress.is_complete() {
            return Ok(AuthorizationOutcome::InteractionRequired(progress));
        }

        let redirect = self
            .issue_authorization(progress.request(), subject, now)
            .await?;

        Ok(AuthorizationOutcome::Redirect(redirect))
    }

    /// Denies an authorization request and returns an error redirect.
    ///
    /// The redirect URI and state are taken from the validated authorization
    /// request stored in the interaction context.
    pub fn deny_interaction(
        &self,
        context: InteractionContext,
    ) -> Result<AuthorizationRedirect, AuthorizationCompletionError> {
        let (_, progress) = context.into_parts();

        self.authorization_error_redirect(progress.request(), "access_denied")
    }

    pub async fn exchange_token(
        &self,
        request: &TokenRequest,
        basic_credentials: Option<&BasicClientCredentials>,
        now: u64,
    ) -> Result<TokenResponse, TokenEndpointError> {
        token::validate_token_request(request).map_err(|error| match error {
            TokenError::InvalidRequest => TokenEndpointError::InvalidRequest,
            TokenError::UnsupportedGrantType => TokenEndpointError::UnsupportedGrantType,
            _ => TokenEndpointError::InvalidRequest,
        })?;

        let client_id = basic_credentials
            .map(|credentials| credentials.client_id.as_str())
            .or(request.client_id.as_deref())
            .ok_or(TokenEndpointError::InvalidClient)?;

        let client = self
            .clients
            .get(client_id)
            .await
            .map_err(TokenEndpointError::ClientRepository)?
            .ok_or(TokenEndpointError::InvalidClient)?;

        if !client
            .grant_types
            .iter()
            .any(|grant_type| grant_type == "authorization_code")
        {
            return Err(TokenEndpointError::UnauthorizedClient);
        }

        token::authenticate_client(
            &client,
            request.client_id.as_deref(),
            request.client_secret.as_deref(),
            basic_credentials,
        )
        .map_err(|error| match error {
            ClientAuthenticationError::InvalidClient
            | ClientAuthenticationError::BasicAuthenticationFailed => {
                TokenEndpointError::InvalidClient
            }
        })?;

        let grant = self
            .authorization_codes
            .redeem(
                &AuthorizationCodeRedemption {
                    code: request.code.clone(),
                    client_id: client_id.to_string(),
                    redirect_uri: request.redirect_uri.clone(),
                    code_verifier: request.code_verifier.clone(),
                },
                now,
            )
            .await
            .map_err(TokenEndpointError::AuthorizationCodeStore)?
            .ok_or(TokenEndpointError::InvalidGrant)?;

        token::issue_response(self.signing_keys.as_ref(), &grant, &self.config, now)
            .await
            .map_err(TokenEndpointError::TokenGeneration)
    }

    pub async fn userinfo(
        &self,
        access_token: &str,
    ) -> Result<serde_json::Map<String, serde_json::Value>, UserInfoError> {
        let access_token_claims =
            token::validate_access_token(self.signing_keys.as_ref(), access_token, &self.config)
                .await
                .map_err(|_| UserInfoError::InvalidToken)?;

        let requested_claims =
            crate::claims::requested_claims_for_scopes(&access_token_claims.scope);

        let user_claims = self
            .user_claims
            .claims_for(&access_token_claims.sub, &requested_claims)
            .await
            .map_err(UserInfoError::ClaimsProvider)?
            .ok_or(UserInfoError::InvalidToken)?;

        let mut response = serde_json::Map::new();

        for claim_name in requested_claims {
            if let Some(value) = user_claims.claims.get(&claim_name) {
                response.insert(claim_name, value.clone());
            }
        }

        response.insert(
            "sub".to_string(),
            serde_json::Value::String(access_token_claims.sub),
        );

        Ok(response)
    }

    async fn issue_authorization(
        &self,
        request: &ValidatedAuthorizeRequest,
        subject: &str,
        now: u64,
    ) -> Result<AuthorizationRedirect, AuthorizationCompletionError> {
        if subject.trim().is_empty() {
            return Err(AuthorizationCompletionError::InvalidSubject);
        }

        let authorization_code = crate::auth_code::issue(
            request,
            subject,
            now,
            self.config.authorization_code_lifetime_seconds,
        )
        .map_err(AuthorizationCompletionError::AuthorizationCode)?;

        let mut redirect_url = Url::parse(request.redirect_uri())
            .map_err(AuthorizationCompletionError::InvalidRedirectUri)?;

        {
            let mut query = redirect_url.query_pairs_mut();

            query.append_pair("code", &authorization_code.code);

            if let Some(state) = request.state() {
                query.append_pair("state", state);
            }
        }

        self.authorization_codes
            .save(authorization_code)
            .await
            .map_err(AuthorizationCompletionError::AuthorizationCodeStore)?;

        Ok(AuthorizationRedirect {
            url: redirect_url.into(),
        })
    }

    fn authorization_error_redirect(
        &self,
        request: &ValidatedAuthorizeRequest,
        error: &str,
    ) -> Result<AuthorizationRedirect, AuthorizationCompletionError> {
        let mut redirect_url = Url::parse(request.redirect_uri())
            .map_err(AuthorizationCompletionError::InvalidRedirectUri)?;

        {
            let mut query = redirect_url.query_pairs_mut();

            query.append_pair("error", error);

            if let Some(state) = request.state() {
                query.append_pair("state", state);
            }
        }

        Ok(AuthorizationRedirect {
            url: redirect_url.into(),
        })
    }
}

#[derive(Debug)]
pub enum AuthorizeError {
    InvalidRequest(AuthorizationError),
    InvalidRedirectUri,
    ClientNotFound,
    ClientRepository(crate::BoxError),
}

impl fmt::Display for AuthorizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(error) => {
                write!(f, "authorization request rejected: {}", error.oauth_code())
            }
            Self::InvalidRedirectUri => f.write_str("redirect URI is not registered"),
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
            Self::InvalidRedirectUri | Self::ClientNotFound => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    use super::AuthorizationOutcome;
    use super::OidcProvider;
    use crate::auth_code::memory::InMemoryAuthorizationCodeStore;
    use crate::authorize::AuthorizeRequest;
    use crate::claims::{UserClaims, UserClaimsProvider};
    use crate::client::{Client, InMemoryClientRepository, TokenEndpointAuthMethod};
    use crate::config::ProviderConfig;
    use crate::crypto::KeyManager;
    use crate::interaction::AuthorizationProgress;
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

    fn provider_with_code_store() -> (OidcProvider, Arc<InMemoryAuthorizationCodeStore>) {
        let authorization_codes = Arc::new(InMemoryAuthorizationCodeStore::new());

        let provider = OidcProvider::new(
            ProviderConfig::new("https://id.example.com").expect("test issuer should be valid"),
            Arc::new(
                InMemoryClientRepository::new(vec![test_client()])
                    .expect("test client should be valid"),
            ),
            authorization_codes.clone(),
            Arc::new(KeyManager::new().expect("key manager should be created")),
            Arc::new(TestClaimsProvider),
            Arc::new(InMemoryInteractionStore::new()),
        );

        (provider, authorization_codes)
    }

    fn authorize_request(client_id: &str) -> AuthorizeRequest {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let verifier = "v".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        AuthorizeRequest {
            response_type: "code".to_string(),
            client_id: client_id.to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid profile".to_string(),
            state: Some("state-value".to_string()),
            nonce: Some("nonce-value".to_string()),
            prompt: None,
            code_challenge: Some(challenge),
            code_challenge_method: Some("S256".to_string()),
        }
    }

    fn test_client() -> Client {
        Client {
            client_id: "client-a".to_string(),
            redirect_uris: vec![
                "https://client.example/callback".to_string(),
                "https://client.example/callback?tenant=example".to_string(),
            ],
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
            Arc::new(KeyManager::new().expect("key manager should be created")),
            Arc::new(TestClaimsProvider),
            Arc::new(InMemoryInteractionStore::new()),
        )
    }

    struct TestProfileClaimsProvider;

    #[async_trait]
    impl UserClaimsProvider for TestProfileClaimsProvider {
        async fn claims_for(
            &self,
            _subject: &str,
            _requested_claims: &[String],
        ) -> Result<Option<UserClaims>, crate::BoxError> {
            let claims = serde_json::Map::from_iter([
                ("name".to_string(), serde_json::json!("Test User")),
                ("email".to_string(), serde_json::json!("user@example.com")),
                ("admin".to_string(), serde_json::json!(true)),
                ("sub".to_string(), serde_json::json!("wrong-subject")),
            ]);

            Ok(Some(UserClaims { claims }))
        }
    }

    #[tokio::test]
    async fn userinfo_rejects_an_invalid_access_token() {
        let provider = provider();

        let result = provider.userinfo("invalid-token").await;

        assert!(matches!(result, Err(super::UserInfoError::InvalidToken)));
    }

    #[tokio::test]
    async fn completes_policy_initiated_interaction_without_explicit_prompt() {
        let (provider, _) = provider_with_code_store();

        let validated = provider
            .validate_authorize_request(&authorize_request("client-a"))
            .await
            .expect("authorization request should validate");

        let required = provider
            .begin_interaction(validated, InteractionKind::Login, 100)
            .await
            .expect("policy-initiated interaction should start");

        let context = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .await
            .expect("interaction store should work")
            .expect("interaction should exist");

        let outcome = provider
            .complete_interaction(context, "user-123", 102)
            .await
            .expect("policy-initiated interaction should complete");

        assert!(matches!(outcome, AuthorizationOutcome::Redirect(_)));
    }

    #[tokio::test]
    async fn userinfo_returns_only_claims_allowed_by_access_token_scope() {
        use crate::token::{current_timestamp, generate_access_token};

        let config =
            ProviderConfig::new("https://id.example.com").expect("test issuer should be valid");

        let signing_keys = Arc::new(KeyManager::new().expect("key manager should be created"));

        let provider = OidcProvider::new(
            config,
            Arc::new(
                InMemoryClientRepository::new(vec![test_client()])
                    .expect("test client should be valid"),
            ),
            Arc::new(InMemoryAuthorizationCodeStore::new()),
            signing_keys.clone(),
            Arc::new(TestProfileClaimsProvider),
            Arc::new(InMemoryInteractionStore::new()),
        );

        let now = current_timestamp().expect("system clock should be after Unix epoch");

        let access_token = generate_access_token(
            signing_keys.as_ref(),
            "client-a",
            "user-1",
            "openid profile",
            provider.config(),
            now,
        )
        .await
        .expect("access token should be generated");

        let userinfo = provider
            .userinfo(&access_token)
            .await
            .expect("userinfo request should succeed");

        assert_eq!(userinfo.get("sub"), Some(&serde_json::json!("user-1")));

        assert_eq!(userinfo.get("name"), Some(&serde_json::json!("Test User")));

        assert!(userinfo.get("email").is_none());
        assert!(userinfo.get("admin").is_none());
    }

    #[tokio::test]
    async fn completes_authorization_without_interaction() {
        use url::Url;

        let (provider, _) = provider_with_code_store();

        let mut request = authorize_request("client-a");
        request.prompt = Some("none".to_string());

        let validated = provider
            .validate_authorize_request(&request)
            .await
            .expect("authorization request should validate");

        let redirect = provider
            .complete_authorization(&validated, "user-1", 100)
            .await
            .expect("authorization should complete without interaction");

        let redirect_url = Url::parse(redirect.url()).expect("redirect URL should be valid");

        let query: std::collections::HashMap<_, _> =
            redirect_url.query_pairs().into_owned().collect();

        assert!(query.get("code").is_some_and(|code| !code.is_empty()));
        assert_eq!(query.get("state").map(String::as_str), Some("state-value"));
    }

    #[tokio::test]
    async fn completes_multi_step_authorization_flow() {
        use crate::provider::AuthorizationOutcome;

        let (provider, _) = provider_with_code_store();

        let mut request = authorize_request("client-a");
        request.prompt = Some("login consent".to_string());

        let validated = provider.validate_authorize_request(&request).await.unwrap();

        // Start with login.
        let first = provider
            .begin_interaction(validated, InteractionKind::Login, 100)
            .await
            .unwrap();

        let first_context = provider
            .resume_interaction(first.id.as_str(), &first.browser_binding, 101)
            .await
            .unwrap()
            .unwrap();

        // Login is completed, but consent is still required.
        let outcome = provider
            .complete_interaction(first_context, "user-123", 102)
            .await
            .unwrap();

        let AuthorizationOutcome::InteractionRequired(progress) = outcome else {
            panic!("expected another interaction");
        };

        assert_eq!(
            progress.unmet_prompts(),
            vec![crate::authorize::Prompt::Consent]
        );

        // Continue with consent.
        let second = provider
            .begin_next_interaction(progress, InteractionKind::Consent, 103)
            .await
            .unwrap();

        let second_context = provider
            .resume_interaction(second.id.as_str(), &second.browser_binding, 104)
            .await
            .unwrap()
            .unwrap();

        // All prompts are now satisfied.
        let outcome = provider
            .complete_interaction(second_context, "user-123", 105)
            .await
            .unwrap();

        let AuthorizationOutcome::Redirect(redirect) = outcome else {
            panic!("expected authorization redirect");
        };

        assert!(
            redirect
                .url()
                .starts_with("https://client.example/callback?")
        );

        assert!(redirect.url().contains("code="));
        assert!(redirect.url().contains("state=state-value"));
    }

    #[tokio::test]
    async fn rejects_authorization_request_with_unregistered_redirect_uri() {
        let provider = provider();

        let mut request = authorize_request("client-a");
        request.redirect_uri = "https://attacker.example/callback".to_string();

        let error = provider
            .validate_authorize_request(&request)
            .await
            .expect_err("unregistered redirect URI should be rejected");

        assert!(matches!(error, super::AuthorizeError::InvalidRedirectUri));
    }

    #[tokio::test]
    async fn validates_redirect_uri_before_other_authorization_parameters() {
        let provider = provider();

        let mut request = authorize_request("client-a");
        request.redirect_uri = "https://attacker.example/callback".to_string();
        request.response_type = "invalid".to_string();

        let error = provider
            .validate_authorize_request(&request)
            .await
            .expect_err("unregistered redirect URI should be rejected first");

        assert!(matches!(error, super::AuthorizeError::InvalidRedirectUri));
    }

    #[tokio::test]
    async fn rejects_unexpected_initial_interaction() {
        let provider = provider();

        let mut request = authorize_request("client-a");
        request.prompt = Some("login".to_string());

        let validated = provider.validate_authorize_request(&request).await.unwrap();

        let result = provider
            .begin_interaction(validated, InteractionKind::Consent, 100)
            .await;

        assert!(matches!(
            result,
            Err(crate::provider::BeginInteractionError::UnexpectedInteraction)
        ));
    }

    #[tokio::test]
    async fn cannot_complete_authorization_when_interaction_is_required() {
        let provider = provider();

        let mut request = authorize_request("client-a");
        request.prompt = Some("login".to_string());

        let validated = provider.validate_authorize_request(&request).await.unwrap();

        let result = provider
            .complete_authorization(&validated, "user-123", 100)
            .await;

        assert!(matches!(
            result,
            Err(crate::provider::AuthorizationCompletionError::InteractionRequired)
        ));
    }

    #[tokio::test]
    async fn denying_interaction_returns_access_denied_redirect() {
        use url::Url;

        let provider = provider();

        let mut request = authorize_request("client-a");
        request.prompt = Some("consent".to_string());

        let validated = provider
            .validate_authorize_request(&request)
            .await
            .expect("authorization request should validate");

        let required = provider
            .begin_interaction(validated, InteractionKind::Consent, 100)
            .await
            .expect("consent interaction should start");

        let context = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .await
            .expect("interaction store should work")
            .expect("interaction should exist");

        let redirect = provider
            .deny_interaction(context)
            .expect("denial redirect should be created");

        let redirect_url = Url::parse(redirect.url()).expect("redirect URL should be valid");

        let query: std::collections::HashMap<_, _> =
            redirect_url.query_pairs().into_owned().collect();

        assert_eq!(
            query.get("error").map(String::as_str),
            Some("access_denied")
        );
        assert_eq!(query.get("state").map(String::as_str), Some("state-value"));
        assert!(!query.contains_key("code"));
    }

    #[tokio::test]
    async fn denying_interaction_omits_state_when_not_requested() {
        use url::Url;

        let provider = provider();

        let mut request = authorize_request("client-a");
        request.state = None;
        request.prompt = Some("consent".to_string());

        let validated = provider
            .validate_authorize_request(&request)
            .await
            .expect("authorization request should validate");

        let required = provider
            .begin_interaction(validated, InteractionKind::Consent, 100)
            .await
            .expect("consent interaction should start");

        let context = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .await
            .unwrap()
            .expect("interaction should exist");

        let redirect = provider
            .deny_interaction(context)
            .expect("denial redirect should be created");

        let redirect_url = Url::parse(redirect.url()).unwrap();

        let query: std::collections::HashMap<_, _> =
            redirect_url.query_pairs().into_owned().collect();

        assert_eq!(
            query.get("error").map(String::as_str),
            Some("access_denied")
        );
        assert!(!query.contains_key("state"));
    }

    #[tokio::test]
    async fn denial_redirect_preserves_existing_redirect_uri_query() {
        use url::Url;

        let provider = provider();

        let mut request = authorize_request("client-a");
        request.redirect_uri = "https://client.example/callback?tenant=example".to_string();
        request.prompt = Some("consent".to_string());

        let validated = provider
            .validate_authorize_request(&request)
            .await
            .expect("authorization request should validate");

        let required = provider
            .begin_interaction(validated, InteractionKind::Consent, 100)
            .await
            .expect("consent interaction should start");

        let context = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .await
            .unwrap()
            .expect("interaction should exist");

        let redirect = provider
            .deny_interaction(context)
            .expect("denial redirect should be created");

        let redirect_url = Url::parse(redirect.url()).unwrap();

        let query: std::collections::HashMap<_, _> =
            redirect_url.query_pairs().into_owned().collect();

        assert_eq!(query.get("tenant").map(String::as_str), Some("example"));
        assert_eq!(
            query.get("error").map(String::as_str),
            Some("access_denied")
        );
        assert_eq!(query.get("state").map(String::as_str), Some("state-value"));
    }

    #[test]
    fn rejects_interaction_after_all_prompts_are_completed() {
        let mut request = authorize_request("client-a");
        request.prompt = Some("login consent".to_owned());

        let request =
            crate::authorize::validate(&request).expect("authorization request should be valid");

        let mut progress = AuthorizationProgress::new(request);

        assert!(progress.complete_interaction(&InteractionKind::Login));
        assert!(!progress.is_complete());

        assert!(progress.can_continue_with(&InteractionKind::Consent));
        assert!(progress.complete_interaction(&InteractionKind::Consent));

        assert!(progress.is_complete());
        assert!(!progress.can_continue_with(&InteractionKind::Consent));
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
            .await
            .expect("interaction should start");

        let context = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .await
            .expect("interaction storage should work")
            .expect("interaction should be found");

        assert_eq!(context.kind(), &InteractionKind::Login);
        assert_eq!(context.request().client_id(), "client-a");
        assert_eq!(context.request().scope(), "openid profile");
        assert_eq!(context.request().state(), Some("state-value"));
        assert_eq!(context.request().nonce(), Some("nonce-value"));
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
            .await
            .expect("interaction should start");

        let first = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .await
            .expect("interaction storage should work");

        assert!(first.is_some());

        let second = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 102)
            .await
            .expect("interaction storage should work");

        assert!(second.is_none());
    }

    #[tokio::test]
    async fn prompt_none_returns_the_matching_interaction_error() {
        let cases = [
            (InteractionKind::Login, "login_required"),
            (InteractionKind::Reauthenticate, "login_required"),
            (InteractionKind::Consent, "consent_required"),
            (InteractionKind::SelectAccount, "account_selection_required"),
        ];

        for (kind, expected_error) in cases {
            let provider = provider();

            let mut request = authorize_request("client-a");
            request.prompt = Some("none".to_string());

            let validated = provider
                .validate_authorize_request(&request)
                .await
                .expect("authorization request should validate");

            let error = provider
                .begin_interaction(validated, kind, 100)
                .await
                .expect_err("prompt=none must not start an interaction");

            assert_eq!(error.oauth_code(), expected_error);
        }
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
            .await
            .expect("interaction should start");

        let wrong_binding = provider
            .resume_interaction(required.id.as_str(), "invalid-binding", 101)
            .await
            .expect("interaction store should work");

        assert!(wrong_binding.is_none());

        let correct_binding = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 102)
            .await
            .expect("interaction store should work");

        assert!(correct_binding.is_some());
    }

    #[tokio::test]
    async fn completes_authorization_flow_and_redeems_code() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        use url::Url;

        let (provider, _code_store) = provider_with_code_store();

        let verifier = "v".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        let mut request = authorize_request("client-a");
        request.code_challenge = Some(challenge);

        let validated = provider
            .validate_authorize_request(&request)
            .await
            .expect("authorization request should validate");

        let required = provider
            .begin_interaction(validated, InteractionKind::Login, 100)
            .await
            .expect("interaction should start");

        let context = provider
            .resume_interaction(required.id.as_str(), &required.browser_binding, 101)
            .await
            .expect("interaction store should work")
            .expect("interaction should exist");

        let outcome = provider
            .complete_interaction(context, "user-1", 102)
            .await
            .expect("interaction should complete");

        let AuthorizationOutcome::Redirect(redirect) = outcome else {
            panic!("authorization should return a redirect");
        };

        let redirect_url = Url::parse(redirect.url()).expect("redirect URL should be valid");

        let query: std::collections::HashMap<_, _> =
            redirect_url.query_pairs().into_owned().collect();

        let code = query
            .get("code")
            .expect("redirect should contain authorization code");

        assert_eq!(query.get("state").map(String::as_str), Some("state-value"));

        let token_request = crate::token::TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: code.clone(),
            redirect_uri: "https://client.example/callback".to_string(),
            client_id: Some("client-a".to_string()),
            code_verifier: verifier,
            client_secret: None,
        };

        let token_response = provider
            .exchange_token(&token_request, None, 103)
            .await
            .expect("token exchange should succeed");

        assert_eq!(token_response.token_type, "Bearer");
        assert_eq!(token_response.scope, "openid profile");
        assert_eq!(
            token_response.expires_in,
            provider.config().access_token_lifetime_seconds
        );
        assert!(!token_response.access_token.is_empty());
        assert!(!token_response.id_token.is_empty());
    }
}
