use std::fmt;
use std::sync::Arc;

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
