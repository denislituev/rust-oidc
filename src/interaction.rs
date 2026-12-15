pub use crate::authorize::{AuthorizeRequest, ValidatedAuthorizeRequest};

use crate::authorize::Prompt;

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::Arc;

/// The action required from the user before authorization can continue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InteractionKind {
    /// The user is not authenticated.
    Login,

    /// The user must authenticate again.
    Reauthenticate,

    /// The user must consent to the requested access.
    Consent,

    /// The user must select an account.
    SelectAccount,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthorizationProgress {
    request: ValidatedAuthorizeRequest,
    completed_prompts: Vec<Prompt>,
}

impl AuthorizationProgress {
    pub(crate) fn new(request: ValidatedAuthorizeRequest) -> Self {
        Self {
            request,
            completed_prompts: Vec::new(),
        }
    }

    pub fn request(&self) -> &ValidatedAuthorizeRequest {
        &self.request
    }

    ///
    /// Returns `true` if a prompt was completed, or `false` if no unmet
    /// prompt matches the interaction kind. A `false` result is not
    /// necessarily an error: the interaction may have been initiated
    /// by the host application's authentication policy.
    pub(crate) fn complete_interaction(&mut self, kind: &InteractionKind) -> bool {
        let Some(prompt) = self
            .unmet_prompts()
            .into_iter()
            .find(|prompt| kind.satisfies_prompt(prompt))
        else {
            return false;
        };

        self.completed_prompts.push(prompt);
        true
    }

    pub fn unmet_prompts(&self) -> Vec<Prompt> {
        self.request.unmet_prompts(&self.completed_prompts)
    }

    pub fn is_complete(&self) -> bool {
        self.unmet_prompts().is_empty()
    }

    pub(crate) fn can_start_with(&self, kind: &InteractionKind) -> bool {
        // Authentication is a prerequisite for other interactions.
        // The host application may require login even when the OIDC request
        // explicitly asks for consent or account selection.
        if matches!(
            kind,
            InteractionKind::Login | InteractionKind::Reauthenticate
        ) {
            return true;
        }

        let unmet = self.unmet_prompts();

        // Without explicit prompt requirements, the host may request
        // an interaction because its own authentication policy requires it.
        if unmet.is_empty() {
            return true;
        }

        unmet.iter().any(|prompt| kind.satisfies_prompt(prompt))
    }

    pub(crate) fn can_continue_with(&self, kind: &InteractionKind) -> bool {
        !self.is_complete()
            && self
                .unmet_prompts()
                .iter()
                .any(|prompt| kind.satisfies_prompt(prompt))
    }
}

impl InteractionKind {
    pub fn satisfies_prompt(&self, prompt: &Prompt) -> bool {
        match prompt {
            Prompt::None => false,
            Prompt::Login => matches!(self, Self::Login | Self::Reauthenticate),
            Prompt::Consent => matches!(self, Self::Consent),
            Prompt::SelectAccount => matches!(self, Self::SelectAccount),
        }
    }
}

/// Identifies an authorization request waiting for user interaction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InteractionId(String);

impl InteractionId {
    pub(crate) fn generate() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    /// Returns the string representation of this ID.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Describes why the provider paused an authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractionRequired {
    pub id: InteractionId,
    pub kind: InteractionKind,
    pub browser_binding: String,
}

/// Authorization state that must be retained while the user interacts.
#[derive(Debug, Serialize, Deserialize)]
pub struct InteractionContext {
    id: InteractionId,
    kind: InteractionKind,
    progress: AuthorizationProgress,
    browser_binding_hash: [u8; 32],
    expires_at: u64,
}

impl InteractionContext {
    pub fn id(&self) -> &InteractionId {
        &self.id
    }

    pub fn kind(&self) -> &InteractionKind {
        &self.kind
    }

    pub fn request(&self) -> &ValidatedAuthorizeRequest {
        self.progress.request()
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub(crate) fn into_parts(self) -> (InteractionKind, AuthorizationProgress) {
        (self.kind, self.progress)
    }
}

/// Error returned by an interaction storage implementation.
#[derive(Debug)]
pub struct InteractionStoreError {
    message: String,
}

impl InteractionStoreError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for InteractionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for InteractionStoreError {}

/// Storage for authorization requests waiting for user interaction.
///
/// `consume` must atomically remove and return a non-expired interaction.
/// It must return `None` if the ID is unknown, expired, or was already consumed.

#[async_trait]
pub trait InteractionStore: Send + Sync {
    async fn insert(&self, interaction: InteractionContext) -> Result<(), InteractionStoreError>;

    async fn consume(
        &self,
        id: &InteractionId,
        browser_binding_hash: &[u8; 32],
        now: u64,
    ) -> Result<Option<InteractionContext>, InteractionStoreError>;
}

/// Creates and resumes authorization interactions using the configured store.
pub struct InteractionManager<S: ?Sized> {
    store: Arc<S>,
    lifetime_seconds: u64,
}

impl<S: InteractionStore + ?Sized> InteractionManager<S> {
    pub fn new(store: Arc<S>, lifetime_seconds: u64) -> Result<Self, InteractionStoreError> {
        if lifetime_seconds == 0 {
            return Err(InteractionStoreError::new(
                "interaction lifetime must be greater than zero",
            ));
        }

        return Ok(Self {
            store: store,
            lifetime_seconds: lifetime_seconds,
        });
    }

    pub async fn begin(
        &self,
        progress: AuthorizationProgress,
        kind: InteractionKind,
        now: u64,
    ) -> Result<InteractionRequired, InteractionStoreError> {
        let expires_at = now
            .checked_add(self.lifetime_seconds)
            .ok_or_else(|| InteractionStoreError::new("interaction expiry overflow"))?;

        let id = InteractionId::generate();

        let mut binding_bytes = [0_u8; 32];
        OsRng.fill_bytes(&mut binding_bytes);

        let browser_binding = URL_SAFE_NO_PAD.encode(binding_bytes);
        let browser_binding_hash: [u8; 32] = Sha256::digest(binding_bytes).into();

        self.store
            .insert(InteractionContext {
                id: id.clone(),
                kind: kind.clone(),
                progress,
                browser_binding_hash,
                expires_at,
            })
            .await?;

        Ok(InteractionRequired {
            id,
            kind,
            browser_binding,
        })
    }

    /// Consumes a pending interaction so it cannot be resumed twice.
    pub async fn resume(
        &self,
        id: &str,
        browser_binding: &str,
        now: u64,
    ) -> Result<Option<InteractionContext>, InteractionStoreError> {
        let Ok(parsed_id) = uuid::Uuid::parse_str(id) else {
            return Ok(None);
        };

        let id = InteractionId(parsed_id.to_string());

        let Ok(decoded_binding) = URL_SAFE_NO_PAD.decode(browser_binding) else {
            return Ok(None);
        };

        if decoded_binding.len() != 32 {
            return Ok(None);
        }

        let mut binding_bytes = [0_u8; 32];
        binding_bytes.copy_from_slice(&decoded_binding);

        let binding_hash: [u8; 32] = Sha256::digest(binding_bytes).into();

        self.store.consume(&id, &binding_hash, now).await
    }
}

pub mod memory;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{InteractionKind, InteractionManager, InteractionStoreError};
    use crate::interaction::AuthorizationProgress;
    use crate::interaction::memory::InMemoryInteractionStore;

    fn validated_authorize_request() -> crate::authorize::ValidatedAuthorizeRequest {
        crate::authorize::ValidatedAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "test-client".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid profile".to_string(),
            state: Some("client-state".to_string()),
            nonce: Some("test-nonce".to_string()),
            prompts: Vec::new(),
            code_challenge: "valid-challenge".to_string(),
        }
    }

    #[test]
    fn rejects_zero_interaction_lifetime() {
        let store = Arc::new(InMemoryInteractionStore::new());

        let result = InteractionManager::new(store, 0);

        assert!(result.is_err());
    }

    #[test]
    fn interaction_kind_satisfies_matching_prompts() {
        use super::InteractionKind;
        use crate::authorize::Prompt;

        let cases = [
            (InteractionKind::Login, Prompt::Login, true),
            (InteractionKind::Reauthenticate, Prompt::Login, true),
            (InteractionKind::Consent, Prompt::Consent, true),
            (InteractionKind::SelectAccount, Prompt::SelectAccount, true),
            (InteractionKind::Login, Prompt::Consent, false),
            (InteractionKind::Consent, Prompt::Login, false),
            (InteractionKind::SelectAccount, Prompt::Login, false),
            (InteractionKind::Login, Prompt::None, false),
        ];

        for (kind, prompt, expected) in cases {
            assert_eq!(
                kind.satisfies_prompt(&prompt),
                expected,
                "unexpected result for {kind:?} and {prompt:?}"
            );
        }
    }

    #[tokio::test]
    async fn begin_stores_the_request_and_sets_expiration() {
        let store = Arc::new(InMemoryInteractionStore::new());
        let manager = InteractionManager::new(Arc::clone(&store), 60).unwrap();

        let required = manager
            .begin(
                AuthorizationProgress::new(validated_authorize_request()),
                InteractionKind::Login,
                100,
            )
            .await
            .expect("interaction should be stored");
        let pending = manager
            .resume(required.id.as_str(), &required.browser_binding, 159)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(required.kind, InteractionKind::Login);
        assert_eq!(pending.kind, InteractionKind::Login);
        assert_eq!(pending.expires_at, 160);
        assert_eq!(pending.request().client_id(), "test-client");
        assert_eq!(pending.request().scope(), "openid profile");
        assert_eq!(pending.request().state().as_deref(), Some("client-state"));
        assert_eq!(pending.request().nonce().as_deref(), Some("test-nonce"));
    }

    #[tokio::test]
    async fn resume_consumes_the_interaction_once() {
        let store = Arc::new(InMemoryInteractionStore::new());
        let manager = InteractionManager::new(store, 60).unwrap();
        let required = manager
            .begin(
                AuthorizationProgress::new(validated_authorize_request()),
                InteractionKind::Login,
                100,
            )
            .await
            .expect("interaction should be stored");

        assert!(
            manager
                .resume(required.id.as_str(), &required.browser_binding, 101)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            manager
                .resume(required.id.as_str(), &required.browser_binding, 101)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn wrong_binding_does_not_consume_the_interaction() {
        let store = Arc::new(InMemoryInteractionStore::new());
        let manager = InteractionManager::new(store, 60).unwrap();
        let required = manager
            .begin(
                AuthorizationProgress::new(validated_authorize_request()),
                InteractionKind::Login,
                100,
            )
            .await
            .expect("interaction should be stored");
        let other = manager
            .begin(
                AuthorizationProgress::new(validated_authorize_request()),
                InteractionKind::Login,
                100,
            )
            .await
            .expect("interaction should be stored");

        assert!(
            manager
                .resume(required.id.as_str(), &other.browser_binding, 101)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            manager
                .resume(required.id.as_str(), &required.browser_binding, 101)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn malformed_binding_does_not_consume_the_interaction() {
        let store = Arc::new(InMemoryInteractionStore::new());
        let manager = InteractionManager::new(store, 60).unwrap();
        let required = manager
            .begin(
                AuthorizationProgress::new(validated_authorize_request()),
                InteractionKind::Login,
                100,
            )
            .await
            .expect("interaction should be stored");

        assert!(
            manager
                .resume(required.id.as_str(), "not-base64url!", 101)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            manager
                .resume(required.id.as_str(), &required.browser_binding, 101)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn completing_unmatched_interaction_does_not_change_progress() {
        use crate::authorize::Prompt;

        let mut request = validated_authorize_request();
        request.prompts = vec![Prompt::Login];

        let mut progress = AuthorizationProgress::new(request);

        assert!(!progress.complete_interaction(&InteractionKind::Consent));

        assert_eq!(progress.unmet_prompts(), vec![Prompt::Login]);
        assert!(!progress.is_complete());
    }

    #[tokio::test]
    async fn wrong_length_binding_does_not_consume_the_interaction() {
        let store = Arc::new(InMemoryInteractionStore::new());
        let manager = InteractionManager::new(store, 60).unwrap();
        let required = manager
            .begin(
                AuthorizationProgress::new(validated_authorize_request()),
                InteractionKind::Login,
                100,
            )
            .await
            .expect("interaction should be stored");

        assert!(
            manager
                .resume(required.id.as_str(), "AA", 101)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            manager
                .resume(required.id.as_str(), &required.browser_binding, 101)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn begin_rejects_expiration_overflow() {
        let store = Arc::new(InMemoryInteractionStore::new());
        let manager = InteractionManager::new(store, 60).unwrap();

        let result = manager
            .begin(
                AuthorizationProgress::new(validated_authorize_request()),
                InteractionKind::Login,
                u64::MAX,
            )
            .await;

        assert!(matches!(result, Err(InteractionStoreError { .. })));
    }

    #[test]
    fn allows_login_before_consent_when_user_is_not_authenticated() {
        use crate::authorize::Prompt;

        let mut request = validated_authorize_request();
        request.prompts = vec![Prompt::Consent];

        let progress = AuthorizationProgress::new(request);

        assert!(progress.can_start_with(&InteractionKind::Login));
        assert!(progress.can_continue_with(&InteractionKind::Consent));
    }

    #[test]
    fn allows_login_before_account_selection_when_user_is_not_authenticated() {
        use crate::authorize::Prompt;

        let mut request = validated_authorize_request();
        request.prompts = vec![Prompt::SelectAccount];

        let progress = AuthorizationProgress::new(request);

        assert!(progress.can_start_with(&InteractionKind::Login));
        assert!(progress.can_continue_with(&InteractionKind::SelectAccount));
    }

    #[test]
    fn login_does_not_complete_a_consent_prompt() {
        use crate::authorize::Prompt;

        let mut request = validated_authorize_request();
        request.prompts = vec![Prompt::Consent];

        let mut progress = AuthorizationProgress::new(request);

        assert!(!progress.complete_interaction(&InteractionKind::Login));
        assert!(!progress.is_complete());

        assert!(progress.complete_interaction(&InteractionKind::Consent));
        assert!(progress.is_complete());
    }
}
