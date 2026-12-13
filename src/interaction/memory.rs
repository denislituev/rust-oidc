use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

use super::{InteractionContext, InteractionId, InteractionStore, InteractionStoreError};

/// In-memory interaction storage for tests and single-process deployments.
#[derive(Default)]
pub struct InMemoryInteractionStore {
    interactions: Mutex<HashMap<InteractionId, InteractionContext>>,
}

impl InMemoryInteractionStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl InteractionStore for InMemoryInteractionStore {
    async fn insert(&self, interaction: InteractionContext) -> Result<(), InteractionStoreError> {
        let mut interactions = self
            .interactions
            .lock()
            .map_err(|_| InteractionStoreError::new("interaction store lock was poisoned"))?;

        if interactions.contains_key(&interaction.id) {
            return Err(InteractionStoreError::new("interaction ID already exists"));
        }

        interactions.insert(interaction.id.clone(), interaction);
        Ok(())
    }

    async fn consume(
        &self,
        id: &InteractionId,
        browser_binding_hash: &[u8; 32],
        now: u64,
    ) -> Result<Option<InteractionContext>, InteractionStoreError> {
        let mut interactions = self
            .interactions
            .lock()
            .map_err(|_| InteractionStoreError::new("interaction store lock was poisoned"))?;

        let Some((expires_at, stored_hash)) = interactions
            .get(id)
            .map(|interaction| (interaction.expires_at, interaction.browser_binding_hash))
        else {
            return Ok(None);
        };

        if expires_at <= now {
            interactions.remove(id);
            return Ok(None);
        }

        let binding_matches = bool::from(stored_hash.ct_eq(browser_binding_hash));

        if !binding_matches {
            return Ok(None);
        }

        Ok(interactions.remove(id))
    }
}

#[cfg(test)]
mod tests {
    use super::InMemoryInteractionStore;
    use crate::authorize::ValidatedAuthorizeRequest;
    use crate::interaction::{
        AuthorizationProgress, InteractionContext, InteractionId, InteractionKind, InteractionStore,
    };

    fn pending_interaction(expires_at: u64) -> InteractionContext {
        InteractionContext {
            id: InteractionId::generate(),
            kind: InteractionKind::Login,
            progress: AuthorizationProgress::new(ValidatedAuthorizeRequest {
                response_type: "code".to_string(),
                client_id: "test-client".to_string(),
                redirect_uri: "https://client.example/callback".to_string(),
                scope: "openid".to_string(),
                state: None,
                nonce: None,
                prompts: Vec::new(),
                code_challenge: "challenge".to_string(),
            }),
            browser_binding_hash: [1_u8; 32],
            expires_at,
        }
    }

    #[tokio::test]
    async fn consumes_a_non_expired_interaction_only_once() {
        let store = InMemoryInteractionStore::new();
        let interaction = pending_interaction(200);
        let id = interaction.id.clone();

        store.insert(interaction).await.unwrap();

        let consumed = store.consume(&id, &[1_u8; 32], 199).await.unwrap();
        assert!(consumed.is_some());
        assert!(
            store
                .consume(&id, &[1_u8; 32], 199)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn expired_interaction_is_removed_and_not_returned() {
        let store = InMemoryInteractionStore::new();
        let interaction = pending_interaction(200);
        let id = interaction.id.clone();

        store.insert(interaction).await.unwrap();

        assert!(
            store
                .consume(&id, &[1_u8; 32], 200)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .consume(&id, &[1_u8; 32], 199)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn wrong_binding_hash_does_not_consume_interaction() {
        let store = InMemoryInteractionStore::new();
        let interaction = pending_interaction(200);
        let id = interaction.id.clone();

        store.insert(interaction).await.unwrap();

        assert!(
            store
                .consume(&id, &[2_u8; 32], 199)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .consume(&id, &[1_u8; 32], 199)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn rejects_duplicate_interaction_ids() {
        let store = InMemoryInteractionStore::new();
        let interaction = pending_interaction(200);
        let duplicate = InteractionContext {
            id: interaction.id.clone(),
            ..pending_interaction(200)
        };

        store.insert(interaction).await.unwrap();
        assert!(store.insert(duplicate).await.is_err());
    }
}
