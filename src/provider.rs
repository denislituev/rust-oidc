use std::sync::Arc;

use crate::auth_code::AuthorizationCodeStore;
use crate::claims::UserClaimsProvider;
use crate::client::ClientRepository;
use crate::config::ProviderConfig;
use crate::crypto::SigningKeyProvider;
use crate::interaction::InteractionStore;

pub struct OidcProvider {
    config: ProviderConfig,
    clients: Arc<dyn ClientRepository>,
    authorization_codes: Arc<dyn AuthorizationCodeStore>,
    signing_keys: Arc<dyn SigningKeyProvider>,
    user_claims: Arc<dyn UserClaimsProvider>,
    interactions: Arc<dyn InteractionStore>,
}
