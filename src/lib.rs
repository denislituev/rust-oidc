pub mod auth_code;
pub mod authorize;
pub mod claims;
pub mod client;
pub mod config;
pub mod crypto;
pub mod discovery;
pub mod interaction;
pub mod jwks;
pub mod token;

mod provider;

pub use config::ProviderConfig;
pub use interaction::AuthorizationProgress;
pub use provider::{
    AuthorizationCompletionError, AuthorizationOutcome, AuthorizationRedirect, AuthorizeError,
    BeginInteractionError, CompleteInteractionError, OidcProvider, TokenEndpointError,
    UserInfoError,
};

pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
