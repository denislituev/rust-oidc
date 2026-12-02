use async_trait::async_trait;

pub struct UserClaims {
    pub claims: serde_json::Map<String, serde_json::Value>,
}

#[async_trait]
pub trait UserClaimsProvider: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Returns profile claims for the given subject.
    ///
    /// `None` means the subject is unknown; the library answers the UserInfo
    /// request with `401 invalid_token`.
    ///
    /// The library requests only the claims allowed by the granted scopes,
    /// filters the returned claims, and adds `sub` itself from the verified
    /// access token. A `sub` returned by the provider is always discarded.
    async fn claims_for(
        &self,
        subject: &str,
        requested_claims: &[String],
    ) -> Result<Option<UserClaims>, Self::Error>;
}
