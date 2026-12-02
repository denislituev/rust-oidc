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

pub fn requested_claims_for_scopes(scopes: &str) -> Vec<String> {
    let mut claims = Vec::new();

    for scope in scopes.split_whitespace() {
        let scope_claims: &[&str] = match scope {
            "profile" => &[
                "name",
                "family_name",
                "given_name",
                "middle_name",
                "nickname",
                "preferred_username",
                "profile",
                "picture",
                "website",
                "gender",
                "birthdate",
                "zoneinfo",
                "locale",
                "updated_at",
            ],
            "email" => &["email", "email_verified"],
            "address" => &["address"],
            "phone" => &["phone_number", "phone_number_verified"],
            _ => &[],
        };

        for claim in scope_claims {
            if !claims.iter().any(|existing| existing == claim) {
                claims.push((*claim).to_string());
            }
        }
    }

    claims
}

#[cfg(test)]
mod tests {
    use super::requested_claims_for_scopes;

    #[test]
    fn profile_scope_requests_profile_claims() {
        let claims = requested_claims_for_scopes("openid profile");

        assert!(claims.contains(&"preferred_username".to_string()));
        assert!(claims.contains(&"name".to_string()));
        assert!(!claims.contains(&"email".to_string()));
    }

    #[test]
    fn email_scope_requests_email_claims() {
        let claims = requested_claims_for_scopes("openid email");

        assert!(claims.contains(&"email".to_string()));
        assert!(claims.contains(&"email_verified".to_string()));
        assert!(!claims.contains(&"preferred_username".to_string()));
    }

    #[test]
    fn repeated_scopes_do_not_duplicate_claims() {
        let claims = requested_claims_for_scopes("profile profile");

        let count = claims
            .iter()
            .filter(|claim| claim.as_str() == "preferred_username")
            .count();

        assert_eq!(count, 1);
    }
}
