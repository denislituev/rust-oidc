use crate::config::ProviderConfig;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub response_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
}

pub fn metadata(provider_config: &ProviderConfig) -> ProviderMetadata {
    let issuer = provider_config.issuer.trim_end_matches('/');

    ProviderMetadata {
        issuer: issuer.to_string(),
        authorization_endpoint: provider_config.authorization_endpoint.to_string(),
        token_endpoint: provider_config.token_endpoint.to_string(),
        userinfo_endpoint: provider_config.userinfo_endpoint.to_string(),
        jwks_uri: provider_config.jwks_uri.to_string(),
        response_types_supported: vec!["code".to_string()],
        subject_types_supported: vec!["public".to_string()],
        id_token_signing_alg_values_supported: vec!["RS256".to_string()],
        scopes_supported: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
            "address".to_string(),
            "phone".to_string(),
        ],
        grant_types_supported: vec!["authorization_code".to_string()],
        code_challenge_methods_supported: vec!["S256".to_string()],
        token_endpoint_auth_methods_supported: vec![
            "none".to_string(),
            "client_secret_post".to_string(),
            "client_secret_basic".to_string(),
        ],
        claims_supported: vec![
            "sub".to_string(),
            "name".to_string(),
            "family_name".to_string(),
            "given_name".to_string(),
            "middle_name".to_string(),
            "nickname".to_string(),
            "preferred_username".to_string(),
            "profile".to_string(),
            "picture".to_string(),
            "website".to_string(),
            "gender".to_string(),
            "birthdate".to_string(),
            "zoneinfo".to_string(),
            "locale".to_string(),
            "updated_at".to_string(),
            "email".to_string(),
            "email_verified".to_string(),
            "address".to_string(),
            "phone_number".to_string(),
            "phone_number_verified".to_string(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::metadata;
    use crate::config::ProviderConfig;

    #[test]
    fn metadata_contains_the_configured_endpoints_and_supported_features() {
        let config =
            ProviderConfig::new("http://127.0.0.1:8080").expect("test issuer should be valid");
        let metadata = metadata(&config);
        let value = serde_json::to_value(metadata).expect("metadata should serialize");

        assert_eq!(value["issuer"], "http://127.0.0.1:8080");
        assert_eq!(
            value["authorization_endpoint"],
            "http://127.0.0.1:8080/authorize"
        );
        assert_eq!(value["token_endpoint"], "http://127.0.0.1:8080/token");
        assert_eq!(value["userinfo_endpoint"], "http://127.0.0.1:8080/userinfo");
        assert_eq!(
            value["jwks_uri"],
            "http://127.0.0.1:8080/.well-known/jwks.json"
        );
        assert_eq!(
            value["response_types_supported"],
            serde_json::json!(["code"])
        );
        assert_eq!(
            value["subject_types_supported"],
            serde_json::json!(["public"])
        );
        assert_eq!(
            value["id_token_signing_alg_values_supported"],
            serde_json::json!(["RS256"])
        );
        assert_eq!(
            value["scopes_supported"],
            serde_json::json!(["openid", "profile", "email", "address", "phone"])
        );
        assert_eq!(
            value["grant_types_supported"],
            serde_json::json!(["authorization_code"])
        );
        assert_eq!(
            value["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        assert_eq!(
            value["token_endpoint_auth_methods_supported"],
            serde_json::json!(["none", "client_secret_post", "client_secret_basic"])
        );
        assert_eq!(
            value["claims_supported"],
            serde_json::json!([
                "sub",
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
                "email",
                "email_verified",
                "address",
                "phone_number",
                "phone_number_verified"
            ])
        );
    }
}
