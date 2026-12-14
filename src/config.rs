use std::fmt;

const DEFAULT_AUTHORIZATION_CODE_LIFETIME_SECONDS: u64 = 600;
const DEFAULT_ACCESS_TOKEN_LIFETIME_SECONDS: u64 = 3600;
const DEFAULT_ID_TOKEN_LIFETIME_SECONDS: u64 = 3600;
const DEFAULT_INTERACTION_LIFETIME_SECONDS: u64 = 600;

#[derive(Clone)]
pub struct ProviderConfig {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub authorization_code_lifetime_seconds: u64,
    pub access_token_lifetime_seconds: u64,
    pub id_token_lifetime_seconds: u64,
    pub interaction_lifetime_seconds: u64,
}

#[derive(Debug)]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ConfigError {}

impl ProviderConfig {
    pub fn new(issuer: impl Into<String>) -> Result<Self, ConfigError> {
        let issuer = issuer.into().trim_end_matches('/').to_string();

        if issuer.is_empty() {
            return Err(ConfigError::new("issuer must not be empty"));
        }

        let parsed_issuer = url::Url::parse(&issuer)
            .map_err(|_| ConfigError::new("issuer must be an absolute URL"))?;

        if !matches!(parsed_issuer.scheme(), "http" | "https") {
            return Err(ConfigError::new("issuer scheme must be http or https"));
        }

        if parsed_issuer.host_str().is_none() {
            return Err(ConfigError::new("issuer must contain a host"));
        }

        if parsed_issuer.query().is_some() {
            return Err(ConfigError::new("issuer must not contain a query"));
        }

        if parsed_issuer.fragment().is_some() {
            return Err(ConfigError::new("issuer must not contain a fragment"));
        }

        Ok(Self {
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            userinfo_endpoint: format!("{issuer}/userinfo"),
            jwks_uri: format!("{issuer}/.well-known/jwks.json"),
            issuer,
            authorization_code_lifetime_seconds: DEFAULT_AUTHORIZATION_CODE_LIFETIME_SECONDS,
            access_token_lifetime_seconds: DEFAULT_ACCESS_TOKEN_LIFETIME_SECONDS,
            id_token_lifetime_seconds: DEFAULT_ID_TOKEN_LIFETIME_SECONDS,
            interaction_lifetime_seconds: DEFAULT_INTERACTION_LIFETIME_SECONDS,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::ProviderConfig;

    #[test]
    fn new_builds_endpoint_urls_and_uses_default_lifetimes() {
        let config = ProviderConfig::new("https://id.example.com/")
            .expect("absolute HTTPS issuer should be valid");

        assert_eq!(config.issuer, "https://id.example.com");
        assert_eq!(
            config.authorization_endpoint,
            "https://id.example.com/authorize"
        );
        assert_eq!(config.token_endpoint, "https://id.example.com/token");
        assert_eq!(config.userinfo_endpoint, "https://id.example.com/userinfo");
        assert_eq!(
            config.jwks_uri,
            "https://id.example.com/.well-known/jwks.json"
        );
        assert_eq!(config.authorization_code_lifetime_seconds, 600);
        assert_eq!(config.access_token_lifetime_seconds, 3600);
        assert_eq!(config.id_token_lifetime_seconds, 3600);
        assert_eq!(config.interaction_lifetime_seconds, 600);
    }

    #[test]
    fn new_rejects_an_empty_issuer() {
        let error = match ProviderConfig::new("") {
            Ok(_) => panic!("empty issuer must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.to_string(), "issuer must not be empty");
    }

    #[test]
    fn new_rejects_a_relative_issuer() {
        let error = match ProviderConfig::new("id.example.com") {
            Ok(_) => panic!("issuer must be an absolute URL"),
            Err(error) => error,
        };

        assert_eq!(error.to_string(), "issuer must be an absolute URL");
    }

    #[test]
    fn new_rejects_a_scheme_other_than_http_or_https() {
        let error = match ProviderConfig::new("ftp://id.example.com") {
            Ok(_) => panic!("non-HTTP issuer scheme must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.to_string(), "issuer scheme must be http or https");
    }

    #[test]
    fn new_rejects_an_issuer_url_without_a_host() {
        // The URL parser rejects this before the explicit host check runs.
        let error = match ProviderConfig::new("http://") {
            Ok(_) => panic!("issuer without a host must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.to_string(), "issuer must be an absolute URL");
    }

    #[test]
    fn new_rejects_an_issuer_with_a_query() {
        let error = match ProviderConfig::new("https://id.example.com?tenant=one") {
            Ok(_) => panic!("issuer with a query must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.to_string(), "issuer must not contain a query");
    }

    #[test]
    fn new_rejects_an_issuer_with_a_fragment() {
        let error = match ProviderConfig::new("https://id.example.com#identity") {
            Ok(_) => panic!("issuer with a fragment must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.to_string(), "issuer must not contain a fragment");
    }
}
