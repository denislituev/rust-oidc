use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::auth_code::AuthorizationGrant;
use crate::client::{Client, TokenEndpointAuthMethod};
use crate::config::ProviderConfig;
use crate::crypto::SigningKeyProvider;

pub struct BasicClientCredentials {
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClientAuthenticationError {
    InvalidClient,
    BasicAuthenticationFailed,
}

async fn sign_jwt<K: SigningKeyProvider + ?Sized, T: Serialize>(
    key_provider: &K,
    claims: &T,
) -> Result<String, TokenError> {
    let key_id = key_provider
        .active_key_id()
        .await
        .map_err(|error| TokenError::TokenGeneration(error.to_string()))?;

    let header = serde_json::json!({
        "alg": "RS256",
        "typ": "JWT",
        "kid": key_id,
    });

    let header_json = serde_json::to_string(&header)
        .map_err(|error| TokenError::TokenGeneration(error.to_string()))?;
    let claims_json = serde_json::to_string(claims)
        .map_err(|error| TokenError::TokenGeneration(error.to_string()))?;

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json.as_bytes()),
        URL_SAFE_NO_PAD.encode(claims_json.as_bytes()),
    );

    let signature = key_provider
        .sign_rs256(&key_id, signing_input.as_bytes())
        .await
        .map_err(|error| TokenError::TokenGeneration(error.to_string()))?;

    Ok(format!(
        "{}.{}",
        signing_input,
        URL_SAFE_NO_PAD.encode(signature),
    ))
}

pub fn authenticate_client(
    client: &Client,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
    basic_credentials: Option<&BasicClientCredentials>,
) -> Result<(), ClientAuthenticationError> {
    if let Some(credentials) = basic_credentials {
        if body_client_id.is_some_and(|id| id != credentials.client_id)
            || credentials.client_id != client.client_id
        {
            return Err(ClientAuthenticationError::BasicAuthenticationFailed);
        }
    } else if body_client_id != Some(client.client_id.as_str()) {
        return Err(ClientAuthenticationError::InvalidClient);
    }

    let authenticated = match (
        &client.token_endpoint_auth_method,
        client.client_secret.as_deref(),
        body_client_secret,
        basic_credentials,
    ) {
        (TokenEndpointAuthMethod::None, None, None, None) => true,
        (TokenEndpointAuthMethod::ClientSecretPost, Some(expected), Some(provided), None) => {
            expected.as_bytes().ct_eq(provided.as_bytes()).into()
        }
        (TokenEndpointAuthMethod::ClientSecretBasic, Some(expected), None, Some(credentials)) => {
            expected
                .as_bytes()
                .ct_eq(credentials.client_secret.as_bytes())
                .into()
        }
        _ => false,
    };

    if authenticated {
        return Ok(());
    }

    if basic_credentials.is_some() {
        Err(ClientAuthenticationError::BasicAuthenticationFailed)
    } else {
        Err(ClientAuthenticationError::InvalidClient)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    InvalidGrant,
    ExpiryOverflow,
    TokenGeneration(String),
    UnsupportedGrantType,
    InvalidRequest,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGrant => f.write_str("invalid grant"),
            Self::ExpiryOverflow => f.write_str("token expiration overflow"),
            Self::TokenGeneration(message) => {
                write!(f, "token generation failed: {message}")
            }
            Self::UnsupportedGrantType => f.write_str("unsupported grant type"),
            Self::InvalidRequest => f.write_str("invalid token request"),
        }
    }
}

impl std::error::Error for TokenError {}

pub fn parse_basic_client_credentials(
    authorization_header: &str,
) -> Option<BasicClientCredentials> {
    let (scheme, encoded_credentials) = authorization_header.trim().split_once(' ')?;

    if !scheme.eq_ignore_ascii_case("Basic") || encoded_credentials.is_empty() {
        return None;
    }

    let decoded = STANDARD.decode(encoded_credentials).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (encoded_client_id, encoded_client_secret) = decoded.split_once(':')?;

    fn decode_form_component(value: &str) -> Option<String> {
        let query = format!("value={value}");
        let mut pairs = url::form_urlencoded::parse(query.as_bytes());

        let (key, decoded_value) = pairs.next()?;
        if key != "value" || pairs.next().is_some() {
            return None;
        }

        Some(decoded_value.into_owned())
    }
    Some(BasicClientCredentials {
        client_id: decode_form_component(encoded_client_id)?,
        client_secret: decode_form_component(encoded_client_secret)?,
    })
}

pub fn validate_grant_type(grant_type: &str) -> Result<(), TokenError> {
    if grant_type == "authorization_code" {
        Ok(())
    } else {
        Err(TokenError::UnsupportedGrantType)
    }
}

pub fn validate_token_request(token_request: &TokenRequest) -> Result<(), TokenError> {
    validate_grant_type(&token_request.grant_type)?;

    if token_request.code.trim().is_empty()
        || token_request.redirect_uri.trim().is_empty()
        || token_request.code_verifier.is_empty()
    {
        return Err(TokenError::InvalidRequest);
    }

    Ok(())
}

#[derive(Serialize, Deserialize, Debug)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,

    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AccessTokenClaims {
    iss: String,
    pub sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    client_id: String,
    pub scope: String,
    jti: String,
}

#[derive(Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: String,
    pub redirect_uri: String,
    pub client_id: Option<String>,
    pub code_verifier: String,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
    pub id_token: String,
}

pub fn parse_from(body: &str) -> Result<TokenRequest, serde_urlencoded::de::Error> {
    serde_urlencoded::from_str(body)
}

pub fn verify_code_verifier(code_verifier: &str, code_challenge: &str) -> bool {
    let hash = Sha256::digest(code_verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(hash);

    challenge == code_challenge
}

pub async fn generate_id_token<K: SigningKeyProvider + ?Sized>(
    key_provider: &K,
    client_id: &str,
    subject: &str,
    nonce: Option<String>,
    config: &ProviderConfig,
    now: u64,
) -> Result<String, TokenError> {
    let exp = now
        .checked_add(config.id_token_lifetime_seconds)
        .ok_or(TokenError::ExpiryOverflow)?;

    let claims = IdTokenClaims {
        iss: config.issuer.trim_end_matches('/').to_string(),
        sub: subject.to_string(),
        aud: client_id.to_string(),
        iat: now,
        exp,
        nonce,
    };

    sign_jwt(key_provider, &claims).await
}

pub async fn generate_access_token<K: SigningKeyProvider + ?Sized>(
    key_provider: &K,
    client_id: &str,
    subject: &str,
    scope: &str,
    config: &ProviderConfig,
    now: u64,
) -> Result<String, TokenError> {
    let exp = now
        .checked_add(config.access_token_lifetime_seconds)
        .ok_or(TokenError::ExpiryOverflow)?;
    let issuer = config.issuer.trim_end_matches('/');

    let claims = AccessTokenClaims {
        iss: issuer.to_string(),
        sub: subject.to_string(),
        aud: config.userinfo_endpoint.to_string(),
        iat: now,
        exp,
        client_id: client_id.to_string(),
        scope: scope.to_string(),
        jti: Uuid::new_v4().to_string(),
    };

    sign_jwt(key_provider, &claims).await
}

pub async fn issue_response<K: SigningKeyProvider + ?Sized>(
    key_provider: &K,
    grant: &AuthorizationGrant,
    config: &ProviderConfig,
    now: u64,
) -> Result<TokenResponse, TokenError> {
    let id_token = generate_id_token(
        key_provider,
        &grant.client_id,
        &grant.subject,
        grant.nonce.clone(),
        config,
        now,
    )
    .await?;

    let access_token = generate_access_token(
        key_provider,
        &grant.client_id,
        &grant.subject,
        &grant.scope,
        config,
        now,
    )
    .await?;

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: config.access_token_lifetime_seconds,
        scope: grant.scope.clone(),
        id_token,
    })
}

pub async fn validate_access_token<K: SigningKeyProvider + ?Sized>(
    key_provider: &K,
    token: &str,
    config: &ProviderConfig,
) -> Result<AccessTokenClaims, String> {
    // decode header to retrieve kid
    let header = decode_header(token).map_err(|error| error.to_string())?;
    if header.alg != Algorithm::RS256 {
        return Err(format!("unexpected token algorithm: {:?}", header.alg));
    }
    let kid = header
        .kid
        .ok_or_else(|| "token header has no kid".to_string())?;

    // find key in jwks by kid
    let jwks = key_provider
        .jwks()
        .await
        .map_err(|error| error.to_string())?;
    let key = jwks
        .keys
        .iter()
        .find(|key| key.kid == kid)
        .ok_or_else(|| format!("no published key matches kid {kid}"))?;

    // build DecodingKey
    let decoding_key =
        DecodingKey::from_rsa_components(&key.n, &key.e).map_err(|error| error.to_string())?;

    // validate
    let issuer = config.issuer.trim_end_matches('/');
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[issuer.to_string()]);
    validation.set_audience(&[config.userinfo_endpoint.to_string()]);

    let token_data = decode::<AccessTokenClaims>(token, &decoding_key, &validation)
        .map_err(|error| error.to_string())?;

    Ok(token_data.claims)
}

pub fn current_timestamp() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| error.to_string())
}

pub fn is_valid_code_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

#[cfg(test)]
mod tests {
    use super::{
        BasicClientCredentials, ClientAuthenticationError, IdTokenClaims, TokenError, TokenRequest,
        authenticate_client, current_timestamp, generate_access_token, is_valid_code_verifier,
        issue_response, parse_basic_client_credentials, validate_access_token, validate_grant_type,
        validate_token_request,
    };
    use crate::auth_code::AuthorizationGrant;
    use crate::client::{Client, TokenEndpointAuthMethod};
    use crate::config::ProviderConfig;
    use crate::crypto::{KeyManager, SigningKeyProvider};

    fn client_with_auth(method: TokenEndpointAuthMethod, secret: Option<&str>) -> Client {
        Client {
            client_id: "client-a".to_string(),
            redirect_uris: vec!["https://client.example/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            scopes: vec!["openid".to_string()],
            token_endpoint_auth_method: method,
            client_secret: secret.map(str::to_string),
        }
    }

    #[test]
    fn accepts_only_authorization_code_grant_type() {
        assert_eq!(validate_grant_type("authorization_code"), Ok(()));
        assert_eq!(
            validate_grant_type("client_credentials"),
            Err(TokenError::UnsupportedGrantType)
        );
    }

    fn parsed_token_request(
        grant_type: &str,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> TokenRequest {
        TokenRequest {
            grant_type: grant_type.to_string(),
            code: code.to_string(),
            redirect_uri: redirect_uri.to_string(),
            client_id: Some("client-a".to_string()),
            code_verifier: code_verifier.to_string(),
            client_secret: None,
        }
    }

    #[test]
    fn validates_a_well_formed_token_request() {
        let request = parsed_token_request(
            "authorization_code",
            "code-value",
            "https://client.example/callback",
            &"v".repeat(43),
        );

        assert_eq!(validate_token_request(&request), Ok(()));
    }

    #[test]
    fn rejects_token_request_with_empty_required_fields() {
        for request in [
            parsed_token_request(
                "authorization_code",
                "",
                "https://client.example/callback",
                &"v".repeat(43),
            ),
            parsed_token_request("authorization_code", "code-value", " ", &"v".repeat(43)),
            parsed_token_request(
                "authorization_code",
                "code-value",
                "https://client.example/callback",
                "",
            ),
        ] {
            assert_eq!(
                validate_token_request(&request),
                Err(TokenError::InvalidRequest)
            );
        }
    }

    #[test]
    fn rejects_token_request_with_unsupported_grant_type() {
        let request = parsed_token_request(
            "client_credentials",
            "code-value",
            "https://client.example/callback",
            &"v".repeat(43),
        );

        assert_eq!(
            validate_token_request(&request),
            Err(TokenError::UnsupportedGrantType)
        );
    }

    #[test]
    fn authenticates_public_client_without_a_secret() {
        let client = client_with_auth(TokenEndpointAuthMethod::None, None);

        assert_eq!(
            authenticate_client(&client, Some("client-a"), None, None),
            Ok(())
        );
        assert_eq!(
            authenticate_client(&client, Some("client-a"), Some("unexpected"), None),
            Err(ClientAuthenticationError::InvalidClient)
        );
    }

    #[test]
    fn authenticates_client_secret_post() {
        let client = client_with_auth(TokenEndpointAuthMethod::ClientSecretPost, Some("secret"));

        assert_eq!(
            authenticate_client(&client, Some("client-a"), Some("secret"), None),
            Ok(())
        );
        assert_eq!(
            authenticate_client(&client, Some("client-a"), Some("wrong"), None),
            Err(ClientAuthenticationError::InvalidClient)
        );
    }

    #[test]
    fn authenticates_client_secret_basic() {
        let client = client_with_auth(TokenEndpointAuthMethod::ClientSecretBasic, Some("secret"));
        let credentials = BasicClientCredentials {
            client_id: "client-a".to_string(),
            client_secret: "secret".to_string(),
        };

        assert_eq!(
            authenticate_client(&client, None, None, Some(&credentials)),
            Ok(())
        );
    }

    #[test]
    fn rejects_basic_authentication_when_client_ids_differ() {
        let client = client_with_auth(TokenEndpointAuthMethod::ClientSecretBasic, Some("secret"));
        let credentials = BasicClientCredentials {
            client_id: "client-a".to_string(),
            client_secret: "secret".to_string(),
        };

        assert_eq!(
            authenticate_client(&client, Some("another-client"), None, Some(&credentials)),
            Err(ClientAuthenticationError::BasicAuthenticationFailed)
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn validates_access_token_and_returns_its_claims() {
        let key_manager = KeyManager::new().expect("key manager should be created");
        let config = ProviderConfig {
            access_token_lifetime_seconds: 1234,
            ..ProviderConfig::new("http://127.0.0.1:8080").expect("test issuer should be valid")
        };
        let user_id = "user-123";
        let client_id = "test-client";

        let now = current_timestamp().expect("system clock should be after Unix epoch");
        let access_token = generate_access_token(
            &key_manager,
            client_id,
            user_id,
            "openid profile",
            &config,
            now,
        )
        .await
        .expect("access token generation should succeed");

        let claims = validate_access_token(&key_manager, &access_token, &config)
            .await
            .expect("the generated access token should validate");

        assert_eq!(claims.sub, user_id);
        assert_eq!(claims.client_id, client_id);
        assert_eq!(claims.scope, "openid profile");
        assert_eq!(
            claims.exp - claims.iat,
            config.access_token_lifetime_seconds
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn access_tokens_remain_valid_across_key_rotation_until_key_removal() {
        use jsonwebtoken::decode_header;

        let key_manager = KeyManager::new().expect("key manager should be created");
        let config =
            ProviderConfig::new("https://id.example.com").expect("test issuer should be valid");

        let now = current_timestamp().expect("system clock should be available");

        // Issue a token using the initial key.
        let old_token =
            generate_access_token(&key_manager, "client-a", "user-123", "openid", &config, now)
                .await
                .expect("old token should be generated");

        let old_key_id = decode_header(&old_token)
            .expect("old token header should decode")
            .kid
            .expect("old token should contain kid");

        // Rotate the signing key.
        let new_key_id = key_manager.rotate().expect("key rotation should succeed");

        assert_ne!(old_key_id, new_key_id);

        // The old token must remain valid.
        validate_access_token(&key_manager, &old_token, &config)
            .await
            .expect("old token should remain valid after rotation");

        // New tokens must use the new key.
        let new_token =
            generate_access_token(&key_manager, "client-a", "user-123", "openid", &config, now)
                .await
                .expect("new token should be generated");

        let new_token_key_id = decode_header(&new_token)
            .expect("new token header should decode")
            .kid
            .expect("new token should contain kid");

        assert_eq!(new_token_key_id, new_key_id);

        validate_access_token(&key_manager, &new_token, &config)
            .await
            .expect("new token should be valid");

        // After explicitly removing the old key, its token must no longer validate.
        assert!(
            key_manager
                .remove_retired_key(&old_key_id)
                .expect("old key should be removable")
        );

        assert!(
            validate_access_token(&key_manager, &old_token, &config)
                .await
                .is_err()
        );

        // Removing the old key must not affect tokens signed by the new key.
        validate_access_token(&key_manager, &new_token, &config)
            .await
            .expect("new token should remain valid");
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn issue_response_uses_one_timestamp_and_includes_nonce() {
        use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

        let key_manager = KeyManager::new().expect("key manager should be created");
        let config =
            ProviderConfig::new("http://127.0.0.1:8080").expect("test issuer should be valid");
        let grant = AuthorizationGrant {
            subject: "user-123".to_string(),
            client_id: "client-a".to_string(),
            scope: "openid profile".to_string(),
            nonce: Some("nonce-value".to_string()),
        };
        let now = current_timestamp().expect("system clock should be after Unix epoch");

        let response = issue_response(&key_manager, &grant, &config, now)
            .await
            .expect("token response should be generated");

        let jwks = key_manager.jwks().await.expect("JWKS should be published");
        let published_key = &jwks.keys[0];

        let id_header = decode_header(&response.id_token).expect("ID token header should decode");
        assert_eq!(id_header.alg, Algorithm::RS256);
        assert_eq!(id_header.kid.as_deref(), Some(published_key.kid.as_str()));

        let decoding_key = DecodingKey::from_rsa_components(&published_key.n, &published_key.e)
            .expect("published JWK should build a decoding key");
        let mut id_token_validation = Validation::new(Algorithm::RS256);
        id_token_validation.set_issuer(&[config.issuer.trim_end_matches('/').to_string()]);
        id_token_validation.set_audience(&[grant.client_id.clone()]);
        let id_claims =
            decode::<IdTokenClaims>(&response.id_token, &decoding_key, &id_token_validation)
                .expect("generated ID token should validate")
                .claims;

        assert_eq!(id_claims.iss, config.issuer);
        assert_eq!(id_claims.sub, grant.subject);
        assert_eq!(id_claims.aud, grant.client_id);
        assert_eq!(id_claims.iat, now);
        assert_eq!(id_claims.exp, now + config.id_token_lifetime_seconds);
        assert_eq!(id_claims.nonce.as_deref(), Some("nonce-value"));

        let access_claims = validate_access_token(&key_manager, &response.access_token, &config)
            .await
            .expect("generated access token should validate");

        assert_eq!(id_claims.iat, now);
        assert_eq!(access_claims.iat, now);
        assert_eq!(id_claims.exp, now + config.id_token_lifetime_seconds);
        assert_eq!(
            access_claims.exp,
            now + config.access_token_lifetime_seconds
        );
        assert_eq!(id_claims.nonce.as_deref(), Some("nonce-value"));
        assert_eq!(response.scope, "openid profile");
        assert_eq!(response.expires_in, config.access_token_lifetime_seconds);
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn issue_response_rejects_expiration_overflow() {
        let key_manager = KeyManager::new().expect("key manager should be created");
        let config =
            ProviderConfig::new("http://127.0.0.1:8080").expect("test issuer should be valid");
        let grant = AuthorizationGrant {
            subject: "user-123".to_string(),
            client_id: "client-a".to_string(),
            scope: "openid".to_string(),
            nonce: None,
        };

        assert_eq!(
            issue_response(&key_manager, &grant, &config, u64::MAX)
                .await
                .unwrap_err(),
            TokenError::ExpiryOverflow
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn validate_access_token_rejects_a_token_with_an_unknown_kid() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let key_manager = KeyManager::new().expect("key manager should be created");
        let config =
            ProviderConfig::new("http://127.0.0.1:8080").expect("test issuer should be valid");

        let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": "unknown-key" });
        let claims = serde_json::json!({ "sub": "user-1" });
        let token = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap().as_bytes()),
            URL_SAFE_NO_PAD.encode(serde_json::to_string(&claims).unwrap().as_bytes()),
            URL_SAFE_NO_PAD.encode([0u8; 256]),
        );

        let error = validate_access_token(&key_manager, &token, &config)
            .await
            .unwrap_err();

        assert!(error.contains("no published key"));
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn validate_access_token_rejects_a_token_signed_by_another_key() {
        let signing_manager = KeyManager::new().expect("signing key manager should be created");

        let validating_manager =
            KeyManager::new().expect("validating key manager should be created");
        let config =
            ProviderConfig::new("http://127.0.0.1:8080").expect("test issuer should be valid");
        let now = current_timestamp().expect("system clock should be after Unix epoch");

        let access_token = generate_access_token(
            &signing_manager,
            "client-a",
            "user-123",
            "openid",
            &config,
            now,
        )
        .await
        .expect("access token generation should succeed");

        let result = validate_access_token(&validating_manager, &access_token, &config).await;

        assert!(
            result.is_err(),
            "token signed by another key should be rejected"
        );
    }

    #[test]
    fn validates_pkce_verifier_length_and_character_set() {
        let min_length = "a".repeat(43);
        let max_length = "a".repeat(128);
        let too_short = "a".repeat(42);
        let too_long = "a".repeat(129);

        assert!(is_valid_code_verifier(&min_length));
        assert!(is_valid_code_verifier(&max_length));
        assert!(!is_valid_code_verifier(&too_short));
        assert!(!is_valid_code_verifier(&too_long));
        assert!(!is_valid_code_verifier(&format!("{}!", "a".repeat(42))));
    }

    #[test]
    fn parses_basic_client_credentials_and_form_decodes_them() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let encoded = STANDARD.encode("client%2Bid:secret+with+spaces");
        let header = format!("Basic {encoded}");

        let credentials = parse_basic_client_credentials(&header)
            .expect("valid Basic credentials should be parsed");

        assert_eq!(credentials.client_id, "client+id");
        assert_eq!(credentials.client_secret, "secret with spaces");
    }

    #[test]
    fn rejects_non_basic_authorization_scheme() {
        assert!(parse_basic_client_credentials("Bearer abc").is_none());
    }

    #[test]
    fn rejects_invalid_basic_base64() {
        assert!(parse_basic_client_credentials("Basic !!!").is_none());
    }

    #[test]
    fn rejects_basic_credentials_without_separator() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let encoded = STANDARD.encode("credentials-without-colon");
        let header = format!("Basic {encoded}");

        assert!(parse_basic_client_credentials(&header).is_none());
    }

    #[test]
    fn rejects_unencoded_ampersand_in_basic_client_id() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let encoded = STANDARD.encode("client&id:secret");
        let header = format!("Basic {encoded}");

        assert!(parse_basic_client_credentials(&header).is_none());
    }
}
