use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Prompt {
    None,
    Login,
    Consent,
    SelectAccount,
}

#[derive(Debug)]
pub enum AuthorizationError {
    InvalidRequest,
    UnsupportedResponseType,
    InvalidScope,
    UnauthorizedClient,
}

impl AuthorizationError {
    pub fn oauth_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::InvalidScope => "invalid_scope",
            Self::UnauthorizedClient => "unauthorized_client",
        }
    }
}

impl std::fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.oauth_code())
    }
}

impl std::error::Error for AuthorizationError {}

#[derive(Debug, Deserialize, Clone)]
pub struct AuthorizeRequest {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedAuthorizeRequest {
    pub(crate) response_type: String,
    pub(crate) client_id: String,
    pub(crate) redirect_uri: String,
    pub(crate) scope: String,
    pub(crate) state: Option<String>,
    pub(crate) nonce: Option<String>,
    pub(crate) prompts: Vec<Prompt>,
    pub(crate) code_challenge: String,
}

impl ValidatedAuthorizeRequest {
    pub fn response_type(&self) -> &str {
        &self.response_type
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }

    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }

    pub fn nonce(&self) -> Option<&str> {
        self.nonce.as_deref()
    }

    pub fn prompts(&self) -> &[Prompt] {
        &self.prompts
    }

    pub fn code_challenge(&self) -> &str {
        &self.code_challenge
    }

    pub fn requires_login(&self) -> bool {
        self.prompts.contains(&Prompt::Login)
    }

    pub fn requires_consent(&self) -> bool {
        self.prompts.contains(&Prompt::Consent)
    }

    pub fn requires_account_selection(&self) -> bool {
        self.prompts.contains(&Prompt::SelectAccount)
    }

    pub fn requires_interaction(&self) -> bool {
        self.requires_login() || self.requires_consent() || self.requires_account_selection()
    }

    pub fn unmet_prompts(&self, completed: &[Prompt]) -> Vec<Prompt> {
        self.prompts
            .iter()
            .copied()
            .filter(|prompt| *prompt != Prompt::None)
            .filter(|prompt| !completed.contains(prompt))
            .collect()
    }
}

pub fn parse_query(query: &str) -> Result<AuthorizeRequest, serde_urlencoded::de::Error> {
    serde_urlencoded::from_str(query)
}

fn parse_prompts(value: Option<&str>) -> Result<Vec<Prompt>, AuthorizationError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };

    let values: Vec<&str> = value.split_whitespace().collect();

    if values.is_empty() {
        return Err(AuthorizationError::InvalidRequest);
    }

    let mut prompts = Vec::new();

    for value in values {
        let prompt = match value {
            "none" => Prompt::None,
            "login" => Prompt::Login,
            "consent" => Prompt::Consent,
            "select_account" => Prompt::SelectAccount,
            _ => return Err(AuthorizationError::InvalidRequest),
        };

        if !prompts.contains(&prompt) {
            prompts.push(prompt);
        }
    }

    if prompts.contains(&Prompt::None) && prompts.len() > 1 {
        return Err(AuthorizationError::InvalidRequest);
    }

    Ok(prompts)
}

pub fn validate(
    request: &AuthorizeRequest,
) -> Result<ValidatedAuthorizeRequest, AuthorizationError> {
    if request.response_type != "code" {
        return Err(AuthorizationError::UnsupportedResponseType);
    };

    if request.client_id.is_empty() {
        return Err(AuthorizationError::InvalidRequest);
    };

    if request.redirect_uri.is_empty() {
        return Err(AuthorizationError::InvalidRequest);
    };

    let prompts = parse_prompts(request.prompt.as_deref())?;

    if !request
        .scope
        .split_whitespace()
        .any(|scope| scope == "openid")
    {
        return Err(AuthorizationError::InvalidScope);
    }

    if request.code_challenge_method.as_deref() != Some("S256") {
        return Err(AuthorizationError::InvalidRequest);
    }

    let code_challenge = request
        .code_challenge
        .as_deref()
        .ok_or(AuthorizationError::InvalidRequest)?;

    let decoded = URL_SAFE_NO_PAD
        .decode(code_challenge)
        .map_err(|_| AuthorizationError::InvalidRequest)?;

    if decoded.len() != 32 {
        return Err(AuthorizationError::InvalidRequest);
    }

    Ok(ValidatedAuthorizeRequest {
        response_type: request.response_type.clone(),
        client_id: request.client_id.clone(),
        redirect_uri: request.redirect_uri.clone(),
        scope: request.scope.clone(),
        state: request.state.clone(),
        nonce: request.nonce.clone(),
        prompts: prompts,
        code_challenge: code_challenge.to_string(),
    })
}

pub fn validate_for_client(
    request: &ValidatedAuthorizeRequest,
    client: &crate::client::Client,
) -> Result<(), AuthorizationError> {
    if !client
        .redirect_uris
        .iter()
        .any(|uri| uri == &request.redirect_uri)
    {
        return Err(AuthorizationError::InvalidRequest);
    }

    if !client
        .grant_types
        .iter()
        .any(|grant_type| grant_type == "authorization_code")
    {
        return Err(AuthorizationError::UnauthorizedClient);
    }

    if !allowed_scopes(&request.scope, &client.scopes) {
        return Err(AuthorizationError::InvalidScope);
    }

    Ok(())
}

pub fn allowed_scopes(requested_scopes: &str, allowed_scopes: &[String]) -> bool {
    requested_scopes
        .split_whitespace()
        .all(|requested| allowed_scopes.iter().any(|allowed| allowed == requested))
}

pub fn granted_scopes(scopes: &str) -> Vec<&str> {
    let mut granted = Vec::new();

    for scope in scopes.split_whitespace() {
        if !granted.contains(&scope) {
            granted.push(scope);
        }
    }

    granted
}

#[cfg(test)]
mod tests {
    use super::{
        AuthorizationError, AuthorizeRequest, Prompt, ValidatedAuthorizeRequest, allowed_scopes,
        granted_scopes, parse_prompts, validate, validate_for_client,
    };

    fn validated_authorize_request() -> ValidatedAuthorizeRequest {
        ValidatedAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "test-client".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid profile".to_string(),
            state: None,
            nonce: None,
            prompts: Vec::new(),
            code_challenge: "A".repeat(43),
        }
    }

    #[test]
    fn parse_prompts_removes_duplicates() {
        assert_eq!(
            parse_prompts(Some("login login")).unwrap(),
            vec![Prompt::Login],
        );

        assert_eq!(
            parse_prompts(Some("consent login consent")).unwrap(),
            vec![Prompt::Consent, Prompt::Login],
        );
    }

    #[test]
    fn parse_prompts_preserves_order() {
        assert_eq!(
            parse_prompts(Some("consent login select_account")).unwrap(),
            vec![Prompt::Consent, Prompt::Login, Prompt::SelectAccount,],
        );
    }

    #[test]
    fn parse_prompts_allows_repeated_none() {
        assert_eq!(
            parse_prompts(Some("none none")).unwrap(),
            vec![Prompt::None],
        );
    }

    fn registered_client(grant_types: Vec<&str>, scopes: Vec<&str>) -> crate::client::Client {
        crate::client::Client {
            client_id: "test-client".to_string(),
            redirect_uris: vec!["https://client.example/callback".to_string()],
            grant_types: grant_types.into_iter().map(str::to_string).collect(),
            scopes: scopes.into_iter().map(str::to_string).collect(),
            token_endpoint_auth_method: crate::client::TokenEndpointAuthMethod::None,
            client_secret: None,
        }
    }

    fn authorize_request(code_challenge: &str) -> AuthorizeRequest {
        AuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "test-client".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid".to_string(),
            state: None,
            nonce: None,
            prompt: None,
            code_challenge: Some(code_challenge.to_string()),
            code_challenge_method: Some("S256".to_string()),
        }
    }

    #[test]
    fn deduplicates_scopes_without_filtering_registered_scope_names() {
        assert_eq!(
            granted_scopes("openid profile custom"),
            vec!["openid", "profile", "custom"]
        );
    }

    #[test]
    fn allowed_scope_matching_is_case_sensitive() {
        let allowed = vec!["openid".to_string(), "profile".to_string()];

        assert!(allowed_scopes("openid profile", &allowed));
        assert!(!allowed_scopes("OpenID profile", &allowed));
        assert!(!allowed_scopes("openid custom", &allowed));
    }

    #[test]
    fn validate_for_client_accepts_registered_grant_and_scopes() {
        let request = validated_authorize_request();
        let client = registered_client(vec!["authorization_code"], vec!["openid", "profile"]);

        assert!(validate_for_client(&request, &client).is_ok());
    }

    #[test]
    fn validate_for_client_rejects_unregistered_grant() {
        let request = validated_authorize_request();
        let client = registered_client(vec!["client_credentials"], vec!["openid", "profile"]);

        let error = validate_for_client(&request, &client).unwrap_err();

        assert_eq!(error.oauth_code(), "unauthorized_client");
    }

    #[test]
    fn validate_for_client_rejects_unregistered_scope() {
        let request = validated_authorize_request();
        let client = registered_client(vec!["authorization_code"], vec!["openid"]);

        let error = validate_for_client(&request, &client).unwrap_err();

        assert_eq!(error.oauth_code(), "invalid_scope");
    }

    #[test]
    fn validate_for_client_rejects_unregistered_redirect_uri() {
        let mut request = validated_authorize_request();
        request.redirect_uri = "https://attacker.example/callback".to_string();

        let client = registered_client(vec!["authorization_code"], vec!["openid", "profile"]);

        let error = validate_for_client(&request, &client).unwrap_err();

        assert_eq!(error.oauth_code(), "invalid_request");
    }

    #[test]
    fn authorization_errors_map_to_standard_oauth_codes() {
        assert_eq!(
            AuthorizationError::InvalidRequest.oauth_code(),
            "invalid_request"
        );
        assert_eq!(
            AuthorizationError::UnsupportedResponseType.oauth_code(),
            "unsupported_response_type"
        );
        assert_eq!(
            AuthorizationError::InvalidScope.oauth_code(),
            "invalid_scope"
        );
    }

    #[test]
    fn returns_unmet_prompts() {
        let mut request = validated_authorize_request();
        request.prompts = vec![Prompt::Login, Prompt::Consent];

        assert_eq!(
            request.unmet_prompts(&[]),
            vec![Prompt::Login, Prompt::Consent]
        );

        assert_eq!(
            request.unmet_prompts(&[Prompt::Login]),
            vec![Prompt::Consent]
        );

        assert_eq!(
            request.unmet_prompts(&[Prompt::Login, Prompt::Consent]),
            Vec::<Prompt>::new()
        );
    }

    #[test]
    fn prompt_none_has_no_unmet_prompts() {
        let mut request = validated_authorize_request();
        request.prompts = vec![Prompt::None];

        assert!(request.unmet_prompts(&[]).is_empty());
    }

    #[test]
    fn detects_required_interactions_from_prompts() {
        use super::Prompt;

        let cases = [
            (vec![Prompt::Login], true, false, false),
            (vec![Prompt::Consent], false, true, false),
            (vec![Prompt::SelectAccount], false, false, true),
            (vec![Prompt::None], false, false, false),
            (vec![Prompt::Login, Prompt::Consent], true, true, false),
            (vec![], false, false, false),
        ];

        for (prompts, login, consent, account_selection) in cases {
            let mut request = validated_authorize_request();
            request.prompts = prompts;

            assert_eq!(request.requires_login(), login);
            assert_eq!(request.requires_consent(), consent);
            assert_eq!(request.requires_account_selection(), account_selection);
            assert_eq!(
                request.requires_interaction(),
                login || consent || account_selection
            );
        }
    }

    #[test]
    fn parses_supported_prompt_values() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let challenge = URL_SAFE_NO_PAD.encode([7_u8; 32]);

        let cases = [
            ("none", vec![Prompt::None]),
            ("login", vec![Prompt::Login]),
            ("consent", vec![Prompt::Consent]),
            ("select_account", vec![Prompt::SelectAccount]),
        ];

        for (value, expected) in cases {
            let mut request = authorize_request(&challenge);
            request.prompt = Some(value.to_string());

            let validated = validate(&request).expect("supported prompt value should be valid");

            assert_eq!(validated.prompts(), expected);
        }
    }

    #[test]
    fn parses_multiple_prompt_values() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let challenge = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let mut request = authorize_request(&challenge);

        request.prompt = Some("login consent".to_string());

        let validated = validate(&request).expect("multiple supported prompts should be valid");

        assert_eq!(validated.prompts(), &[Prompt::Login, Prompt::Consent]);
    }

    #[test]
    fn rejects_invalid_prompt_combinations() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let challenge = URL_SAFE_NO_PAD.encode([7_u8; 32]);

        for value in ["unknown", "", "none login", "none consent"] {
            let mut request = authorize_request(&challenge);
            request.prompt = Some(value.to_string());

            let error = validate(&request).expect_err("invalid prompt should be rejected");

            assert_eq!(error.oauth_code(), "invalid_request", "prompt: {value}");
        }
    }

    #[test]
    fn validate_returns_typed_oauth_errors() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let valid_challenge = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let mut request = authorize_request(&valid_challenge);

        request.response_type = "token".to_string();
        assert_eq!(
            validate(&request).unwrap_err().oauth_code(),
            "unsupported_response_type"
        );

        request = authorize_request(&valid_challenge);
        request.scope = "profile".to_string();
        assert_eq!(
            validate(&request).unwrap_err().oauth_code(),
            "invalid_scope"
        );

        request = authorize_request("AA");
        assert_eq!(
            validate(&request).unwrap_err().oauth_code(),
            "invalid_request"
        );
    }

    #[test]
    fn removes_duplicate_scopes_and_preserves_first_occurrence_order() {
        assert_eq!(
            granted_scopes("profile openid profile openid"),
            vec!["profile", "openid"]
        );
    }

    #[test]
    fn accepts_s256_challenge_with_32_decoded_bytes() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let challenge = URL_SAFE_NO_PAD.encode([7_u8; 32]);

        assert_eq!(challenge.len(), 43);
        assert!(validate(&authorize_request(&challenge)).is_ok());
    }

    #[test]
    fn validate_returns_the_checked_request_with_a_required_challenge() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let challenge = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let mut request = authorize_request(&challenge);
        request.state = Some("state-value".to_string());
        request.nonce = Some("nonce-value".to_string());
        request.prompt = Some("login".to_string());

        let validated = match validate(&request) {
            Ok(validated) => validated,
            Err(_) => panic!("valid authorization request should pass"),
        };

        assert_eq!(validated.response_type, "code");
        assert_eq!(validated.client_id, "test-client");
        assert_eq!(validated.redirect_uri, "https://client.example/callback");
        assert_eq!(validated.scope, "openid");
        assert_eq!(validated.state.as_deref(), Some("state-value"));
        assert_eq!(validated.nonce.as_deref(), Some("nonce-value"));
        assert_eq!(validated.prompts(), &[Prompt::Login]);
        assert_eq!(validated.code_challenge, challenge);
    }

    #[test]
    fn rejects_s256_challenge_with_invalid_base64url() {
        assert!(validate(&authorize_request("not+base64url!")).is_err());
    }

    #[test]
    fn rejects_s256_challenge_with_wrong_decoded_length() {
        assert!(validate(&authorize_request("AA")).is_err());
    }
}
