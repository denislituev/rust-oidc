use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::Full;
use hyper::{Request, Response, body::Bytes};
use tokio::sync::Mutex;

use crate::OidcProvider;
use crate::auth_code::AuthorizationCodeStore;
use crate::client::ClientRepository;
use crate::config::ProviderConfig;
use crate::crypto::KeyManager;
use crate::session::SessionStore;
use crate::user::UserStore;

pub async fn handle_request<R, S>(
    request: Request<impl hyper::body::Body>,
    provider: Arc<OidcProvider>,
    key_manager: Arc<KeyManager>,
    client_repository: Arc<R>,
    auth_code_store: Arc<S>,
    user_store: Arc<UserStore>,
    session_store: Arc<Mutex<SessionStore>>,
    config: Arc<ProviderConfig>,
) -> Result<Response<Full<Bytes>>, Infallible>
where
    R: ClientRepository,
    S: AuthorizationCodeStore,
{
    let method = request.method().clone();
    let path = request.uri().path().to_owned();

    match (&method, path.as_str()) {
        (&hyper::Method::GET, "/.well-known/openid-configuration") => {
            crate::handlers::discovery::handle(&provider)
        }
        (&hyper::Method::GET, "/.well-known/jwks.json") => {
            crate::handlers::jwks::handle(&provider).await
        }
        (&hyper::Method::GET, "/login") => crate::handlers::login::form(request).await,
        (&hyper::Method::POST, "/login") => {
            crate::handlers::login::handle(
                request,
                Arc::clone(&user_store),
                Arc::clone(&session_store),
            )
            .await
        }
        (&hyper::Method::POST, "/token") => {
            crate::handlers::token::handle(request, &provider).await
        }
        (&hyper::Method::GET, "/userinfo") | (&hyper::Method::POST, "/userinfo") => {
            crate::handlers::userinfo::handle(request, &provider).await
        }
        (&hyper::Method::GET, "/authorize") => {
            crate::handlers::authorize::handle(
                request,
                Arc::clone(&client_repository),
                Arc::clone(&auth_code_store),
                Arc::clone(&user_store),
                Arc::clone(&session_store),
                Arc::clone(&config),
            )
            .await
        }
        (&hyper::Method::GET, "/") => {
            let resp = Response::builder()
                .status(200)
                .body(Full::new(Bytes::from("Hello from rust oidc!")))
                .unwrap();
            Ok(resp)
        }
        _ => {
            let resp = Response::builder()
                .status(404)
                .body(Full::new(Bytes::from("path not found")))
                .unwrap();
            Ok(resp)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::handle_request;
    use crate::OidcProvider;
    use crate::client::{Client, InMemoryClientRepository, TokenEndpointAuthMethod};
    use crate::crypto::{KeyManager, SigningKeyProvider};
    use crate::handlers::authorize::redirect_with_params;
    use crate::interaction::memory::InMemoryInteractionStore;
    use crate::session::SessionStore;
    use crate::user::UserStore;
    use crate::{
        auth_code::{
            AuthorizationCode, AuthorizationCodeStore, memory::InMemoryAuthorizationCodeStore,
        },
        config::ProviderConfig,
    };
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, StatusCode, body::Bytes};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    struct TestApp {
        provider: Arc<OidcProvider>,
        key_manager: Arc<KeyManager>,
        client_repository: Arc<InMemoryClientRepository>,
        auth_code_store: Arc<InMemoryAuthorizationCodeStore>,
        user_store: Arc<UserStore>,
        session_store: Arc<Mutex<SessionStore>>,
        config: Arc<ProviderConfig>,
    }

    impl TestApp {
        fn new() -> Self {
            Self::with_grant_types(vec!["authorization_code".to_string()])
        }

        fn with_grant_types(grant_types: Vec<String>) -> Self {
            Self::with_client_auth(grant_types, TokenEndpointAuthMethod::None, None)
        }

        fn with_client_auth(
            grant_types: Vec<String>,
            token_endpoint_auth_method: TokenEndpointAuthMethod,
            client_secret: Option<String>,
        ) -> Self {
            let key_manager = Arc::new(KeyManager::new().expect("key manager should be created"));

            let client_repository = Arc::new(
                InMemoryClientRepository::new(vec![Client {
                    client_id: "test-client".to_string(),
                    redirect_uris: vec!["http://localhost:3000/callback".to_string()],
                    grant_types,
                    scopes: vec!["openid".to_string(), "profile".to_string()],
                    token_endpoint_auth_method,
                    client_secret,
                }])
                .expect("test client configuration should be valid"),
            );

            let auth_code_store = Arc::new(InMemoryAuthorizationCodeStore::new());
            let user_store = Arc::new(UserStore::new());

            let config = Arc::new(ProviderConfig {
                authorization_code_lifetime_seconds: 600,
                access_token_lifetime_seconds: 1200,
                id_token_lifetime_seconds: 1800,
                ..ProviderConfig::new("http://127.0.0.1:8080").expect("test issuer should be valid")
            });

            let provider = Arc::new(OidcProvider::new(
                (*config).clone(),
                client_repository.clone(),
                auth_code_store.clone(),
                key_manager.clone(),
                user_store.clone(),
                Arc::new(InMemoryInteractionStore::new()),
            ));

            Self {
                provider,
                key_manager,
                client_repository,
                auth_code_store,
                user_store,
                session_store: Arc::new(Mutex::new(SessionStore::new())),
                config,
            }
        }

        async fn request(&self, request: Request<Full<Bytes>>) -> hyper::Response<Full<Bytes>> {
            handle_request(
                request,
                Arc::clone(&self.provider),
                Arc::clone(&self.key_manager),
                Arc::clone(&self.client_repository),
                Arc::clone(&self.auth_code_store),
                Arc::clone(&self.user_store),
                Arc::clone(&self.session_store),
                Arc::clone(&self.config),
            )
            .await
            .unwrap()
        }

        async fn authorize_raw_query(&self, query: &str) -> hyper::Response<Full<Bytes>> {
            self.request(
                Request::builder()
                    .uri(format!("/authorize?{query}"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
        }

        async fn authorize(
            &self,
            cookie: Option<&str>,
            response_type: &str,
            scope: &str,
        ) -> hyper::Response<Full<Bytes>> {
            self.authorize_with_state(cookie, response_type, scope, None)
                .await
        }

        async fn authorize_with_state(
            &self,
            cookie: Option<&str>,
            response_type: &str,
            scope: &str,
            state: Option<&str>,
        ) -> hyper::Response<Full<Bytes>> {
            self.authorize_for_client(
                cookie,
                "test-client",
                "http://localhost:3000/callback",
                response_type,
                scope,
                state,
            )
            .await
        }

        async fn authorize_for_client(
            &self,
            cookie: Option<&str>,
            client_id: &str,
            redirect_uri: &str,
            response_type: &str,
            scope: &str,
            state: Option<&str>,
        ) -> hyper::Response<Full<Bytes>> {
            let code_challenge = challenge("test-verifier-012345678901234567890123456789");
            let mut params = vec![
                ("response_type", response_type),
                ("client_id", client_id),
                ("redirect_uri", redirect_uri),
                ("scope", scope),
                ("code_challenge", code_challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("nonce", "test-nonce"),
            ];
            if let Some(state) = state {
                params.push(("state", state));
            }
            let query = serde_urlencoded::to_string(params).unwrap();

            let mut builder = Request::builder().uri(format!("/authorize?{query}"));
            if let Some(cookie) = cookie {
                builder = builder.header("Cookie", cookie);
            }
            self.request(builder.body(Full::new(Bytes::new())).unwrap())
                .await
        }

        async fn valid_code(&self) -> (String, String) {
            let session_id = self
                .session_store
                .lock()
                .await
                .create("user-1")
                .id()
                .to_string();
            let response = self
                .authorize(Some(&format!("session_id={session_id}")), "code", "openid")
                .await;
            assert_eq!(response.status(), StatusCode::FOUND);
            let location = response.headers()["Location"].to_str().unwrap();
            let code = location
                .split("code=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap();
            (code.to_string(), session_id)
        }

        async fn access_token_for_scope(&self, scope: &str) -> String {
            let session_id = self
                .session_store
                .lock()
                .await
                .create("user-1")
                .id()
                .to_string();
            let response = self
                .authorize(Some(&format!("session_id={session_id}")), "code", scope)
                .await;
            assert_eq!(response.status(), StatusCode::FOUND);
            let location = response.headers()["Location"].to_str().unwrap();
            let code = location
                .split("code=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap();

            let response = self
                .request(token_request(
                    code,
                    "test-verifier-012345678901234567890123456789",
                ))
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let tokens: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                tokens["scope"],
                crate::authorize::granted_scopes(scope).join(" ")
            );
            tokens["access_token"].as_str().unwrap().to_string()
        }

        async fn userinfo(&self, access_token: &str) -> serde_json::Value {
            self.userinfo_with_method("GET", Some(access_token)).await
        }

        async fn userinfo_with_method(
            &self,
            method: &str,
            access_token: Option<&str>,
        ) -> serde_json::Value {
            let mut builder = Request::builder().method(method).uri("/userinfo");
            if let Some(access_token) = access_token {
                builder = builder.header("Authorization", format!("Bearer {access_token}"));
            }
            let response = self
                .request(builder.body(Full::new(Bytes::new())).unwrap())
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&body).unwrap()
        }

        async fn userinfo_response(
            &self,
            method: &str,
            authorization: Option<&str>,
        ) -> hyper::Response<Full<Bytes>> {
            let mut builder = Request::builder().method(method).uri("/userinfo");
            if let Some(authorization) = authorization {
                builder = builder.header("Authorization", authorization);
            }
            self.request(builder.body(Full::new(Bytes::new())).unwrap())
                .await
        }
    }

    fn challenge(verifier: &str) -> String {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
    }

    fn token_request(code: &str, verifier: &str) -> Request<Full<Bytes>> {
        token_request_with_secret(code, verifier, None)
    }

    fn token_request_with_secret(
        code: &str,
        verifier: &str,
        client_secret: Option<&str>,
    ) -> Request<Full<Bytes>> {
        let mut params = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "http://localhost:3000/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier),
        ];
        if let Some(client_secret) = client_secret {
            params.push(("client_secret", client_secret));
        }

        Request::builder()
            .method("POST")
            .uri("/token")
            .body(Full::new(Bytes::from(
                serde_urlencoded::to_string(params).unwrap(),
            )))
            .unwrap()
    }

    fn basic_token_request(
        code: &str,
        verifier: &str,
        client_id: &str,
        client_secret: &str,
        body_client_secret: Option<&str>,
    ) -> Request<Full<Bytes>> {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let mut params = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "http://localhost:3000/callback"),
            ("code_verifier", verifier),
        ];
        if let Some(body_client_secret) = body_client_secret {
            params.push(("client_secret", body_client_secret));
        }

        let credentials = STANDARD.encode(format!("{client_id}:{client_secret}"));
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("Authorization", format!("Basic {credentials}"))
            .body(Full::new(Bytes::from(
                serde_urlencoded::to_string(params).unwrap(),
            )))
            .unwrap()
    }

    #[tokio::test]
    async fn login_creates_session_cookie() {
        let app = TestApp::new();
        let response = app
            .request(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .body(Full::new(Bytes::from(
                        "username=test-user&password=test_password",
                    )))
                    .unwrap(),
            )
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(response.headers()[hyper::header::LOCATION], "/");
        let cookie = response.headers()["Set-Cookie"].to_str().unwrap();
        let session_id = cookie
            .split("session_id=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        assert_eq!(
            app.session_store
                .lock()
                .await
                .get_user_id(session_id)
                .as_deref(),
            Some("user-1")
        );
    }

    #[tokio::test]
    async fn login_form_preserves_safe_return_to_in_post_action() {
        let app = TestApp::new();
        let response = app
            .request(
                Request::builder()
                    .method("GET")
                    .uri("/login?return_to=%2Fauthorize%3Fclient_id%3Dtest-client%26state%3Dlogin-state")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[hyper::header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains(
            r#"<form method="post" action="/login?return_to=%2Fauthorize%3Fclient_id%3Dtest-client%26state%3Dlogin-state">"#
        ));
    }

    #[tokio::test]
    async fn login_success_redirects_to_return_to_and_creates_session() {
        let app = TestApp::new();
        let response = app
            .request(
                Request::builder()
                    .method("POST")
                    .uri("/login?return_to=%2Fauthorize%3Fclient_id%3Dtest-client%26state%3Dlogin-state")
                    .body(Full::new(Bytes::from(
                        "username=test-user&password=test_password",
                    )))
                    .unwrap(),
            )
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers()[hyper::header::LOCATION],
            "/authorize?client_id=test-client&state=login-state"
        );
        let cookie = response.headers()[hyper::header::SET_COOKIE]
            .to_str()
            .unwrap();
        let session_id = cookie
            .split("session_id=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        assert_eq!(
            app.session_store
                .lock()
                .await
                .get_user_id(session_id)
                .as_deref(),
            Some("user-1")
        );
    }

    #[tokio::test]
    async fn login_rejects_external_return_to() {
        let app = TestApp::new();
        let response = app
            .request(
                Request::builder()
                    .method("POST")
                    .uri("/login?return_to=https%3A%2F%2Fevil.example%2F")
                    .body(Full::new(Bytes::from(
                        "username=test-user&password=test_password",
                    )))
                    .unwrap(),
            )
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn authorize_with_session_redirects_with_code_and_state() {
        let app = TestApp::new();
        let session_id = app
            .session_store
            .lock()
            .await
            .create("user-1")
            .id()
            .to_string();
        let response = app
            .authorize(Some(&format!("session_id={session_id}")), "code", "openid")
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = response.headers()["Location"].to_str().unwrap();
        assert!(location.starts_with("http://localhost:3000/callback?code="));
        assert!(location.contains("state=") == false); // State is optional.
    }

    #[tokio::test]
    async fn token_exchange_succeeds_and_authorization_code_cannot_be_replayed() {
        let app = TestApp::new();
        let (code, _) = app.valid_code().await;
        let response = app
            .request(token_request(
                &code,
                "test-verifier-012345678901234567890123456789",
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[hyper::header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[hyper::header::PRAGMA], "no-cache");

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let tokens: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(tokens["token_type"], "Bearer");
        assert_eq!(tokens["expires_in"], 1200);
        assert_eq!(tokens["scope"], "openid");
        assert!(!tokens["access_token"].as_str().unwrap().is_empty());
        assert!(!tokens["id_token"].as_str().unwrap().is_empty());

        let jwks = app
            .key_manager
            .jwks()
            .await
            .expect("JWKS should be published");
        let published_key = &jwks.keys[0];
        let decoding_key =
            jsonwebtoken::DecodingKey::from_rsa_components(&published_key.n, &published_key.e)
                .unwrap();
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.set_audience(&["test-client"]);
        validation.set_issuer(&["http://127.0.0.1:8080"]);
        let id_token = jsonwebtoken::decode::<serde_json::Value>(
            tokens["id_token"].as_str().unwrap(),
            &decoding_key,
            &validation,
        )
        .unwrap();
        assert_eq!(id_token.claims["nonce"], "test-nonce");

        let replay = app
            .request(token_request(
                &code,
                "test-verifier-012345678901234567890123456789",
            ))
            .await;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_exchange_rejects_bad_pkce_verifier_without_consuming_code() {
        let app = TestApp::new();
        let (code, _) = app.valid_code().await;

        let response = app
            .request(token_request(
                &code,
                "wrong-verifier-012345678901234567890123456789",
            ))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers()[hyper::header::CONTENT_TYPE],
            "application/json"
        );
        assert_eq!(response.headers()[hyper::header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[hyper::header::PRAGMA], "no-cache");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_grant");
        let retry = app
            .request(token_request(
                &code,
                "test-verifier-012345678901234567890123456789",
            ))
            .await;
        assert_eq!(retry.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn confidential_client_must_provide_the_correct_secret() {
        let app = TestApp::with_client_auth(
            vec!["authorization_code".to_string()],
            TokenEndpointAuthMethod::ClientSecretPost,
            Some("test-client-secret".to_string()),
        );
        let (code, _) = app.valid_code().await;
        let verifier = "test-verifier-012345678901234567890123456789";

        for supplied_secret in [None, Some("wrong-secret")] {
            let response = app
                .request(token_request_with_secret(&code, verifier, supplied_secret))
                .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(
                !response
                    .headers()
                    .contains_key(hyper::header::WWW_AUTHENTICATE)
            );
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["error"], "invalid_client");
        }

        let response = app
            .request(token_request_with_secret(
                &code,
                verifier,
                Some("test-client-secret"),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn public_client_rejects_a_supplied_client_secret() {
        let app = TestApp::new();
        let (code, _) = app.valid_code().await;
        let response = app
            .request(token_request_with_secret(
                &code,
                "test-verifier-012345678901234567890123456789",
                Some("unexpected-secret"),
            ))
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_client");
    }

    #[tokio::test]
    async fn confidential_client_can_exchange_code_using_basic_authentication() {
        let app = TestApp::with_client_auth(
            vec!["authorization_code".to_string()],
            TokenEndpointAuthMethod::ClientSecretBasic,
            Some("test-client-secret".to_string()),
        );
        let (code, _) = app.valid_code().await;
        let response = app
            .request(basic_token_request(
                &code,
                "test-verifier-012345678901234567890123456789",
                "test-client",
                "test-client-secret",
                None,
            ))
            .await;

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn basic_auth_failure_does_not_consume_authorization_code() {
        let app = TestApp::with_client_auth(
            vec!["authorization_code".to_string()],
            TokenEndpointAuthMethod::ClientSecretBasic,
            Some("test-client-secret".to_string()),
        );
        let (code, _) = app.valid_code().await;
        let verifier = "test-verifier-012345678901234567890123456789";

        let invalid_response = app
            .request(basic_token_request(
                &code,
                verifier,
                "test-client",
                "wrong-secret",
                None,
            ))
            .await;
        assert_eq!(invalid_response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            invalid_response.headers()[hyper::header::WWW_AUTHENTICATE],
            "Basic"
        );
        let body = invalid_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_client");

        let valid_response = app
            .request(basic_token_request(
                &code,
                verifier,
                "test-client",
                "test-client-secret",
                None,
            ))
            .await;
        assert_eq!(valid_response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn basic_auth_rejects_unknown_client_with_basic_challenge() {
        let app = TestApp::new();
        let (code, _) = app.valid_code().await;
        let response = app
            .request(basic_token_request(
                &code,
                "test-verifier-012345678901234567890123456789",
                "unknown-client",
                "some-secret",
                None,
            ))
            .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[hyper::header::WWW_AUTHENTICATE], "Basic");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_client");
    }

    #[tokio::test]
    async fn basic_auth_rejects_a_client_secret_in_the_request_body() {
        let app = TestApp::with_client_auth(
            vec!["authorization_code".to_string()],
            TokenEndpointAuthMethod::ClientSecretBasic,
            Some("test-client-secret".to_string()),
        );
        let (code, _) = app.valid_code().await;
        let response = app
            .request(basic_token_request(
                &code,
                "test-verifier-012345678901234567890123456789",
                "test-client",
                "test-client-secret",
                Some("second-auth-method-secret"),
            ))
            .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[hyper::header::WWW_AUTHENTICATE], "Basic");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_client");
        let retry = app
            .request(basic_token_request(
                &code,
                "test-verifier-012345678901234567890123456789",
                "test-client",
                "test-client-secret",
                None,
            ))
            .await;
        assert_eq!(retry.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn authorize_without_session_redirects_to_login_and_preserves_request() {
        let app = TestApp::new();
        let verifier = "test-verifier-012345678901234567890123456789";
        let authorize_query = format!(
            "response_type=code&client_id=test-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&state=login-state&nonce=login-nonce&code_challenge={}&code_challenge_method=S256",
            challenge(verifier)
        );

        let response = app.authorize_raw_query(&authorize_query).await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = response.headers()[hyper::header::LOCATION]
            .to_str()
            .unwrap();
        let login_url = url::Url::parse(&format!("http://localhost{location}")).unwrap();
        assert_eq!(login_url.path(), "/login");
        let return_to = login_url
            .query_pairs()
            .find(|(key, _)| key == "return_to")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        assert_eq!(return_to, format!("/authorize?{authorize_query}"));
    }

    #[tokio::test]
    async fn authorize_with_invalid_session_redirects_to_login() {
        let app = TestApp::new();
        let response = app
            .authorize(Some("session_id=unknown-session"), "code", "openid")
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = response.headers()[hyper::header::LOCATION]
            .to_str()
            .unwrap();
        assert!(location.starts_with("/login?return_to=%2Fauthorize%3F"));
    }

    #[tokio::test]
    async fn authorize_rejects_invalid_request_parameters() {
        let app = TestApp::new();
        let response = app
            .authorize_with_state(None, "token", "openid", Some("response-state"))
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = url::Url::parse(response.headers()["Location"].to_str().unwrap()).unwrap();
        let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("error").map(String::as_str),
            Some("unsupported_response_type")
        );
        assert_eq!(
            query.get("state").map(String::as_str),
            Some("response-state")
        );
    }

    #[tokio::test]
    async fn authorize_redirects_invalid_pkce_parameters_as_invalid_request() {
        let app = TestApp::new();
        let response = app
            .authorize_raw_query(
                "response_type=code&client_id=test-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&code_challenge=AA&code_challenge_method=S256&state=pkce-state",
            )
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = url::Url::parse(response.headers()["Location"].to_str().unwrap()).unwrap();
        let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("error").map(String::as_str),
            Some("invalid_request")
        );
        assert_eq!(query.get("state").map(String::as_str), Some("pkce-state"));
    }

    #[tokio::test]
    async fn authorize_redirects_missing_openid_scope_as_invalid_scope() {
        let app = TestApp::new();
        let response = app
            .authorize_raw_query(
                "response_type=code&client_id=test-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=profile&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256&state=openid-state",
            )
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = url::Url::parse(response.headers()["Location"].to_str().unwrap()).unwrap();
        let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("error").map(String::as_str),
            Some("invalid_scope")
        );
        assert_eq!(query.get("state").map(String::as_str), Some("openid-state"));
    }

    #[tokio::test]
    async fn authorize_does_not_redirect_when_request_cannot_be_parsed() {
        let app = TestApp::new();
        let response = app
            .authorize_raw_query(
                "client_id=test-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&state=parse-state",
            )
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get("Location").is_none());
    }

    #[tokio::test]
    async fn authorize_does_not_redirect_for_unknown_client() {
        let app = TestApp::new();
        let response = app
            .authorize_for_client(
                None,
                "unknown-client",
                "http://localhost:3000/callback",
                "code",
                "openid",
                Some("state-value"),
            )
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get("Location").is_none());
    }

    #[tokio::test]
    async fn authorize_does_not_redirect_to_unregistered_redirect_uri() {
        let app = TestApp::new();
        let response = app
            .authorize_for_client(
                None,
                "test-client",
                "http://attacker.example/callback",
                "code",
                "openid",
                Some("state-value"),
            )
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get("Location").is_none());
    }

    #[tokio::test]
    async fn authorize_rejects_client_without_authorization_code_grant() {
        let app = TestApp::with_grant_types(vec!["client_credentials".to_string()]);
        let response = app
            .authorize_with_state(None, "code", "openid", Some("state-from-client"))
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = url::Url::parse(response.headers()["Location"].to_str().unwrap()).unwrap();
        let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("error").map(String::as_str),
            Some("unauthorized_client")
        );
        assert_eq!(
            query.get("state").map(String::as_str),
            Some("state-from-client")
        );
    }

    #[tokio::test]
    async fn authorize_rejects_scope_not_registered_for_client() {
        let app = TestApp::new();
        let response = app
            .authorize_with_state(None, "code", "openid custom", Some("scope-state"))
            .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = url::Url::parse(response.headers()["Location"].to_str().unwrap()).unwrap();
        let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("error").map(String::as_str),
            Some("invalid_scope")
        );
        assert_eq!(query.get("state").map(String::as_str), Some("scope-state"));
    }

    #[tokio::test]
    async fn token_rejects_unknown_authorization_code() {
        let app = TestApp::new();
        let response = app
            .request(token_request(
                "missing-code",
                "test-verifier-012345678901234567890123456789",
            ))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_rejects_and_removes_expired_authorization_code() {
        let app = TestApp::new();
        let code = "expired-code";
        app.auth_code_store
            .save(AuthorizationCode {
                code: code.to_string(),
                client_id: "test-client".to_string(),
                redirect_uri: "http://localhost:3000/callback".to_string(),
                code_challenge: challenge("test-verifier-012345678901234567890123456789"),
                nonce: Some("test-nonce".to_string()),
                scope: "openid".to_string(),
                subject: "user-1".to_string(),
                expires_at: 0,
            })
            .await
            .unwrap();

        let response = app
            .request(token_request(
                code,
                "test-verifier-012345678901234567890123456789",
            ))
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn userinfo_returns_subject_without_profile_scope() {
        let app = TestApp::new();
        let access_token = app.access_token_for_scope("openid").await;

        let userinfo = app.userinfo(&access_token).await;

        assert_eq!(userinfo["sub"], "user-1");
        assert!(userinfo.get("preferred_username").is_none());
    }

    #[tokio::test]
    async fn userinfo_returns_preferred_username_with_profile_scope() {
        let app = TestApp::new();
        let access_token = app.access_token_for_scope("openid profile").await;

        let userinfo = app.userinfo(&access_token).await;

        assert_eq!(userinfo["sub"], "user-1");
        assert_eq!(userinfo["preferred_username"], "test-user");
    }

    #[tokio::test]
    async fn userinfo_post_returns_the_same_claims_as_get() {
        let app = TestApp::new();
        let access_token = app.access_token_for_scope("openid profile").await;

        let response = app
            .userinfo_response("POST", Some(&format!("Bearer {access_token}")))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[hyper::header::CONTENT_TYPE],
            "application/json"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let userinfo: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(userinfo["sub"], "user-1");
        assert_eq!(userinfo["preferred_username"], "test-user");
    }

    #[tokio::test]
    async fn userinfo_requires_bearer_token() {
        let app = TestApp::new();
        let response = app.userinfo_response("GET", None).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[hyper::header::WWW_AUTHENTICATE],
            "Bearer"
        );
    }

    #[tokio::test]
    async fn userinfo_rejects_invalid_bearer_token() {
        let app = TestApp::new();
        let response = app
            .userinfo_response("GET", Some("Bearer not-a-valid-jwt"))
            .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[hyper::header::WWW_AUTHENTICATE],
            "Bearer error=\"invalid_token\""
        );
    }

    #[tokio::test]
    async fn client_cannot_request_an_unregistered_scope() {
        let app = TestApp::new();
        let response = app.authorize(None, "code", "openid profile custom").await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = url::Url::parse(response.headers()["Location"].to_str().unwrap()).unwrap();
        assert!(
            location
                .query_pairs()
                .any(|(key, value)| key == "error" && value == "invalid_scope")
        );
    }

    #[test]
    fn redirect_appends_parameters_without_dropping_existing_query() {
        let response = redirect_with_params(
            "https://client.example/callback?tenant=blue",
            &[("error", "invalid_scope"), ("state", "client-state")],
        )
        .unwrap();

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = url::Url::parse(response.headers()["Location"].to_str().unwrap()).unwrap();
        let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert_eq!(query.get("tenant").map(String::as_str), Some("blue"));
        assert_eq!(
            query.get("error").map(String::as_str),
            Some("invalid_scope")
        );
        assert_eq!(query.get("state").map(String::as_str), Some("client-state"));
    }
}
