use std::convert::Infallible;

use http_body_util::Full;
use hyper::{Response, body::Bytes};

use crate::OidcProvider;

pub async fn handle(provider: &OidcProvider) -> Result<Response<Full<Bytes>>, Infallible> {
    let jwks = match provider.jwks().await {
        Ok(jwks) => jwks,
        Err(error) => {
            eprintln!("Failed to publish JWKS: {error}");

            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Could not publish JWKS")))
                .unwrap());
        }
    };

    let body = match serde_json::to_vec(&jwks) {
        Ok(body) => body,
        Err(error) => {
            eprintln!("Failed to serialize JWKS: {error}");

            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Could not serialize JWKS")))
                .unwrap());
        }
    };

    Ok(Response::builder()
        .status(200)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

#[cfg(test)]
mod tests {
    use crate::crypto::{KeyManager, SigningKeyProvider};
    use http_body_util::BodyExt;
    use hyper::StatusCode;
    use std::sync::Arc;

    use rust_oidc::OidcProvider;
    use rust_oidc::auth_code::memory::InMemoryAuthorizationCodeStore;
    use rust_oidc::client::InMemoryClientRepository;
    use rust_oidc::config::ProviderConfig;
    use rust_oidc::interaction::memory::InMemoryInteractionStore;

    use super::handle;

    struct TestClaimsProvider;

    #[async_trait::async_trait]
    impl rust_oidc::claims::UserClaimsProvider for TestClaimsProvider {
        async fn claims_for(
            &self,
            _subject: &str,
            _requested_claims: &[String],
        ) -> Result<Option<rust_oidc::claims::UserClaims>, rust_oidc::BoxError> {
            Ok(None)
        }
    }
    #[tokio::test]
    async fn handler_returns_the_jwks_as_json() {
        let key_manager = Arc::new(KeyManager::new().expect("key manager should be created"));

        let provider = OidcProvider::new(
            ProviderConfig::new("http://127.0.0.1:8080").expect("test issuer should be valid"),
            Arc::new(
                InMemoryClientRepository::new(vec![]).expect("client repository should be created"),
            ),
            Arc::new(InMemoryAuthorizationCodeStore::new()),
            key_manager.clone(),
            Arc::new(TestClaimsProvider),
            Arc::new(InMemoryInteractionStore::new()),
        );

        let response = handle(&provider).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[hyper::header::CONTENT_TYPE],
            "application/json"
        );

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let jwks: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
        assert_eq!(jwks["keys"][0]["kty"], "RSA");
        assert_eq!(jwks["keys"][0]["alg"], "RS256");
        assert_eq!(jwks["keys"][0]["use"], "sig");
        let active_key_id = key_manager
            .active_key_id()
            .await
            .expect("active key id should be available");
        assert_eq!(jwks["keys"][0]["kid"], active_key_id);
        assert!(jwks["keys"][0]["n"].as_str().is_some());
        assert!(jwks["keys"][0]["e"].as_str().is_some());
    }
}
