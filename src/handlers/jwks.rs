use std::convert::Infallible;

use crate::crypto::SigningKeyProvider;
use http_body_util::Full;
use hyper::{Response, body::Bytes};

pub async fn handle<K: SigningKeyProvider>(
    key_provider: &K,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let jwks = match key_provider.jwks().await {
        Ok(jwks) => jwks,
        Err(error) => {
            eprintln!("Failed to publish JWKS: {error}");
            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Could not publish JWKS")))
                .unwrap());
        }
    };

    let response = serde_json::to_string(&jwks).unwrap();

    Ok(Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(response)))
        .unwrap())
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use hyper::StatusCode;

    use crate::crypto::{KeyManager, SigningKeyProvider};

    use super::handle;

    #[tokio::test]
    async fn handler_returns_the_jwks_as_json() {
        let key_manager = KeyManager::new().expect("key manager should be created");

        let response = handle(&key_manager).await.unwrap();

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
