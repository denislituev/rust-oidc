use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::Full;
use hyper::{Request, Response, body::Bytes};

use crate::config::ProviderConfig;
use crate::crypto::KeyManager;
use crate::token;
use crate::user::UserStore;

pub async fn handle(
    request: Request<impl hyper::body::Body>,
    key_manager: Arc<KeyManager>,
    user_store: Arc<UserStore>,
    config: Arc<ProviderConfig>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let Some(authorization) = request.headers().get(hyper::header::AUTHORIZATION) else {
        return Ok(Response::builder()
            .status(401)
            .header(hyper::header::WWW_AUTHENTICATE, "Bearer")
            .body(Full::new(Bytes::from("Missing bearer token")))
            .unwrap());
    };

    let Ok(authorization) = authorization.to_str() else {
        return Ok(Response::builder()
            .status(401)
            .header(hyper::header::WWW_AUTHENTICATE, "Bearer")
            .body(Full::new(Bytes::from("Invalid authorization header")))
            .unwrap());
    };

    let Some((scheme, access_token)) = authorization.split_once(' ') else {
        return Ok(Response::builder()
            .status(401)
            .header(hyper::header::WWW_AUTHENTICATE, "Bearer")
            .body(Full::new(Bytes::from("Invalid authorization header")))
            .unwrap());
    };

    if !scheme.eq_ignore_ascii_case("Bearer") || access_token.is_empty() {
        return Ok(Response::builder()
            .status(401)
            .header(hyper::header::WWW_AUTHENTICATE, "Bearer")
            .body(Full::new(Bytes::from("Invalid authorization header")))
            .unwrap());
    }

    let claims = match token::validate_access_token(&*key_manager, access_token, &config).await {
        Ok(claims) => claims,
        Err(_) => {
            return Ok(Response::builder()
                .status(401)
                .header(
                    hyper::header::WWW_AUTHENTICATE,
                    "Bearer error=\"invalid_token\"",
                )
                .body(Full::new(Bytes::from("Invalid access token")))
                .unwrap());
        }
    };

    let Some(user) = user_store.get(&claims.sub) else {
        return Ok(Response::builder()
            .status(401)
            .header(
                hyper::header::WWW_AUTHENTICATE,
                "Bearer error=\"invalid_token\"",
            )
            .body(Full::new(Bytes::from("Unknown user")))
            .unwrap());
    };

    let mut user_info = serde_json::json!({
      "sub": claims.sub,
    });

    if claims
        .scope
        .split_whitespace()
        .any(|scope| scope == "profile")
    {
        user_info["preferred_username"] = serde_json::json!(&user.username);
    }

    let body = match serde_json::to_string(&user_info) {
        Ok(body) => body,
        Err(_) => {
            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Failed to serialize user info")))
                .unwrap());
        }
    };

    return Ok(Response::builder()
        .status(200)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap());
}
