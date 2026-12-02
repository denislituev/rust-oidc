use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::Full;
use hyper::{Request, Response, body::Bytes};

use crate::claims::{UserClaimsProvider, requested_claims_for_scopes};
use crate::config::ProviderConfig;
use crate::crypto::SigningKeyProvider;
use crate::token;

pub async fn handle<K, U>(
    request: Request<impl hyper::body::Body>,
    key_manager: Arc<K>,
    claims_provider: Arc<U>,
    config: Arc<ProviderConfig>,
) -> Result<Response<Full<Bytes>>, Infallible>
where
    K: SigningKeyProvider,
    U: UserClaimsProvider,
{
    let Some(authorization) = request.headers().get(hyper::header::AUTHORIZATION) else {
        return unauthorized("Missing bearer token");
    };

    let Ok(authorization) = authorization.to_str() else {
        return unauthorized("Invalid authorization header");
    };

    let Some((scheme, access_token)) = authorization.split_once(' ') else {
        return unauthorized("Invalid authorization header");
    };

    if !scheme.eq_ignore_ascii_case("Bearer") || access_token.is_empty() {
        return unauthorized("Invalid authorization header");
    }

    let access_token_claims =
        match token::validate_access_token(&*key_manager, access_token, &config).await {
            Ok(claims) => claims,
            Err(_) => {
                return invalid_token("Invalid access token");
            }
        };

    let requested_claims = requested_claims_for_scopes(&access_token_claims.scope);

    let user_claims = match claims_provider
        .claims_for(&access_token_claims.sub, &requested_claims)
        .await
    {
        Ok(Some(claims)) => claims,
        Ok(None) => {
            return invalid_token("Unknown subject");
        }
        Err(error) => {
            eprintln!("User claims provider failure: {error}");

            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Could not retrieve user claims")))
                .unwrap());
        }
    };

    let mut response_claims = serde_json::Map::new();

    // The subject always comes from the verified access token.
    response_claims.insert(
        "sub".to_string(),
        serde_json::Value::String(access_token_claims.sub),
    );

    // Never trust a provider-supplied "sub".
    // Also filter claims defensively against the granted scopes.
    for (name, value) in user_claims.claims {
        if name != "sub" && requested_claims.iter().any(|claim| claim == &name) {
            response_claims.insert(name, value);
        }
    }

    let body = match serde_json::to_string(&response_claims) {
        Ok(body) => body,
        Err(_) => {
            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Failed to serialize user info")))
                .unwrap());
        }
    };

    Ok(Response::builder()
        .status(200)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

fn unauthorized(message: &str) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(Response::builder()
        .status(401)
        .header(hyper::header::WWW_AUTHENTICATE, "Bearer")
        .body(Full::new(Bytes::from(message.to_string())))
        .unwrap())
}

fn invalid_token(message: &str) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(Response::builder()
        .status(401)
        .header(
            hyper::header::WWW_AUTHENTICATE,
            "Bearer error=\"invalid_token\"",
        )
        .body(Full::new(Bytes::from(message.to_string())))
        .unwrap())
}
