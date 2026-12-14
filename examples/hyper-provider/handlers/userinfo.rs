use std::convert::Infallible;

use http_body_util::Full;
use hyper::{Request, Response, StatusCode, body::Bytes};

use crate::OidcProvider;

fn error_response(
    status: StatusCode,
    message: &str,
    challenge: Option<&str>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut builder = Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::CACHE_CONTROL, "no-store");

    if let Some(challenge) = challenge {
        builder = builder.header(hyper::header::WWW_AUTHENTICATE, challenge);
    }

    let body = serde_json::json!({
        "error": message,
    });

    let body = serde_json::to_vec(&body).expect("UserInfo error response should serialize");

    Ok(builder.body(Full::new(Bytes::from(body))).unwrap())
}

pub async fn handle(
    request: Request<impl hyper::body::Body>,
    provider: &OidcProvider,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let Some(authorization) = request.headers().get(hyper::header::AUTHORIZATION) else {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_token", Some("Bearer"));
    };

    let Ok(authorization) = authorization.to_str() else {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_token", Some("Bearer"));
    };

    let Some((scheme, access_token)) = authorization.split_once(' ') else {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_token", Some("Bearer"));
    };

    if !scheme.eq_ignore_ascii_case("Bearer") || access_token.trim().is_empty() {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_token", Some("Bearer"));
    }

    let claims = match provider.userinfo(access_token.trim()).await {
        Ok(claims) => claims,
        Err(error) => {
            let oauth_error = error.oauth_code();

            eprintln!("UserInfo request failed: {error}");

            let status = if oauth_error == "invalid_token" {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };

            let challenge = if oauth_error == "invalid_token" {
                Some("Bearer error=\"invalid_token\"")
            } else {
                None
            };

            return error_response(status, oauth_error, challenge);
        }
    };

    let body = match serde_json::to_vec(&claims) {
        Ok(body) => body,
        Err(error) => {
            eprintln!("Failed to serialize UserInfo response: {error}");

            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
        }
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}
