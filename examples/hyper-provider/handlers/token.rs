use std::convert::Infallible;

use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Bytes};

use crate::{OidcProvider, token};

fn error_response(status: StatusCode, error: &str) -> Result<Response<Full<Bytes>>, Infallible> {
    let body = serde_json::json!({
        "error": error,
    });

    let body = serde_json::to_vec(&body).expect("OAuth error response should serialize");

    Ok(Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header(hyper::header::PRAGMA, "no-cache")
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

fn basic_auth_error_response() -> Result<Response<Full<Bytes>>, Infallible> {
    let mut response = error_response(StatusCode::UNAUTHORIZED, "invalid_client")?;

    response.headers_mut().insert(
        hyper::header::WWW_AUTHENTICATE,
        hyper::header::HeaderValue::from_static("Basic"),
    );

    Ok(response)
}

pub async fn handle(
    request: Request<impl hyper::body::Body>,
    provider: &OidcProvider,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let authorization_header = request
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .map(|value| value.to_str().map(str::to_owned));

    let authorization_header = match authorization_header {
        Some(Ok(value)) => Some(value),
        Some(Err(_)) => return basic_auth_error_response(),
        None => None,
    };

    let basic_credentials = match authorization_header.as_deref() {
        Some(header) => match token::parse_basic_client_credentials(header) {
            Some(credentials) => Some(credentials),
            None => return basic_auth_error_response(),
        },
        None => None,
    };

    let body = match request.collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return error_response(StatusCode::BAD_REQUEST, "invalid_request");
        }
    };

    let body = match std::str::from_utf8(&body) {
        Ok(body) => body,
        Err(_) => {
            return error_response(StatusCode::BAD_REQUEST, "invalid_request");
        }
    };

    let token_request = match token::parse_from(body) {
        Ok(request) => request,
        Err(_) => {
            return error_response(StatusCode::BAD_REQUEST, "invalid_request");
        }
    };

    let now = match token::current_timestamp() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("Could not get current timestamp: {error}");

            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };

    let response = match provider
        .exchange_token(&token_request, basic_credentials.as_ref(), now)
        .await
    {
        Ok(response) => response,
        Err(error) => {
            let oauth_error = error.oauth_code();

            eprintln!("Token endpoint failed: {error}");

            if oauth_error == "invalid_client" && basic_credentials.is_some() {
                return basic_auth_error_response();
            }

            let status = match oauth_error {
                "server_error" => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_REQUEST,
            };

            return error_response(status, oauth_error);
        }
    };

    let body = match serde_json::to_vec(&response) {
        Ok(body) => body,
        Err(error) => {
            eprintln!("Failed to serialize token response: {error}");

            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header(hyper::header::PRAGMA, "no-cache")
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}
