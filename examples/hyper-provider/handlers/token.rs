use std::convert::Infallible;
use std::sync::Arc;

use crate::auth_code::{AuthorizationCodeRedemption, AuthorizationCodeStore};
use crate::client::ClientRepository;
use crate::config::ProviderConfig;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Bytes};
use serde::Serialize;

use crate::crypto::SigningKeyProvider;
use crate::token as token_service;

#[derive(Debug, Serialize)]
struct TokenErrorResponse {
    pub error: String,
}

fn error_response(
    status: hyper::StatusCode,
    err: &str,
) -> Result<hyper::Response<http_body_util::Full<hyper::body::Bytes>>, std::convert::Infallible> {
    let body = serde_json::to_string(&TokenErrorResponse {
        error: err.to_string(),
    })
    .expect("serializing a simple OAuth error response should not fail");
    Ok(hyper::Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header(hyper::header::PRAGMA, "no-cache")
        .body(http_body_util::Full::new(hyper::body::Bytes::from(body)))
        .unwrap())
}

fn basic_auth_error_response() -> Result<Response<Full<Bytes>>, Infallible> {
    let mut response = error_response(hyper::StatusCode::UNAUTHORIZED, "invalid_client")?;

    response.headers_mut().insert(
        hyper::header::WWW_AUTHENTICATE,
        hyper::header::HeaderValue::from_static("Basic"),
    );

    Ok(response)
}

pub async fn handle<S, K, R>(
    request: Request<impl hyper::body::Body>,
    key_manager: Arc<K>,
    auth_code_store: Arc<S>,
    client_repository: Arc<R>,
    config: Arc<ProviderConfig>,
) -> Result<Response<Full<Bytes>>, Infallible>
where
    S: AuthorizationCodeStore,
    K: SigningKeyProvider,
    R: ClientRepository,
{
    let authorization_header = request
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .map(|value| value.to_str().unwrap_or("").to_string());

    let body = match request.collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return error_response(hyper::StatusCode::BAD_REQUEST, "invalid_request");
        }
    };
    let body = match String::from_utf8(body.to_vec()) {
        Ok(body) => body,
        Err(_) => {
            return error_response(hyper::StatusCode::BAD_REQUEST, "invalid_request");
        }
    };

    let token_request = match token_service::parse_from(&body) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("Failed to parse token request: {}", error);
            return error_response(hyper::StatusCode::BAD_REQUEST, "invalid_request");
        }
    };

    match token_service::validate_token_request(&token_request) {
        Ok(()) => {}
        Err(token_service::TokenError::InvalidRequest) => {
            return error_response(hyper::StatusCode::BAD_REQUEST, "invalid_request");
        }
        Err(token_service::TokenError::UnsupportedGrantType) => {
            return error_response(hyper::StatusCode::BAD_REQUEST, "unsupported_grant_type");
        }
        Err(error) => {
            eprintln!("Unexpected token request validation error: {error:?}");
            return error_response(hyper::StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    }

    let basic_credentials = match authorization_header.as_deref() {
        Some(header) => match token_service::parse_basic_client_credentials(header) {
            Some(credentials) => Some(credentials),
            None => return basic_auth_error_response(),
        },
        None => None,
    };

    let client_id = match (
        basic_credentials.as_ref(),
        token_request.client_id.as_deref(),
    ) {
        (Some(credentials), Some(body_client_id)) => {
            if credentials.client_id != body_client_id {
                return basic_auth_error_response();
            }
            credentials.client_id.as_str()
        }
        (Some(credentials), None) => credentials.client_id.as_str(),
        (None, Some(body_client_id)) => body_client_id,
        (None, None) => {
            return error_response(hyper::StatusCode::BAD_REQUEST, "invalid_client");
        }
    };

    let client = match client_repository.get(client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => {
            if basic_credentials.is_some() {
                return basic_auth_error_response();
            }

            return error_response(hyper::StatusCode::BAD_REQUEST, "invalid_client");
        }
        Err(error) => {
            eprintln!("Client repository failure: {error}");
            return error_response(hyper::StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };

    match token_service::authenticate_client(
        &client,
        token_request.client_id.as_deref(),
        token_request.client_secret.as_deref(),
        basic_credentials.as_ref(),
    ) {
        Ok(()) => {}
        Err(token_service::ClientAuthenticationError::BasicAuthenticationFailed) => {
            return basic_auth_error_response();
        }
        Err(token_service::ClientAuthenticationError::InvalidClient) => {
            return error_response(hyper::StatusCode::BAD_REQUEST, "invalid_client");
        }
    }

    let current_time = match token_service::current_timestamp() {
        Ok(timestamp) => timestamp,
        Err(_) => {
            return error_response(hyper::StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };

    let redemption = AuthorizationCodeRedemption {
        code: token_request.code,
        client_id: client_id.to_string(),
        redirect_uri: token_request.redirect_uri,
        code_verifier: token_request.code_verifier,
    };

    let grant = match auth_code_store.redeem(&redemption, current_time).await {
        Ok(Some(grant)) => grant,
        Ok(None) => return error_response(hyper::StatusCode::BAD_REQUEST, "invalid_grant"),
        Err(error) => {
            eprintln!("Authorization code storage failure: {error}");
            return error_response(hyper::StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };

    let token_response =
        match token_service::issue_response(&*key_manager, &grant, &config, current_time).await {
            Ok(response) => response,
            Err(error) => {
                eprintln!("Failed to issue token response: {error:?}");
                return error_response(hyper::StatusCode::INTERNAL_SERVER_ERROR, "server_error");
            }
        };

    let token_response_body = match serde_json::to_string(&token_response) {
        Ok(body) => body,
        Err(error) => {
            eprintln!("Failed to serialize token response: {}", error);
            return error_response(hyper::StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };

    return Ok(Response::builder()
        .status(200)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header(hyper::header::PRAGMA, "no-cache")
        .body(Full::new(Bytes::from(token_response_body)))
        .unwrap());
}
