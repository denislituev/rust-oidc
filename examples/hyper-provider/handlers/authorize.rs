use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::Full;
use hyper::{Request, Response, body::Bytes};
use tokio::sync::Mutex;

use crate::authorize;
use crate::session::{self, SessionStore};
use crate::token;
use crate::user::UserStore;
use crate::{AuthorizeError, OidcProvider};

pub fn login_redirect(return_to: &str) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("return_to", return_to);

    Ok(Response::builder()
        .status(302)
        .header(
            hyper::header::LOCATION,
            format!("/login?{}", query.finish()),
        )
        .body(Full::new(Bytes::new()))
        .unwrap())
}

pub(crate) fn redirect_with_params(
    redirect_uri: &str,
    params: &[(&str, &str)],
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut url = match url::Url::parse(redirect_uri) {
        Ok(url) => url,
        Err(_) => {
            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Invalid registered redirect URI")))
                .unwrap());
        }
    };

    url.query_pairs_mut().extend_pairs(params.iter().copied());

    Ok(Response::builder()
        .status(302)
        .header("Location", url.as_str())
        .body(Full::new(Bytes::new()))
        .unwrap())
}

pub(crate) fn authorization_error_redirect(
    redirect_uri: &str,
    error: &str,
    state: Option<&str>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut params = vec![("error", error)];

    if let Some(state) = state {
        params.push(("state", state));
    }

    redirect_with_params(redirect_uri, &params)
}

pub async fn handle(
    request: Request<impl hyper::body::Body>,
    provider: &OidcProvider,
    user_store: Arc<UserStore>,
    session_store: Arc<Mutex<SessionStore>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let Some(query) = request.uri().query() else {
        return Ok(Response::builder()
            .status(400)
            .body(Full::new(Bytes::from("Missing query parameters")))
            .unwrap());
    };

    let authorize_request = match authorize::parse_query(query) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("Failed to parse authorization request: {error}");

            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Invalid authorization request")))
                .unwrap());
        }
    };

    let validated_request = match provider
        .validate_authorize_request(&authorize_request)
        .await
    {
        Ok(request) => request,

        Err(AuthorizeError::InvalidRequest(error)) => {
            return authorization_error_redirect(
                &authorize_request.redirect_uri,
                error.oauth_code(),
                authorize_request.state.as_deref(),
            );
        }

        Err(AuthorizeError::InvalidRedirectUri | AuthorizeError::ClientNotFound) => {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from(
                    "Unknown client or invalid redirect URI",
                )))
                .unwrap());
        }

        Err(AuthorizeError::ClientRepository(error)) => {
            eprintln!("Client repository failure: {error}");

            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Could not retrieve client")))
                .unwrap());
        }
    };

    let redirect_to = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/authorize");

    let session_id = request
        .headers()
        .get(hyper::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookie| session::parse_session_id(cookie));

    let Some(session_id) = session_id else {
        return login_redirect(redirect_to);
    };

    let user_id = {
        let store = session_store.lock().await;
        store.get_user_id(&session_id)
    };

    let Some(user_id) = user_id else {
        return login_redirect(redirect_to);
    };

    let Some(user) = user_store.get(&user_id) else {
        return login_redirect(redirect_to);
    };

    // Explicit interaction prompts are handled in a subsequent step.
    if validated_request.requires_interaction() {
        return Ok(Response::builder()
            .status(501)
            .body(Full::new(Bytes::from(
                "Explicit authorization interactions are not implemented in this example yet",
            )))
            .unwrap());
    }

    let now = match token::current_timestamp() {
        Ok(timestamp) => timestamp,
        Err(error) => {
            eprintln!("Could not get current time: {error}");

            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Could not get current time")))
                .unwrap());
        }
    };

    let redirect = match provider
        .complete_authorization(&validated_request, &user.id, now)
        .await
    {
        Ok(redirect) => redirect,

        Err(error) => {
            eprintln!("Could not complete authorization: {error}");

            return Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("Could not complete authorization")))
                .unwrap());
        }
    };

    Ok(Response::builder()
        .status(302)
        .header(hyper::header::LOCATION, redirect.url())
        .body(Full::new(Bytes::new()))
        .unwrap())
}
