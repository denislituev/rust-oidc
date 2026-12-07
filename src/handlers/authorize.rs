use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::Full;
use hyper::{Request, Response, body::Bytes};
use tokio::sync::Mutex;

use crate::auth_code::{self, AuthorizationCodeStore};
use crate::authorize;
use crate::client::ClientRepository;
use crate::config::ProviderConfig;
use crate::session::{self, SessionStore};
use crate::token;
use crate::user::UserStore;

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

pub async fn handle<R, S>(
    request: Request<impl hyper::body::Body>,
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
    let Some(query) = request.uri().query() else {
        return Ok(Response::builder()
            .status(400)
            .body(Full::new(Bytes::from("Missing query parameters")))
            .unwrap());
    };

    match authorize::parse_query(query) {
        Ok(authorize_request) => {
            println!("{:?}", authorize_request);

            let client = match client_repository.get(&authorize_request.client_id).await {
                Ok(Some(client)) => client,
                Ok(None) => {
                    return Ok(Response::builder()
                        .status(400)
                        .body(Full::new(Bytes::from("Unknown client_id")))
                        .unwrap());
                }
                Err(error) => {
                    eprintln!("Client repository failure: {error}");

                    return Ok(Response::builder()
                        .status(500)
                        .body(Full::new(Bytes::from("Could not retrieve client")))
                        .unwrap());
                }
            };
            if !client
                .redirect_uris
                .iter()
                .any(|uri| uri == &authorize_request.redirect_uri)
            {
                return Ok(Response::builder()
                    .status(400)
                    .body(Full::new(Bytes::from("Invalid redirect_uri")))
                    .unwrap());
            }

            let validated_request = match authorize::validate(&authorize_request) {
                Ok(request) => request,
                Err(error) => {
                    return authorization_error_redirect(
                        &authorize_request.redirect_uri,
                        error.oauth_code(),
                        authorize_request.state.as_deref(),
                    );
                }
            };

            if let Err(error) = authorize::validate_for_client(&validated_request, &client) {
                return authorization_error_redirect(
                    &validated_request.redirect_uri(),
                    error.oauth_code(),
                    validated_request.state().as_deref(),
                );
            }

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

            let current_timestamp = match token::current_timestamp() {
                Ok(timestamp) => timestamp,
                Err(_) => {
                    return Ok(Response::builder()
                        .status(500)
                        .body(Full::new(Bytes::from("Could not get current time")))
                        .unwrap());
                }
            };
            let authorization_code = match auth_code::issue(
                &validated_request,
                &user.id,
                current_timestamp,
                config.authorization_code_lifetime_seconds,
            ) {
                Ok(code) => code,
                Err(_) => {
                    return Ok(Response::builder()
                        .status(500)
                        .body(Full::new(Bytes::from(
                            "Could not create authorization code",
                        )))
                        .unwrap());
                }
            };

            let code = authorization_code.code.clone();

            if let Err(error) = auth_code_store.save(authorization_code).await {
                eprintln!("Authorization code storage failure: {error}");
                return Ok(Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from("Could not save authorization code")))
                    .unwrap());
            }

            let mut params = vec![("code", code.as_str())];

            if let Some(state) = authorize_request.state.as_deref() {
                params.push(("state", state));
            }

            return redirect_with_params(&authorize_request.redirect_uri, &params);
        }

        Err(error) => {
            eprintln!("Failed to parse authorization request: {}", error);

            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Invalid authorization request")))
                .unwrap());
        }
    }
}
