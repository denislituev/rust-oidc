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

fn parse_interaction_binding(cookie_header: &str) -> Option<String> {
    cookie_header.split(';').map(str::trim).find_map(|cookie| {
        let (name, value) = cookie.split_once('=')?;

        if name == "oidc_interaction_binding" && !value.is_empty() {
            Some(value.to_string())
        } else {
            None
        }
    })
}

fn interaction_id_from_query(query: &str) -> Result<Option<String>, ()> {
    let mut values =
        url::form_urlencoded::parse(query.as_bytes()).filter(|(key, _)| key == "interaction_id");

    let Some((_, value)) = values.next() else {
        return Ok(None);
    };

    if values.next().is_some() || value.is_empty() {
        return Err(());
    }

    Ok(Some(value.into_owned()))
}

pub fn login_redirect(
    return_to: &str,
    browser_binding: &str,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("return_to", return_to);

    Ok(Response::builder()
        .status(302)
        .header(
            hyper::header::LOCATION,
            format!("/login?{}", query.finish()),
        )
        .header(
            hyper::header::SET_COOKIE,
            format!(
                "oidc_interaction_binding={}; HttpOnly; SameSite=Lax; Path=/",
                browser_binding
            ),
        )
        .body(Full::new(Bytes::new()))
        .unwrap())
}

fn interaction_path(kind: &crate::interaction::InteractionKind) -> Option<&'static str> {
    match kind {
        crate::interaction::InteractionKind::Login
        | crate::interaction::InteractionKind::Reauthenticate => Some("/login"),
        crate::interaction::InteractionKind::Consent => Some("/consent"),
        crate::interaction::InteractionKind::SelectAccount => None,
    }
}

fn interaction_decision(query: &str) -> Result<Option<String>, ()> {
    let mut values = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| key == "interaction_decision");

    let Some((_, value)) = values.next() else {
        return Ok(None);
    };

    if values.next().is_some() || !matches!(value.as_ref(), "accept" | "deny") {
        return Err(());
    }

    Ok(Some(value.into_owned()))
}

fn return_to_with_interaction(query: &str, interaction_id: &str) -> String {
    let mut params = url::form_urlencoded::Serializer::new(String::new());

    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key != "interaction_id" && key != "interaction_decision" {
            params.append_pair(&key, &value);
        }
    }

    params.append_pair("interaction_id", interaction_id);

    format!("/authorize?{}", params.finish())
}

fn next_interaction_kind(
    progress: &crate::interaction::AuthorizationProgress,
) -> Option<crate::interaction::InteractionKind> {
    use crate::authorize::Prompt;
    use crate::interaction::InteractionKind;

    match progress.unmet_prompts().first()? {
        Prompt::Login => Some(InteractionKind::Reauthenticate),
        Prompt::Consent => Some(InteractionKind::Consent),
        Prompt::SelectAccount | Prompt::None => None,
    }
}

pub fn interaction_redirect(
    path: &str,
    return_to: &str,
    browser_binding: &str,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("return_to", return_to);

    Ok(Response::builder()
        .status(302)
        .header(
            hyper::header::LOCATION,
            format!("{path}?{}", query.finish()),
        )
        .header(
            hyper::header::SET_COOKIE,
            format!(
                "oidc_interaction_binding={}; HttpOnly; SameSite=Lax; Path=/",
                browser_binding
            ),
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
    // 1. Parse authorization request.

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

    // 2. Validate authorization request.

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

    // 3. Get current timestamp.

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

    // 4. Check whether this is a resumed interaction.

    let interaction_id = match interaction_id_from_query(query) {
        Ok(interaction_id) => interaction_id,
        Err(()) => {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Invalid interaction ID")))
                .unwrap());
        }
    };

    if let Some(interaction_id) = interaction_id {
        let binding = request
            .headers()
            .get(hyper::header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_interaction_binding);

        let Some(binding) = binding else {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Missing interaction binding")))
                .unwrap());
        };

        let context = match provider
            .resume_interaction(&interaction_id, &binding, now)
            .await
        {
            Ok(Some(context)) => context,

            Ok(None) => {
                return Ok(Response::builder()
                    .status(400)
                    .body(Full::new(Bytes::from("Interaction expired or invalid")))
                    .unwrap());
            }

            Err(error) => {
                eprintln!("Could not resume interaction: {error}");

                return Ok(Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from("Could not resume interaction")))
                    .unwrap());
            }
        };

        // Check whether the user accepted or denied consent.
        let decision = match interaction_decision(query) {
            Ok(decision) => decision,
            Err(()) => {
                return Ok(Response::builder()
                    .status(400)
                    .body(Full::new(Bytes::from("Invalid interaction decision")))
                    .unwrap());
            }
        };

        if matches!(context.kind(), crate::interaction::InteractionKind::Consent) {
            match decision.as_deref() {
                Some("accept") => {
                    // Continue authorization after explicit user consent.
                }

                Some("deny") => {
                    let redirect = match provider.deny_interaction(context) {
                        Ok(redirect) => redirect,

                        Err(error) => {
                            eprintln!("Could not deny authorization: {error:?}");

                            return Ok(Response::builder()
                                .status(500)
                                .body(Full::new(Bytes::from("Could not deny authorization")))
                                .unwrap());
                        }
                    };

                    return Ok(Response::builder()
                        .status(302)
                        .header(hyper::header::LOCATION, redirect.url())
                        .header(
                            hyper::header::SET_COOKIE,
                            "oidc_interaction_binding=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
                        )
                        .body(Full::new(Bytes::new()))
                        .unwrap());
                }

                _ => {
                    return Ok(Response::builder()
                        .status(400)
                        .body(Full::new(Bytes::from(
                            "Explicit consent decision is required",
                        )))
                        .unwrap());
                }
            }
        } else if decision.is_some() {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from(
                    "Interaction decision is not valid for this interaction",
                )))
                .unwrap());
        }

        // The user must have an authenticated application session.

        let session_id = request
            .headers()
            .get(hyper::header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(session::parse_session_id);

        let Some(session_id) = session_id else {
            return Ok(Response::builder()
                .status(401)
                .body(Full::new(Bytes::from("Authentication required")))
                .unwrap());
        };

        let user_id = {
            let store = session_store.lock().await;
            store.get_user_id(&session_id)
        };

        let Some(user_id) = user_id else {
            return Ok(Response::builder()
                .status(401)
                .body(Full::new(Bytes::from("Authentication required")))
                .unwrap());
        };

        let Some(user) = user_store.get(&user_id) else {
            return Ok(Response::builder()
                .status(401)
                .body(Full::new(Bytes::from("Authentication required")))
                .unwrap());
        };

        // Complete the interaction and issue the authorization response.

        return match provider.complete_interaction(context, &user.id, now).await {
            Ok(crate::AuthorizationOutcome::Redirect(redirect)) => Ok(Response::builder()
                .status(302)
                .header(hyper::header::LOCATION, redirect.url())
                .header(
                    hyper::header::SET_COOKIE,
                    "oidc_interaction_binding=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
                )
                .body(Full::new(Bytes::new()))
                .unwrap()),

            Ok(crate::AuthorizationOutcome::InteractionRequired(progress)) => {
                let Some(kind) = next_interaction_kind(&progress) else {
                    return Ok(Response::builder()
                        .status(501)
                        .body(Full::new(Bytes::from(
                            "Account selection interaction is not implemented in this example",
                        )))
                        .unwrap());
                };

                let Some(path) = interaction_path(&kind) else {
                    return Ok(Response::builder()
                        .status(501)
                        .body(Full::new(Bytes::from("Interaction is not implemented")))
                        .unwrap());
                };

                let required = match provider.begin_next_interaction(progress, kind, now).await {
                    Ok(required) => required,
                    Err(error) => {
                        eprintln!("Could not begin next interaction: {error}");

                        return Ok(Response::builder()
                            .status(500)
                            .body(Full::new(Bytes::from("Could not begin next interaction")))
                            .unwrap());
                    }
                };

                let return_to = return_to_with_interaction(query, required.id.as_str());

                interaction_redirect(path, &return_to, &required.browser_binding)
            }

            Err(error) => {
                eprintln!("Could not complete interaction: {error}");

                Ok(Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from("Could not complete interaction")))
                    .unwrap())
            }
        };
    }

    // 5. This is a new authorization request.
    // Check whether the user already has an authenticated session.

    let session_id = request
        .headers()
        .get(hyper::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookie| session::parse_session_id(cookie));

    let user_id = if let Some(session_id) = session_id {
        let store = session_store.lock().await;
        store.get_user_id(&session_id)
    } else {
        None
    };

    let user = user_id.and_then(|id| user_store.get(&id));

    // 6. Determine whether an interaction is required.

    use crate::authorize::Prompt;
    use crate::interaction::InteractionKind;

    let initial_kind = if user.is_none() {
        // Authentication is a prerequisite for consent and account selection.
        Some(InteractionKind::Login)
    } else {
        validated_request
            .prompts()
            .iter()
            .find_map(|prompt| match prompt {
                Prompt::Login => Some(InteractionKind::Reauthenticate),
                Prompt::Consent => Some(InteractionKind::Consent),
                Prompt::SelectAccount => Some(InteractionKind::SelectAccount),
                Prompt::None => None,
            })
    };

    if let Some(kind) = initial_kind {
        let path = match interaction_path(&kind) {
            Some(path) => path,
            None => {
                return Ok(Response::builder()
                    .status(501)
                    .body(Full::new(Bytes::from(
                        "Account selection interaction is not implemented in this example",
                    )))
                    .unwrap());
            }
        };

        let required = match provider
            .begin_interaction(validated_request, kind, now)
            .await
        {
            Ok(required) => required,
            Err(error) => {
                return authorization_error_redirect(
                    &authorize_request.redirect_uri,
                    error.oauth_code(),
                    authorize_request.state.as_deref(),
                );
            }
        };

        let return_to = return_to_with_interaction(query, required.id.as_str());

        return interaction_redirect(path, &return_to, &required.browser_binding);
    }

    // 7. No interaction is required. Issue the authorization response.

    let Some(user) = user else {
        return Ok(Response::builder()
            .status(500)
            .body(Full::new(Bytes::from(
                "No authenticated user for authorization",
            )))
            .unwrap());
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

#[cfg(test)]
mod tests {
    use super::interaction_id_from_query;

    #[test]
    fn interaction_id_returns_none_when_parameter_is_missing() {
        assert_eq!(interaction_id_from_query("client_id=client-a"), Ok(None));
    }

    #[test]
    fn interaction_id_returns_value_when_parameter_is_present() {
        assert_eq!(
            interaction_id_from_query("interaction_id=abc"),
            Ok(Some("abc".to_owned()))
        );
    }

    #[test]
    fn interaction_id_rejects_empty_value() {
        assert!(interaction_id_from_query("interaction_id=").is_err());
    }

    #[test]
    fn interaction_id_rejects_duplicate_parameters() {
        assert!(interaction_id_from_query("interaction_id=abc&interaction_id=def").is_err());
    }
}
