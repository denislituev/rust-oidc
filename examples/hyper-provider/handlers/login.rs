use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Bytes};
use tokio::sync::Mutex;

use crate::session::SessionStore;
use crate::user::{self, UserStore};

pub async fn form(
    request: Request<impl hyper::body::Body>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let return_to = match return_to_from_uri(request.uri()) {
        Ok(value) => value,
        Err(()) => {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Invalid return_to")))
                .unwrap());
        }
    };

    let action = match return_to {
        Some(return_to) => {
            let mut query = url::form_urlencoded::Serializer::new(String::new());
            query.append_pair("return_to", &return_to);
            format!("{}?{}", "/login", query.finish())
        }
        None => "/login".to_string(),
    };

    let html = format!(
        r#"<!doctype html>
<html>
  <head><meta charset="utf-8"><title>Sign in</title></head>
  <body>
    <h1>Sign in</h1>
    <form method="post" action="{action}">
      <label>Username <input name="username" autocomplete="username"></label>
      <label>Password <input name="password" type="password" autocomplete="current-password"></label>
      <button type="submit">Sign in</button>
    </form>
  </body>
</html>"#
    );

    Ok(Response::builder()
        .status(200)
        .header(hyper::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Full::new(Bytes::from(html)))
        .unwrap())
}

fn return_to_from_uri(uri: &hyper::Uri) -> Result<Option<String>, ()> {
    let Some(query) = uri.query() else {
        return Ok(None);
    };

    let mut values =
        url::form_urlencoded::parse(query.as_bytes()).filter(|(key, _)| key == "return_to");

    let Some((_, value)) = values.next() else {
        return Ok(None);
    };

    if values.next().is_some() {
        return Err(());
    };
    let value = value.to_owned();

    if !value.starts_with('/') || value.starts_with("//") || value.contains('\\') {
        return Err(());
    };

    let base = url::Url::parse("http://provider.invalid/").unwrap();
    let target = base.join(&value).map_err(|_| ())?;

    if target.origin() != base.origin()
        || target.path() != "/authorize"
        || target.fragment().is_some()
        || !target.username().is_empty()
        || target.password().is_some()
    {
        return Err(());
    }

    let mut local_path = target.path().to_string();

    if let Some(query) = target.query() {
        local_path.push('?');
        local_path.push_str(query);
    }

    Ok(Some(local_path))
}

pub async fn handle(
    request: Request<impl hyper::body::Body>,
    user_store: Arc<UserStore>,
    session_store: Arc<Mutex<SessionStore>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let return_to = match return_to_from_uri(request.uri()) {
        Ok(value) => value,
        Err(()) => {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Invalid return_to")))
                .unwrap());
        }
    };

    let body = match request.collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Failed to read request body")))
                .unwrap());
        }
    };
    let body = match String::from_utf8(body.to_vec()) {
        Ok(body) => body,
        Err(_) => {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Invalid request body")))
                .unwrap());
        }
    };

    let login_request = match user::login_request(&body) {
        Ok(request) => request,
        Err(_) => {
            return Ok(Response::builder()
                .status(400)
                .body(Full::new(Bytes::from("Invalid login request")))
                .unwrap());
        }
    };

    let Some(user) = user_store.authenticate(&login_request.username, &login_request.password)
    else {
        return Ok(Response::builder()
            .status(401)
            .body(Full::new(Bytes::from("Invalid username or password")))
            .unwrap());
    };

    let session = {
        let mut store = session_store.lock().await;
        store.create(&user.id)
    };

    return Ok(Response::builder()
        .status(302)
        .header(hyper::header::LOCATION, return_to.as_deref().unwrap_or("/"))
        .header(
            hyper::header::SET_COOKIE,
            format!("session_id={}; HttpOnly; Path=/", session.id()),
        )
        .body(Full::new(Bytes::new()))
        .unwrap());
}
