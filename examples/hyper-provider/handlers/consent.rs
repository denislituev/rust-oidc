use std::convert::Infallible;

use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Bytes};
use serde::Deserialize;

#[derive(Deserialize)]
struct ConsentSubmission {
    return_to: String,
    decision: String,
}

fn validate_return_to(value: &str) -> Result<String, ()> {
    if !value.starts_with('/') || value.starts_with("//") || value.contains('\\') {
        return Err(());
    }

    let base = url::Url::parse("http://provider.invalid/").map_err(|_| ())?;
    let target = base.join(value).map_err(|_| ())?;

    if target.origin() != base.origin()
        || target.path() != "/authorize"
        || target.fragment().is_some()
        || !target.username().is_empty()
        || target.password().is_some()
    {
        return Err(());
    }

    let mut interaction_ids = target
        .query_pairs()
        .filter(|(key, _)| key == "interaction_id");

    let Some((_, id)) = interaction_ids.next() else {
        return Err(());
    };

    if id.is_empty() || interaction_ids.next().is_some() {
        return Err(());
    }

    let mut result = target.path().to_string();

    if let Some(query) = target.query() {
        result.push('?');
        result.push_str(query);
    }

    Ok(result)
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn bad_request(message: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(400)
        .body(Full::new(Bytes::from(message)))
        .unwrap()
}

pub async fn form(
    request: Request<impl hyper::body::Body>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let Some(query) = request.uri().query() else {
        return Ok(bad_request("Missing return_to"));
    };

    let mut values =
        url::form_urlencoded::parse(query.as_bytes()).filter(|(key, _)| key == "return_to");

    let Some((_, value)) = values.next() else {
        return Ok(bad_request("Missing return_to"));
    };

    if values.next().is_some() {
        return Ok(bad_request("Invalid return_to"));
    }

    let return_to = match validate_return_to(&value) {
        Ok(value) => value,
        Err(()) => return Ok(bad_request("Invalid return_to")),
    };

    let escaped_return_to = escape_html(&return_to);

    let html = format!(
        r#"<!doctype html>
<html>
  <head><meta charset="utf-8"><title>Consent</title></head>
  <body>
    <h1>Authorize access</h1>
    <p>The application is requesting access to your account.</p>
    <form method="post" action="/consent">
      <input type="hidden" name="return_to" value="{escaped_return_to}">
      <button type="submit" name="decision" value="accept">Allow</button>
      <button type="submit" name="decision" value="deny">Deny</button>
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

pub async fn handle(
    request: Request<impl hyper::body::Body>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let body = match request.collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => return Ok(bad_request("Failed to read request body")),
    };

    let submission: ConsentSubmission = match serde_urlencoded::from_bytes(&body) {
        Ok(submission) => submission,
        Err(_) => return Ok(bad_request("Invalid consent submission")),
    };

    let return_to = match validate_return_to(&submission.return_to) {
        Ok(value) => value,
        Err(()) => return Ok(bad_request("Invalid return_to")),
    };

    let decision = match submission.decision.as_str() {
        "accept" | "deny" => submission.decision.as_str(),
        _ => return Ok(bad_request("Invalid consent decision")),
    };

    let base = match url::Url::parse("http://provider.invalid/") {
        Ok(base) => base,
        Err(_) => return Ok(bad_request("Invalid return_to")),
    };

    let mut target = match base.join(&return_to) {
        Ok(target) => target,
        Err(_) => return Ok(bad_request("Invalid return_to")),
    };

    target
        .query_pairs_mut()
        .append_pair("interaction_decision", decision);

    let mut location = target.path().to_string();

    if let Some(query) = target.query() {
        location.push('?');
        location.push_str(query);
    }

    Ok(Response::builder()
        .status(302)
        .header(hyper::header::LOCATION, location)
        .body(Full::new(Bytes::new()))
        .unwrap())
}
