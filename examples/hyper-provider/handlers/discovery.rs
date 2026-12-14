use std::convert::Infallible;

use http_body_util::Full;
use hyper::{Response, body::Bytes};

use crate::OidcProvider;

pub fn handle(provider: &OidcProvider) -> Result<Response<Full<Bytes>>, Infallible> {
    let body =
        serde_json::to_vec(&provider.discovery()).expect("provider metadata should serialize");

    Ok(Response::builder()
        .status(200)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}
