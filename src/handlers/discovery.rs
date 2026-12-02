use std::convert::Infallible;

use http_body_util::Full;
use hyper::{Response, body::Bytes};

use crate::config::ProviderConfig;
use crate::discovery;

pub fn handle(provider_config: &ProviderConfig) -> Result<Response<Full<Bytes>>, Infallible> {
    let body = serde_json::to_vec(&discovery::metadata(provider_config))
        .expect("provider metadata should serialize");

    Ok(Response::builder()
        .status(200)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}
