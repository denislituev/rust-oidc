use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use interaction::memory::InMemoryInteractionStore;
pub use rust_oidc::{
    AuthorizationCompletionError, AuthorizationOutcome, AuthorizationRedirect, AuthorizeError,
    BeginInteractionError, BoxError, OidcProvider, ProviderConfig, TokenEndpointError,
    UserInfoError, auth_code, authorize, claims, client, config, crypto, discovery, interaction,
    jwks, token,
};

use crate::client::{Client, InMemoryClientRepository, TokenEndpointAuthMethod};

mod handlers;
mod router;
mod session;
mod user;
use crypto::KeyManager;

#[tokio::main]
async fn main() {
    let key_manager = Arc::new(KeyManager::new().expect("key manager should be created"));

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    println!("Hello, world! {}", addr);

    let client_repository = Arc::new(
        InMemoryClientRepository::new(vec![Client {
            client_id: "test-client".to_string(),
            redirect_uris: vec!["http://localhost:3000/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            scopes: vec!["openid".to_string(), "profile".to_string()],
            token_endpoint_auth_method: TokenEndpointAuthMethod::None,
            client_secret: None,
        }])
        .expect("client configuration must be valid"),
    );
    let auth_code_store = Arc::new(auth_code::memory::InMemoryAuthorizationCodeStore::new());
    let user_store = Arc::new(user::UserStore::new());
    let listener = TcpListener::bind(&addr).await.unwrap();
    let session_store = Arc::new(Mutex::new(session::SessionStore::new()));
    let config = Arc::new(
        ProviderConfig::new("http://127.0.0.1:8080").expect("provider configuration must be valid"),
    );

    let provider = Arc::new(OidcProvider::new(
        (*config).clone(),
        client_repository.clone(),
        auth_code_store.clone(),
        key_manager.clone(),
        user_store.clone(),
        Arc::new(InMemoryInteractionStore::new()),
    ));

    println!("Listening on address: {}", addr);

    loop {
        let (stream, _) = listener.accept().await.unwrap();

        let io = TokioIo::new(stream);
        let key_manager = Arc::clone(&key_manager);
        let client_repository = Arc::clone(&client_repository);
        let auth_code_store = Arc::clone(&auth_code_store);
        let user_store = Arc::clone(&user_store);
        let session_store = Arc::clone(&session_store);
        let config = Arc::clone(&config);
        let provider = Arc::clone(&provider);
        tokio::spawn(async move {
            if let Err(err) = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |request| {
                        router::handle_request(
                            request,
                            Arc::clone(&provider),
                            Arc::clone(&key_manager),
                            Arc::clone(&client_repository),
                            Arc::clone(&auth_code_store),
                            Arc::clone(&user_store),
                            Arc::clone(&session_store),
                            Arc::clone(&config),
                        )
                    }),
                )
                .await
            {
                eprintln!("Error serving connection: {:?}", err);
            }
        });
    }
}
