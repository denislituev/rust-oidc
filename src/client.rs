use async_trait::async_trait;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenEndpointAuthMethod {
    None,
    ClientSecretPost,
    ClientSecretBasic,
}

#[async_trait]
pub trait ClientRepository: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn get(&self, client_id: &str) -> Result<Option<Client>, Self::Error>;
}

#[derive(Clone)]
pub struct Client {
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scopes: Vec<String>,
    pub token_endpoint_auth_method: TokenEndpointAuthMethod,
    pub client_secret: Option<String>,
}

#[derive(Debug)]
pub struct ClientStoreError {
    message: String,
}

impl std::fmt::Display for ClientStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ClientStoreError {}

pub struct InMemoryClientRepository {
    clients: HashMap<String, Client>,
}

#[async_trait]
impl ClientRepository for InMemoryClientRepository {
    type Error = std::convert::Infallible;

    async fn get(&self, client_id: &str) -> Result<Option<Client>, Self::Error> {
        Ok(self.clients.get(client_id).cloned())
    }
}

impl InMemoryClientRepository {
    pub fn new(clients: Vec<Client>) -> Result<Self, ClientStoreError> {
        let mut clients_store: HashMap<String, Client> = HashMap::new();

        for client in clients {
            if client.client_id.trim().is_empty() {
                return Err(ClientStoreError {
                    message: "client id must not be empty".to_string(),
                });
            };

            if client.redirect_uris.is_empty() {
                return Err(ClientStoreError {
                    message: "redirect uris must not be empty".to_string(),
                });
            }

            let mut unique_redirect_uris = HashSet::new();

            for redirect_uri in &client.redirect_uris {
                if redirect_uri.trim().is_empty() {
                    return Err(ClientStoreError {
                        message: "redirect uri must not be empty".to_string(),
                    });
                };

                let parsed_redirect_uri =
                    url::Url::parse(redirect_uri).map_err(|_| ClientStoreError {
                        message: "redirect uri must be an absolute URI".to_string(),
                    })?;

                if parsed_redirect_uri.fragment().is_some() {
                    return Err(ClientStoreError {
                        message: "redirect uri must not contain a fragment".to_string(),
                    });
                }

                if !unique_redirect_uris.insert(redirect_uri) {
                    return Err(ClientStoreError {
                        message: "client must not have duplicate redirect uris".to_string(),
                    });
                }
            }

            let auth_config_is_valid = match (
                &client.token_endpoint_auth_method,
                client.client_secret.as_deref(),
            ) {
                (TokenEndpointAuthMethod::None, None) => true,
                (TokenEndpointAuthMethod::ClientSecretPost, Some(secret)) => {
                    !secret.trim().is_empty()
                }
                (TokenEndpointAuthMethod::ClientSecretBasic, Some(secret)) => {
                    !secret.trim().is_empty()
                }
                _ => false,
            };

            if !auth_config_is_valid {
                return Err(ClientStoreError {
                    message: "client secret configuration does not match authentication method"
                        .to_string(),
                });
            }

            if clients_store
                .insert(client.client_id.clone(), client)
                .is_some()
            {
                return Err(ClientStoreError {
                    message: "client id must be unique".to_string(),
                });
            };
        }

        Ok(Self {
            clients: clients_store,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Client, InMemoryClientRepository, TokenEndpointAuthMethod};

    fn client(client_id: &str, redirect_uris: Vec<&str>) -> Client {
        Client {
            client_id: client_id.to_string(),
            redirect_uris: redirect_uris.into_iter().map(str::to_string).collect(),
            grant_types: vec!["authorization_code".to_string()],
            scopes: vec!["openid".to_string()],
            token_endpoint_auth_method: TokenEndpointAuthMethod::None,
            client_secret: None,
        }
    }

    fn assert_registration_error(clients: Vec<Client>, expected_message: &str) {
        match InMemoryClientRepository::new(clients) {
            Ok(_) => panic!("client configuration should be rejected"),
            Err(error) => assert_eq!(error.to_string(), expected_message),
        }
    }

    #[test]
    fn registers_a_valid_client() {
        assert!(
            InMemoryClientRepository::new(vec![client(
                "client-a",
                vec!["https://client.example/callback"],
            )])
            .is_ok()
        );
    }

    #[test]
    fn rejects_an_empty_client_id() {
        assert_registration_error(
            vec![client("  ", vec!["https://client.example/callback"])],
            "client id must not be empty",
        );
    }

    #[test]
    fn rejects_a_client_without_redirect_uris() {
        assert_registration_error(
            vec![client("client-a", vec![])],
            "redirect uris must not be empty",
        );
    }

    #[test]
    fn rejects_an_empty_redirect_uri() {
        assert_registration_error(
            vec![client("client-a", vec![" "])],
            "redirect uri must not be empty",
        );
    }

    #[test]
    fn rejects_duplicate_redirect_uris_for_a_client() {
        assert_registration_error(
            vec![client(
                "client-a",
                vec![
                    "https://client.example/callback",
                    "https://client.example/callback",
                ],
            )],
            "client must not have duplicate redirect uris",
        );
    }

    #[test]
    fn rejects_duplicate_client_ids() {
        assert_registration_error(
            vec![
                client("client-a", vec!["https://one.example/callback"]),
                client("client-a", vec!["https://two.example/callback"]),
            ],
            "client id must be unique",
        );
    }

    #[test]
    fn rejects_a_relative_redirect_uri() {
        assert_registration_error(
            vec![client("client-a", vec!["callback"])],
            "redirect uri must be an absolute URI",
        );
    }

    #[test]
    fn rejects_a_redirect_uri_with_a_fragment() {
        assert_registration_error(
            vec![client(
                "client-a",
                vec!["https://client.example/callback#section"],
            )],
            "redirect uri must not contain a fragment",
        );
    }

    #[test]
    fn rejects_none_authentication_method_with_a_secret() {
        let mut client = client("client-a", vec!["https://client.example/callback"]);
        client.client_secret = Some("secret-value".to_string());

        assert_registration_error(
            vec![client],
            "client secret configuration does not match authentication method",
        );
    }

    #[test]
    fn rejects_client_secret_post_without_a_secret() {
        let mut client = client("client-a", vec!["https://client.example/callback"]);
        client.token_endpoint_auth_method = TokenEndpointAuthMethod::ClientSecretPost;

        assert_registration_error(
            vec![client],
            "client secret configuration does not match authentication method",
        );
    }

    #[test]
    fn rejects_client_secret_post_with_an_empty_secret() {
        let mut client = client("client-a", vec!["https://client.example/callback"]);
        client.token_endpoint_auth_method = TokenEndpointAuthMethod::ClientSecretPost;
        client.client_secret = Some("  ".to_string());

        assert_registration_error(
            vec![client],
            "client secret configuration does not match authentication method",
        );
    }
}
