use async_trait::async_trait;
use rand::rngs::OsRng;

use rsa::pkcs8::EncodePublicKey;
use rsa::{RsaPrivateKey, RsaPublicKey};
use std::fmt::{Display, Formatter};

use crate::jwks::Jwks;
use rsa::pkcs1v15::SigningKey;
use sha2::Sha256;

pub mod memory;

#[async_trait]
pub trait SigningKeyProvider: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Returns the `kid` of the key that should sign new tokens.
    ///
    /// The returned `kid` must identify a key that is present in [`Self::jwks`].
    async fn active_key_id(&self) -> Result<String, Self::Error>;

    /// Signs `signing_input` with RS256 and returns the raw signature bytes.
    ///
    /// `signing_input` is the ASCII bytes of the string
    /// `base64url(header).base64url(claims)` prepared by the library.
    /// The provider must apply RS256 (RSASSA-PKCS1-v1_5 with SHA-256):
    /// hash `signing_input` with SHA-256 and sign the digest. The returned
    /// bytes are the raw signature; the library base64url-encodes them and
    /// assembles the final JWT.
    async fn sign_rs256(&self, key_id: &str, signing_input: &[u8]) -> Result<Vec<u8>, Self::Error>;

    /// Returns every public signing key that can validate a still-valid token.
    ///
    /// The set must always contain the key returned by [`Self::active_key_id`].
    /// A key retired from signing stays published here while tokens signed
    /// by it may still be valid. The provider must also keep signing with an
    /// explicit `key_id` for that grace period after rotation.
    async fn jwks(&self) -> Result<Jwks, Self::Error>;
}

#[derive(Debug)]
pub enum KeyManagerError {
    UnknownKeyId,
    Sign(rsa::signature::Error),
}

impl Display for KeyManagerError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKeyId => f.write_str("unknown signing key id"),
            Self::Sign(error) => write!(f, "RS256 signing failed: {error}"),
        }
    }
}

impl std::error::Error for KeyManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sign(error) => Some(error),
            _ => None,
        }
    }
}

pub struct KeyManager {
    signing_key: SigningKey<Sha256>,
    public_key: RsaPublicKey,
    kid: String,
}

impl KeyManager {
    pub fn new() -> Self {
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let public_key = private_key.to_public_key();

        Self {
            signing_key: SigningKey::<Sha256>::new(private_key),
            public_key: public_key,
            kid: "tiny-oidc-key-1".to_string(),
        }
    }

    pub fn public_key_pem(&self) -> Result<String, String> {
        self.public_key
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(|error| error.to_string())
    }
}
