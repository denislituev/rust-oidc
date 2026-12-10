use async_trait::async_trait;
use rand::rngs::OsRng;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::sync::RwLock;

use crate::BoxError;
use crate::jwks::Jwks;

pub mod memory;

#[async_trait]
pub trait SigningKeyProvider: Send + Sync {
    /// Returns the `kid` of the key that should sign new tokens.
    ///
    /// The returned `kid` must identify a key that is present in [`Self::jwks`].
    async fn active_key_id(&self) -> Result<String, BoxError>;

    /// Signs `signing_input` with RS256 and returns the raw signature bytes.
    ///
    /// `signing_input` is the ASCII bytes of the string
    /// `base64url(header).base64url(claims)` prepared by the library.
    /// The provider must apply RS256 (RSASSA-PKCS1-v1_5 with SHA-256):
    /// hash `signing_input` with SHA-256 and sign the digest. The returned
    /// bytes are the raw signature; the library base64url-encodes them and
    /// assembles the final JWT.
    async fn sign_rs256(&self, key_id: &str, signing_input: &[u8]) -> Result<Vec<u8>, BoxError>;

    /// Returns every public signing key that can validate a still-valid token.
    ///
    /// The set must always contain the key returned by [`Self::active_key_id`].
    /// A key retired from signing stays published here while tokens signed
    /// by it may still be valid. The provider must also keep signing with an
    /// explicit `key_id` for that grace period after rotation.
    async fn jwks(&self) -> Result<Jwks, BoxError>;
}

#[derive(Debug)]
pub enum KeyManagerError {
    Generate(rsa::Error),
    UnknownKeyId,
    Sign(rsa::signature::Error),
    ExportPublicKey(rsa::pkcs8::spki::Error),
    LockPoisoned,
    ActiveKeyCannotBeRemoved,
}

impl Display for KeyManagerError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKeyId => write!(formatter, "Unknown signing key ID"),
            Self::Generate(error) => write!(formatter, "RSA key generation failed: {error}"),
            Self::Sign(error) => write!(formatter, "RSA signing failed: {error}"),
            Self::ExportPublicKey(error) => {
                write!(formatter, "Public key export failed: {error}")
            }
            Self::LockPoisoned => write!(formatter, "Key manager lock was poisoned"),
            Self::ActiveKeyCannotBeRemoved => {
                write!(formatter, "The active signing key cannot be removed")
            }
        }
    }
}

impl std::error::Error for KeyManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnknownKeyId => None,
            Self::Generate(error) => Some(error),
            Self::Sign(error) => Some(error),
            Self::ExportPublicKey(error) => Some(error),
            Self::LockPoisoned | Self::ActiveKeyCannotBeRemoved => None,
        }
    }
}

struct ManagedKey {
    signing_key: SigningKey<Sha256>,
    public_key: RsaPublicKey,
}

struct KeySet {
    keys: HashMap<String, ManagedKey>,
    active_key_id: String,
}

pub struct KeyManager {
    state: RwLock<KeySet>,
}

impl KeyManager {
    pub fn new() -> Result<Self, KeyManagerError> {
        let kid = uuid::Uuid::new_v4().to_string();
        let key = Self::generate_key()?;

        Ok(Self {
            state: RwLock::new(KeySet {
                keys: HashMap::from([(kid.clone(), key)]),
                active_key_id: kid,
            }),
        })
    }

    fn generate_key() -> Result<ManagedKey, KeyManagerError> {
        let mut rng = OsRng;

        let private_key = RsaPrivateKey::new(&mut rng, 2048).map_err(KeyManagerError::Generate)?;

        let public_key = private_key.to_public_key();

        Ok(ManagedKey {
            signing_key: SigningKey::<Sha256>::new(private_key),
            public_key,
        })
    }

    /// Generates a new signing key and makes it active.
    ///
    /// Previous keys remain available for signing and verification.
    pub fn rotate(&self) -> Result<String, KeyManagerError> {
        // RSA key generation is relatively expensive, so do it
        // before acquiring the write lock.
        let key = Self::generate_key()?;

        let mut state = self
            .state
            .write()
            .map_err(|_| KeyManagerError::LockPoisoned)?;

        let mut kid = uuid::Uuid::new_v4().to_string();

        // Avoid replacing an existing key in the extremely unlikely
        // event of a UUID collision.
        while state.keys.contains_key(&kid) {
            kid = uuid::Uuid::new_v4().to_string();
        }

        state.keys.insert(kid.clone(), key);
        state.active_key_id = kid.clone();

        Ok(kid)
    }

    pub fn public_key_pem(&self) -> Result<String, KeyManagerError> {
        let state = self
            .state
            .read()
            .map_err(|_| KeyManagerError::LockPoisoned)?;

        let key = state
            .keys
            .get(&state.active_key_id)
            .ok_or(KeyManagerError::UnknownKeyId)?;

        key.public_key
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(KeyManagerError::ExportPublicKey)
    }

    /// Removes a retired signing key.
    ///
    /// The active key cannot be removed.
    ///
    /// The caller is responsible for ensuring that no valid tokens
    /// signed with this key remain before removing it.
    pub fn remove_retired_key(&self, key_id: &str) -> Result<bool, KeyManagerError> {
        let mut state = self
            .state
            .write()
            .map_err(|_| KeyManagerError::LockPoisoned)?;

        if state.active_key_id == key_id {
            return Err(KeyManagerError::ActiveKeyCannotBeRemoved);
        }

        Ok(state.keys.remove(key_id).is_some())
    }
}
