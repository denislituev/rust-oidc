use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;

use crate::BoxError;
use crate::jwks::{Jwk, Jwks};

use super::{KeyManager, KeyManagerError, SigningKeyProvider};

fn encode_base64url(value: &rsa::BigUint) -> String {
    URL_SAFE_NO_PAD.encode(value.to_bytes_be())
}

#[async_trait]
impl SigningKeyProvider for KeyManager {
    async fn active_key_id(&self) -> Result<String, BoxError> {
        let state = self
            .state
            .read()
            .map_err(|_| Box::new(KeyManagerError::LockPoisoned) as BoxError)?;

        Ok(state.active_key_id.clone())
    }

    async fn sign_rs256(&self, key_id: &str, signing_input: &[u8]) -> Result<Vec<u8>, BoxError> {
        let state = self
            .state
            .read()
            .map_err(|_| Box::new(KeyManagerError::LockPoisoned) as BoxError)?;

        let key = state
            .keys
            .get(key_id)
            .ok_or_else(|| Box::new(KeyManagerError::UnknownKeyId) as BoxError)?;

        let signature = key
            .signing_key
            .try_sign(signing_input)
            .map_err(|error| Box::new(KeyManagerError::Sign(error)) as BoxError)?;

        Ok(signature.to_vec())
    }

    async fn jwks(&self) -> Result<Jwks, BoxError> {
        let state = self
            .state
            .read()
            .map_err(|_| Box::new(KeyManagerError::LockPoisoned) as BoxError)?;

        let keys = state
            .keys
            .iter()
            .map(|(kid, key)| Jwk {
                kty: "RSA".to_string(),
                alg: "RS256".to_string(),
                use_: "sig".to_string(),
                kid: kid.clone(),
                n: encode_base64url(key.public_key.n()),
                e: encode_base64url(key.public_key.e()),
            })
            .collect();

        Ok(Jwks { keys })
    }
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;
    use rsa::{BigUint, RsaPublicKey};
    use sha2::Sha256;

    fn signing_input() -> Vec<u8> {
        b"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRpbnktb2lkYy1rZXktMSJ9.eyJzdWIiOiJ1c2VyLTEifQ"
            .to_vec()
    }

    #[tokio::test]
    async fn active_key_id_matches_the_kid_published_in_jwks() {
        let manager = KeyManager::new().expect("key manager should be created");

        let active_key_id = manager.active_key_id().await.unwrap();
        let jwks = manager.jwks().await.unwrap();

        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kid, active_key_id);
        assert_eq!(jwks.keys[0].kty, "RSA");
        assert_eq!(jwks.keys[0].alg, "RS256");
        assert_eq!(jwks.keys[0].use_, "sig");
    }

    #[tokio::test]
    async fn rotation_keeps_previous_key_published_and_usable() {
        let manager = KeyManager::new().expect("key manager should be created");
        let signing_input = signing_input();

        let old_key_id = manager.active_key_id().await.unwrap();

        let old_signature = manager
            .sign_rs256(&old_key_id, &signing_input)
            .await
            .unwrap();

        let new_key_id = manager.rotate().expect("key rotation should succeed");

        assert_ne!(old_key_id, new_key_id);
        assert_eq!(manager.active_key_id().await.unwrap(), new_key_id);

        // Both keys must remain published.
        let jwks = manager.jwks().await.unwrap();

        assert_eq!(jwks.keys.len(), 2);
        assert!(jwks.keys.iter().any(|key| key.kid == old_key_id));
        assert!(jwks.keys.iter().any(|key| key.kid == new_key_id));

        // The retired key must still be usable for signing.
        let old_signature_after_rotation = manager
            .sign_rs256(&old_key_id, &signing_input)
            .await
            .unwrap();

        assert_eq!(old_signature, old_signature_after_rotation);

        // The new active key must also be usable.
        let new_signature = manager
            .sign_rs256(&new_key_id, &signing_input)
            .await
            .unwrap();

        assert!(!new_signature.is_empty());
    }

    #[tokio::test]
    async fn sign_rs256_rejects_an_unknown_key_id() {
        let manager = KeyManager::new().expect("key manager should be created");

        let error = manager
            .sign_rs256("other-key", &signing_input())
            .await
            .unwrap_err();

        assert!(matches!(
            error.downcast_ref::<KeyManagerError>(),
            Some(KeyManagerError::UnknownKeyId)
        ));
    }

    #[tokio::test]
    async fn removes_retired_key_from_jwks() {
        let manager = KeyManager::new().expect("key manager should be created");

        let old_key_id = manager.active_key_id().await.unwrap();
        let new_key_id = manager.rotate().expect("rotation should succeed");

        assert!(manager.remove_retired_key(&old_key_id).unwrap());

        let jwks = manager.jwks().await.unwrap();

        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kid, new_key_id);

        let result = manager.sign_rs256(&old_key_id, &signing_input()).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn cannot_remove_active_key() {
        let manager = KeyManager::new().expect("key manager should be created");

        let active_key_id = manager.active_key_id().await.unwrap();

        let error = manager.remove_retired_key(&active_key_id).unwrap_err();

        assert!(matches!(error, KeyManagerError::ActiveKeyCannotBeRemoved));

        let jwks = manager.jwks().await.unwrap();

        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kid, active_key_id);
    }

    #[test]
    fn removing_unknown_key_returns_false() {
        let manager = KeyManager::new().expect("key manager should be created");

        assert!(!manager.remove_retired_key("unknown-key").unwrap());
    }

    #[tokio::test]
    async fn signature_verifies_with_the_public_key_published_in_jwks() {
        let manager = KeyManager::new().expect("key manager should be created");
        let signing_input = signing_input();
        let key_id = manager.active_key_id().await.unwrap();

        let signature = manager.sign_rs256(&key_id, &signing_input).await.unwrap();

        let jwks = manager.jwks().await.unwrap();
        let published_key = &jwks.keys[0];
        let n = BigUint::from_bytes_be(&URL_SAFE_NO_PAD.decode(&published_key.n).unwrap());
        let e = BigUint::from_bytes_be(&URL_SAFE_NO_PAD.decode(&published_key.e).unwrap());
        let verifying_key = VerifyingKey::<Sha256>::new(RsaPublicKey::new(n, e).unwrap());
        let signature = Signature::try_from(&signature[..])
            .expect("RS256 signature length should match the 2048-bit key");

        verifying_key
            .verify(&signing_input, &signature)
            .expect("RS256 signature should verify with the published public key");
    }
}
