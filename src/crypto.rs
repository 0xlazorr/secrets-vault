use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

pub const MAX_PASSPHRASE_LEN: usize = 4096;
pub const MAX_SALT_LEN: usize = 64;
pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
pub const MAX_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + TAG_LEN;
pub const MAX_AAD_LEN: usize = 4096;

pub const ARGON2_M_COST_KIB: u32 = 65_536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 4;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Invalid cryptographic input: {0}")]
    InvalidInput(&'static str),
    #[error("Argon2 key derivation failure: {0}")]
    KdfError(String),
    #[error("Aead encryption error")]
    EncryptionError,
    #[error("Aead decryption error: authentication tag mismatch or corrupted data")]
    DecryptionError,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SensitiveKey(pub [u8; KEY_LEN]);

impl SensitiveKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SensitiveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SensitiveKey([REDACTED])")
    }
}

pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn derive_key(passphrase: &[u8], salt: &[u8]) -> Result<SensitiveKey, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::InvalidInput("passphrase must not be empty"));
    }
    if passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(CryptoError::InvalidInput(
            "passphrase exceeds maximum length",
        ));
    }
    if salt.len() < SALT_LEN || salt.len() > MAX_SALT_LEN {
        return Err(CryptoError::InvalidInput(
            "salt length out of allowed range",
        ));
    }

    // Write derived key directly into SensitiveKey so no unzeroized stack copy exists
    // and any partial write is automatically zeroized on error.
    let mut key = SensitiveKey([0u8; KEY_LEN]);
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(KEY_LEN),
    )
    .map_err(|e| CryptoError::KdfError(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    argon2
        .hash_password_into(passphrase, salt, &mut key.0)
        .map_err(|e| CryptoError::KdfError(e.to_string()))?;

    Ok(key)
}

pub fn encrypt_payload_with_aad(
    key: &SensitiveKey,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(CryptoError::InvalidInput(
            "plaintext exceeds maximum length",
        ));
    }
    if aad.len() > MAX_AAD_LEN {
        return Err(CryptoError::InvalidInput(
            "associated data exceeds maximum length",
        ));
    }

    let cipher_key = Key::from_slice(&key.0);
    let cipher = ChaCha20Poly1305::new(cipher_key);
    let cipher_nonce = Nonce::from_slice(nonce);

    cipher
        .encrypt(
            cipher_nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionError)
}

pub fn decrypt_payload_with_aad(
    key: &SensitiveKey,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.len() < TAG_LEN || ciphertext.len() > MAX_CIPHERTEXT_LEN {
        return Err(CryptoError::DecryptionError);
    }
    if aad.len() > MAX_AAD_LEN {
        return Err(CryptoError::InvalidInput(
            "associated data exceeds maximum length",
        ));
    }

    let cipher_key = Key::from_slice(&key.0);
    let cipher = ChaCha20Poly1305::new(cipher_key);
    let cipher_nonce = Nonce::from_slice(nonce);

    let decrypted = cipher
        .decrypt(
            cipher_nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionError)?;
    Ok(Zeroizing::new(decrypted))
}

pub fn encrypt_payload(
    key: &SensitiveKey,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    encrypt_payload_with_aad(key, nonce, plaintext, &[])
}

pub fn decrypt_payload(
    key: &SensitiveKey,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    decrypt_payload_with_aad(key, nonce, ciphertext, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_with_aad() {
        let salt = generate_salt();
        let nonce = generate_nonce();
        let key = derive_key(b"correct-horse-battery-staple", &salt).unwrap();
        let aad = b"secrets-vault:v1:header";
        let plaintext: &[u8] = b"super-secret-payload";

        let ciphertext = encrypt_payload_with_aad(&key, &nonce, plaintext, aad).unwrap();
        let decrypted = decrypt_payload_with_aad(&key, &nonce, &ciphertext, aad).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);

        // Tampering with AAD must fail authentication.
        let wrong_aad = b"secrets-vault:v1:tampered";
        assert!(decrypt_payload_with_aad(&key, &nonce, &ciphertext, wrong_aad).is_err());
    }

    #[test]
    fn derive_key_rejects_empty_passphrase_and_short_salt() {
        let salt = generate_salt();
        assert!(matches!(
            derive_key(b"", &salt),
            Err(CryptoError::InvalidInput(_))
        ));
        assert!(matches!(
            derive_key(b"valid-pass", b"short"),
            Err(CryptoError::InvalidInput(_))
        ));
    }

    #[test]
    fn sensitive_key_debug_is_redacted() {
        let key = SensitiveKey([0xAA; KEY_LEN]);
        let debug_str = format!("{:?}", key);
        assert_eq!(debug_str, "SensitiveKey([REDACTED])");
    }
}
