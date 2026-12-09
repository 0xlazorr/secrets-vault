pub mod crypto;
pub mod vault;

pub use crypto::{
    decrypt_payload, decrypt_payload_with_aad, derive_key, encrypt_payload,
    encrypt_payload_with_aad, generate_nonce, generate_salt, CryptoError, SensitiveKey,
};
pub use vault::{Vault, VaultError, VaultEvent, VaultRecord, VaultStatus};
