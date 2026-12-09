use crate::crypto::{
    decrypt_payload_with_aad, derive_key, encrypt_payload_with_aad, generate_nonce, generate_salt,
    CryptoError, SensitiveKey, MAX_CIPHERTEXT_LEN, MAX_PLAINTEXT_LEN, NONCE_LEN, SALT_LEN,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_KEY_LEN: usize = 256;
pub const MAX_VALUE_LEN: usize = 1024 * 1024;
pub const MAX_TOTAL_DATA_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_VAULT_FILE_SIZE: u64 = 24 * 1024 * 1024;

const MAX_BASE64_CIPHERTEXT_LEN: usize = ((MAX_CIPHERTEXT_LEN + 2) / 3) * 4;
const VAULT_AAD_DOMAIN: &[u8] = b"secrets-vault:v1";
const VAULT_AAD_LEN: usize = VAULT_AAD_DOMAIN.len() + SALT_LEN + NONCE_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultStatus {
    Locked,
    Unlocked,
    Modified,
    Sealed,
}

impl Default for VaultStatus {
    /// Fail-closed default so raw deserialized vaults cannot be accessed until explicitly unlocked.
    fn default() -> Self {
        VaultStatus::Locked
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultEvent {
    /// Transition a locked vault into an active unlocked state.
    Unlock,
    /// Temporarily suspend read/write/save access on a clean unlocked vault.
    Lock,
    /// Mutate in-memory secret entries, marking the vault dirty.
    Modify,
    /// Persist the vault to encrypted storage, clearing the dirty state.
    Save,
    /// Permanently zeroize all secret material and enter the terminal Sealed state.
    Seal,
}

impl VaultStatus {
    /// Exhaustive, deterministic state transition table for the vault FSM.
    pub fn transition(self, event: VaultEvent) -> Result<VaultStatus, VaultError> {
        match (self, event) {
            (VaultStatus::Locked, VaultEvent::Unlock) => Ok(VaultStatus::Unlocked),
            (VaultStatus::Locked, VaultEvent::Seal) => Ok(VaultStatus::Sealed),
            (VaultStatus::Locked, VaultEvent::Lock | VaultEvent::Modify | VaultEvent::Save) => {
                Err(VaultError::InvalidStateTransition { from: self, event })
            }

            (VaultStatus::Unlocked, VaultEvent::Lock) => Ok(VaultStatus::Locked),
            (VaultStatus::Unlocked, VaultEvent::Modify) => Ok(VaultStatus::Modified),
            (VaultStatus::Unlocked, VaultEvent::Save) => Ok(VaultStatus::Unlocked),
            (VaultStatus::Unlocked, VaultEvent::Seal) => Ok(VaultStatus::Sealed),
            (VaultStatus::Unlocked, VaultEvent::Unlock) => {
                Err(VaultError::InvalidStateTransition { from: self, event })
            }

            (VaultStatus::Modified, VaultEvent::Modify) => Ok(VaultStatus::Modified),
            (VaultStatus::Modified, VaultEvent::Save) => Ok(VaultStatus::Unlocked),
            (VaultStatus::Modified, VaultEvent::Seal) => Ok(VaultStatus::Sealed),
            (VaultStatus::Modified, VaultEvent::Unlock | VaultEvent::Lock) => {
                Err(VaultError::InvalidStateTransition { from: self, event })
            }

            (VaultStatus::Sealed, VaultEvent::Seal) => Ok(VaultStatus::Sealed),
            (
                VaultStatus::Sealed,
                VaultEvent::Unlock | VaultEvent::Lock | VaultEvent::Modify | VaultEvent::Save,
            ) => Err(VaultError::InvalidStateTransition { from: self, event }),
        }
    }

    /// Returns true strictly in states where reading entries is permitted.
    pub fn allows_read(self) -> bool {
        match self {
            VaultStatus::Unlocked | VaultStatus::Modified => true,
            VaultStatus::Locked | VaultStatus::Sealed => false,
        }
    }
}

#[derive(Error, Debug)]
pub enum VaultError {
    #[error("Cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Invalid vault record: {0}")]
    InvalidRecord(&'static str),
    #[error("Invalid entry: {0}")]
    InvalidEntry(&'static str),
    #[error("Vault limit exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error("Unsafe vault path: {0}")]
    UnsafePath(&'static str),
    #[error("Invalid vault state transition from {from:?} on event {event:?}")]
    InvalidStateTransition {
        from: VaultStatus,
        event: VaultEvent,
    },
    #[error("Operation '{action}' is not permitted while vault is in state {state:?}")]
    InvalidState {
        state: VaultStatus,
        action: &'static str,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultRecord {
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    entries: HashMap<String, String>,
    #[serde(skip)]
    state: VaultStatus,
    #[serde(skip)]
    salt: Option<[u8; SALT_LEN]>,
}

#[derive(Serialize)]
struct VaultPayloadRef<'a> {
    entries: &'a HashMap<String, String>,
}

impl Serialize for Vault {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if !self.state.allows_read() {
            return Err(serde::ser::Error::custom(format!(
                "cannot serialize vault in {:?} state",
                self.state
            )));
        }
        VaultPayloadRef {
            entries: &self.entries,
        }
        .serialize(serializer)
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("state", &self.state)
            .field("entry_count", &self.len())
            .finish()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.seal();
    }
}

impl Vault {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            state: VaultStatus::Unlocked,
            salt: None,
        }
    }

    pub fn with_salt(salt: [u8; SALT_LEN]) -> Self {
        Self {
            entries: HashMap::new(),
            state: VaultStatus::Unlocked,
            salt: Some(salt),
        }
    }

    pub fn state(&self) -> VaultStatus {
        self.state
    }

    pub fn salt(&self) -> Option<[u8; SALT_LEN]> {
        self.salt
    }

    pub fn lock(&mut self) -> Result<(), VaultError> {
        self.state = self.state.transition(VaultEvent::Lock)?;
        Ok(())
    }

    pub fn unlock(&mut self) -> Result<(), VaultError> {
        self.state = self.state.transition(VaultEvent::Unlock)?;
        Ok(())
    }

    pub fn insert(&mut self, mut key: String, mut value: String) -> Result<(), VaultError> {
        let next_state = match self.state.transition(VaultEvent::Modify) {
            Ok(s) => s,
            Err(e) => {
                key.zeroize();
                value.zeroize();
                return Err(e);
            }
        };

        if let Err(e) = validate_entry(&key, &value) {
            key.zeroize();
            value.zeroize();
            return Err(e);
        }

        let current_total = self.current_data_bytes();
        let new_total = if let Some(existing_val) = self.entries.get(&key) {
            current_total
                .saturating_sub(existing_val.len())
                .saturating_add(value.len())
        } else {
            if self.entries.len() >= MAX_ENTRIES {
                key.zeroize();
                value.zeroize();
                return Err(VaultError::LimitExceeded("vault entry count limit reached"));
            }
            current_total
                .saturating_add(key.len())
                .saturating_add(value.len())
        };

        if new_total > MAX_TOTAL_DATA_BYTES {
            key.zeroize();
            value.zeroize();
            return Err(VaultError::LimitExceeded(
                "vault total secret data limit exceeded",
            ));
        }

        // Scrub replaced secret value and incoming duplicate key before dropping.
        if let Some(existing_val) = self.entries.get_mut(&key) {
            existing_val.zeroize();
            *existing_val = value;
            key.zeroize();
        } else {
            self.entries.insert(key, value);
        }

        self.state = next_state;
        Ok(())
    }

    pub fn remove(&mut self, key: &str) -> Result<bool, VaultError> {
        let next_state = self.state.transition(VaultEvent::Modify)?;
        if let Some((mut removed_key, mut removed_val)) = self.entries.remove_entry(key) {
            removed_key.zeroize();
            removed_val.zeroize();
            self.state = next_state;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn get(&self, key: &str) -> Option<&String> {
        if !self.state.allows_read() {
            return None;
        }
        self.entries.get(key)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        if !self.state.allows_read() {
            return false;
        }
        self.entries.contains_key(key)
    }

    pub fn len(&self) -> usize {
        if !self.state.allows_read() {
            return 0;
        }
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn keys(&self) -> Result<Vec<&str>, VaultError> {
        if !self.state.allows_read() {
            return Err(VaultError::InvalidState {
                state: self.state,
                action: "list keys",
            });
        }
        let mut keys: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        keys.sort_unstable();
        Ok(keys)
    }

    /// Explicitly zeroizes all secret keys, values, and salt, and enters the terminal Sealed state.
    pub fn seal(&mut self) {
        let old_entries = std::mem::take(&mut self.entries);
        for (mut k, mut v) in old_entries {
            k.zeroize();
            v.zeroize();
        }
        if let Some(ref mut s) = self.salt {
            s.zeroize();
        }
        self.salt = None;
        self.state = self
            .state
            .transition(VaultEvent::Seal)
            .unwrap_or(VaultStatus::Sealed);
    }

    pub fn read_salt_from_file<P: AsRef<Path>>(path: P) -> Result<[u8; SALT_LEN], VaultError> {
        let record = read_record_from_file(path)?;
        decode_salt(&record)
    }

    /// Persists the vault reusing its bound salt if present, or generating a fresh salt if unbound.
    pub fn save_to_file<P: AsRef<Path>>(
        &mut self,
        path: P,
        master_key: &SensitiveKey,
    ) -> Result<(), VaultError> {
        let salt = self.salt.unwrap_or_else(generate_salt);
        self.save_with_salt(path, master_key, &salt)
    }

    pub fn save_with_salt<P: AsRef<Path>>(
        &mut self,
        path: P,
        master_key: &SensitiveKey,
        salt: &[u8; SALT_LEN],
    ) -> Result<(), VaultError> {
        let next_state = self.state.transition(VaultEvent::Save)?;
        self.validate_entries()?;

        // Pre-allocate inside Zeroizing to avoid leaving plaintext copies in reallocated buffers
        // and guarantee wiping on every error or unwind path.
        let estimated_cap = 16usize.saturating_add(self.entries.iter().fold(0usize, |acc, (k, v)| {
            acc.saturating_add(k.len())
                .saturating_add(v.len())
                .saturating_add(16)
        }));
        let mut serialized = Zeroizing::new(Vec::with_capacity(estimated_cap.min(MAX_PLAINTEXT_LEN)));
        serde_json::to_writer(&mut *serialized, &*self)?;

        let nonce = generate_nonce();
        let aad = build_record_aad(salt, &nonce);
        let encrypted = encrypt_payload_with_aad(master_key, &nonce, serialized.as_slice(), &aad)?;
        drop(serialized);

        let record = VaultRecord {
            salt: BASE64_STANDARD.encode(salt),
            nonce: BASE64_STANDARD.encode(nonce),
            ciphertext: BASE64_STANDARD.encode(encrypted),
        };

        let file_data = serde_json::to_vec_pretty(&record)?;
        write_record_atomically(path, &file_data)?;

        self.salt = Some(*salt);
        self.state = next_state;
        Ok(())
    }

    pub fn load_from_record(
        record: &VaultRecord,
        master_key: &SensitiveKey,
    ) -> Result<Self, VaultError> {
        let salt = decode_salt(record)?;
        let nonce = decode_nonce(record)?;

        if record.ciphertext.len() > MAX_BASE64_CIPHERTEXT_LEN {
            return Err(VaultError::LimitExceeded(
                "ciphertext exceeds maximum allowed size",
            ));
        }
        let cipher_bytes = BASE64_STANDARD
            .decode(&record.ciphertext)
            .map_err(|_| VaultError::InvalidRecord("invalid base64 in ciphertext field"))?;

        let aad = build_record_aad(&salt, &nonce);
        let decrypted = decrypt_payload_with_aad(master_key, &nonce, &cipher_bytes, &aad)?;
        let mut vault: Vault = serde_json::from_slice(decrypted.as_slice())?;
        drop(decrypted);

        if let Err(e) = vault.validate_entries() {
            vault.seal();
            return Err(e);
        }

        vault.salt = Some(salt);
        vault.unlock()?;
        Ok(vault)
    }

    pub fn load_from_file<P: AsRef<Path>>(
        path: P,
        master_key: &SensitiveKey,
    ) -> Result<Self, VaultError> {
        let record = read_record_from_file(path)?;
        Self::load_from_record(&record, master_key)
    }

    /// Reads the vault file once, derives the key from its salt, and decrypts the exact loaded record
    /// to prevent TOCTOU races between salt extraction and payload decryption.
    pub fn open_with_passphrase<P: AsRef<Path>>(
        path: P,
        passphrase: &[u8],
    ) -> Result<(Self, SensitiveKey, [u8; SALT_LEN]), VaultError> {
        let record = read_record_from_file(path)?;
        let salt = decode_salt(&record)?;
        let master_key = derive_key(passphrase, &salt)?;
        let vault = Self::load_from_record(&record, &master_key)?;
        Ok((vault, master_key, salt))
    }

    fn current_data_bytes(&self) -> usize {
        self.entries.iter().fold(0usize, |acc, (k, v)| {
            acc.saturating_add(k.len()).saturating_add(v.len())
        })
    }

    fn validate_entries(&self) -> Result<(), VaultError> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(VaultError::LimitExceeded("vault entry count limit exceeded"));
        }
        let mut total_bytes: usize = 0;
        for (k, v) in &self.entries {
            validate_entry(k, v)?;
            total_bytes = total_bytes
                .checked_add(k.len())
                .and_then(|t| t.checked_add(v.len()))
                .ok_or(VaultError::LimitExceeded("vault total data size overflow"))?;
            if total_bytes > MAX_TOTAL_DATA_BYTES {
                return Err(VaultError::LimitExceeded(
                    "vault total secret data limit exceeded",
                ));
            }
        }
        Ok(())
    }
}

fn validate_entry(key: &str, value: &str) -> Result<(), VaultError> {
    if key.is_empty() {
        return Err(VaultError::InvalidEntry("key must not be empty"));
    }
    if key.len() > MAX_KEY_LEN {
        return Err(VaultError::LimitExceeded("key exceeds maximum length"));
    }
    if key.contains('\0') {
        return Err(VaultError::InvalidEntry("key must not contain NUL bytes"));
    }
    if value.len() > MAX_VALUE_LEN {
        return Err(VaultError::LimitExceeded("value exceeds maximum length"));
    }
    Ok(())
}

fn build_record_aad(salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN]) -> [u8; VAULT_AAD_LEN] {
    let mut aad = [0u8; VAULT_AAD_LEN];
    let domain_end = VAULT_AAD_DOMAIN.len();
    let salt_end = domain_end + SALT_LEN;
    aad[..domain_end].copy_from_slice(VAULT_AAD_DOMAIN);
    aad[domain_end..salt_end].copy_from_slice(salt);
    aad[salt_end..].copy_from_slice(nonce);
    aad
}

fn decode_salt(record: &VaultRecord) -> Result<[u8; SALT_LEN], VaultError> {
    if record.salt.len() > 64 {
        return Err(VaultError::InvalidRecord(
            "salt field exceeds maximum encoded length",
        ));
    }
    let salt_bytes = BASE64_STANDARD
        .decode(&record.salt)
        .map_err(|_| VaultError::InvalidRecord("invalid base64 in salt field"))?;
    if salt_bytes.len() != SALT_LEN {
        return Err(VaultError::InvalidRecord("invalid salt length in vault record"));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&salt_bytes);
    Ok(salt)
}

fn decode_nonce(record: &VaultRecord) -> Result<[u8; NONCE_LEN], VaultError> {
    if record.nonce.len() > 64 {
        return Err(VaultError::InvalidRecord(
            "nonce field exceeds maximum encoded length",
        ));
    }
    let nonce_bytes = BASE64_STANDARD
        .decode(&record.nonce)
        .map_err(|_| VaultError::InvalidRecord("invalid base64 in nonce field"))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(VaultError::InvalidRecord(
            "invalid nonce length in vault record",
        ));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nonce_bytes);
    Ok(nonce)
}

fn read_record_from_file<P: AsRef<Path>>(path: P) -> Result<VaultRecord, VaultError> {
    let path = path.as_ref();
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::UnsafePath(
            "refusing to follow symlink for vault file",
        ));
    }
    if !meta.file_type().is_file() {
        return Err(VaultError::UnsafePath("vault path is not a regular file"));
    }
    if meta.len() > MAX_VAULT_FILE_SIZE {
        return Err(VaultError::LimitExceeded(
            "vault file exceeds maximum allowed size",
        ));
    }

    let file = fs::File::open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(VaultError::UnsafePath("vault file is not a regular file"));
    }
    if fd_meta.len() > MAX_VAULT_FILE_SIZE {
        return Err(VaultError::LimitExceeded(
            "vault file exceeds maximum allowed size",
        ));
    }

    let mut buf = Vec::new();
    file.take(MAX_VAULT_FILE_SIZE + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_VAULT_FILE_SIZE {
        return Err(VaultError::LimitExceeded(
            "vault file exceeds maximum allowed size",
        ));
    }

    let record: VaultRecord = serde_json::from_slice(&buf)?;
    Ok(record)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_record_atomically<P: AsRef<Path>>(path: P, data: &[u8]) -> Result<(), VaultError> {
    let path = path.as_ref();
    let file_name = path
        .file_name()
        .ok_or(VaultError::UnsafePath("vault path must specify a file name"))?;
    if file_name.is_empty()
        || file_name == OsStr::new(".")
        || file_name == OsStr::new("..")
    {
        return Err(VaultError::UnsafePath("invalid vault file name"));
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(VaultError::UnsafePath(
                    "refusing to overwrite symlink for vault file",
                ));
            }
            if !meta.file_type().is_file() {
                return Err(VaultError::UnsafePath(
                    "vault target path is not a regular file",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(VaultError::Io(e)),
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    const MAX_TEMP_ATTEMPTS: usize = 16;
    let mut tmp_path_opt = None;
    let mut tmp_file_opt = None;

    for _ in 0..MAX_TEMP_ATTEMPTS {
        let suffix = generate_salt();
        let hex_suffix = hex_encode(&suffix);
        let mut tmp_name = OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(".");
        tmp_name.push(&hex_suffix);
        tmp_name.push(".tmp");
        let candidate = parent.join(tmp_name);

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(file) => {
                tmp_path_opt = Some(candidate);
                tmp_file_opt = Some(file);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(VaultError::Io(e)),
        }
    }

    let (tmp_path, mut tmp_file) = match (tmp_path_opt, tmp_file_opt) {
        (Some(p), Some(f)) => (p, f),
        _ => {
            return Err(VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary vault file",
            )));
        }
    };

    let write_result: Result<(), std::io::Error> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    drop(tmp_file);

    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(e));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(e));
    }

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_path(label: &str) -> std::path::PathBuf {
        let suffix = hex_encode(&generate_salt());
        std::env::temp_dir().join(format!("secrets_vault_test_{}_{}.vault", label, suffix))
    }

    #[test]
    fn fsm_enforces_locked_and_sealed_transitions() {
        let mut vault = Vault::new();
        assert_eq!(vault.state(), VaultStatus::Unlocked);

        vault.lock().unwrap();
        assert_eq!(vault.state(), VaultStatus::Locked);
        assert!(matches!(
            vault.insert("K".to_string(), "V".to_string()),
            Err(VaultError::InvalidStateTransition {
                from: VaultStatus::Locked,
                event: VaultEvent::Modify
            })
        ));
        assert!(vault.get("K").is_none());

        vault.unlock().unwrap();
        assert_eq!(vault.state(), VaultStatus::Unlocked);

        vault.insert("K".to_string(), "V".to_string()).unwrap();
        assert_eq!(vault.state(), VaultStatus::Modified);
        assert_eq!(vault.get("K").map(String::as_str), Some("V"));

        // Cannot lock while dirty (Modified).
        assert!(matches!(
            vault.lock(),
            Err(VaultError::InvalidStateTransition {
                from: VaultStatus::Modified,
                event: VaultEvent::Lock
            })
        ));

        vault.seal();
        assert_eq!(vault.state(), VaultStatus::Sealed);
        assert!(vault.get("K").is_none());
        assert_eq!(vault.len(), 0);
        assert!(vault.unlock().is_err());
        assert!(vault.insert("K2".to_string(), "V2".to_string()).is_err());

        // Sealing is idempotent.
        vault.seal();
        assert_eq!(vault.state(), VaultStatus::Sealed);
    }

    #[test]
    fn save_load_and_salt_tampering_detection() {
        let path = temp_vault_path("roundtrip");
        let salt = generate_salt();
        let key = derive_key(b"strong-test-passphrase", &salt).unwrap();

        let mut vault = Vault::with_salt(salt);
        vault
            .insert("API_KEY".to_string(), "secret-123".to_string())
            .unwrap();
        vault.save_to_file(&path, &key).unwrap();
        assert_eq!(vault.state(), VaultStatus::Unlocked);

        let (loaded, _k, loaded_salt) =
            Vault::open_with_passphrase(&path, b"strong-test-passphrase").unwrap();
        assert_eq!(loaded_salt, salt);
        assert_eq!(loaded.get("API_KEY").map(String::as_str), Some("secret-123"));

        // Tampering with the salt field must be rejected by AEAD AAD verification.
        let mut record = read_record_from_file(&path).unwrap();
        let mut tampered_salt = salt;
        tampered_salt[0] ^= 0xFF;
        record.salt = BASE64_STANDARD.encode(tampered_salt);
        assert!(Vault::load_from_record(&record, &key).is_err());

        // Saving a Sealed vault must fail and never overwrite disk.
        let mut sealed_vault = loaded;
        sealed_vault.seal();
        assert!(matches!(
            sealed_vault.save_with_salt(&path, &key, &salt),
            Err(VaultError::InvalidStateTransition {
                from: VaultStatus::Sealed,
                event: VaultEvent::Save
            })
        ));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn vault_debug_never_leaks_secret_values() {
        let mut vault = Vault::new();
        vault
            .insert("TOKEN".to_string(), "super-sensitive-value".to_string())
            .unwrap();
        let dbg = format!("{:?}", vault);
        assert!(!dbg.contains("super-sensitive-value"));
        assert!(!dbg.contains("TOKEN"));
    }
}
