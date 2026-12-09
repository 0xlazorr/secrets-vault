# Secrets Vault 🔐🦀

A lightweight, memory-safe encrypted secrets vault and key management engine written in **Rust**.

Built with **Argon2id** password-based key derivation, **ChaCha20-Poly1305** authenticated symmetric encryption (with domain-separated AAD binding), an explicit **Vault Finite State Machine**, atomic `0600` persistence, and automatic memory zeroization via the `zeroize` crate to prevent secrets leakage in RAM.

---

## 🛡️ Security Features

- **Argon2id Key Derivation**: High memory-hard (64 MiB, t=3, p=4) protection against brute-force and GPU/ASIC attacks.
- **Authenticated Encryption with AAD**: ChaCha20-Poly1305 AEAD ensures confidentiality and cryptographic integrity, binding the domain version, 128-bit salt, and 96-bit nonce as Associated Data.
- **Explicit Vault FSM**: Formal `Locked` / `Unlocked` / `Modified` / `Sealed` state machine with exhaustive validated transitions and fail-closed defaults.
- **Memory Zeroization**: Derived keys, passphrases, plaintext serialization buffers, overwritten entries, and sealed vaults are scrubbed from memory via `zeroize`.
- **Atomic & Hardened Persistence**: Writes via temporary files (`0600` on Unix) with `fsync` + atomic rename, symlink rejection, and strict file/entry size bounds.

---

## 📂 Project Structure

```text
secrets-vault/
├── Cargo.toml             # Rust package configuration
├── src/
│   ├── lib.rs             # Core API exports
│   ├── crypto.rs          # Argon2id + ChaCha20-Poly1305 AEAD primitives
│   ├── vault.rs           # Explicit Vault FSM, secret storage & atomic serialization
│   └── main.rs            # CLI interface (set, get, list, delete)
└── README.md              # Technical documentation
```

---

## 🚀 Usage

Provide the vault passphrase via the `VAULT_PASSPHRASE` environment variable or stdin prompt (avoid `--pass` in shared environments as CLI arguments are visible in process lists).

### Set a Secret:
```bash
VAULT_PASSPHRASE="your-strong-passphrase" cargo run -- set --key DB_PASSWORD --value "super-secret-pass" --vault ./app.vault
```

### Retrieve a Secret:
```bash
VAULT_PASSPHRASE="your-strong-passphrase" cargo run -- get --key DB_PASSWORD --vault ./app.vault
```

### List Secret Keys:
```bash
VAULT_PASSPHRASE="your-strong-passphrase" cargo run -- list --vault ./app.vault
```

### Delete a Secret:
```bash
VAULT_PASSPHRASE="your-strong-passphrase" cargo run -- delete --key DB_PASSWORD --vault ./app.vault
```

---

## 📜 License
MIT License • Built by [0xlazorr](https://github.com/0xlazorr)
