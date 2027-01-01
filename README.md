# secrets-vault

Encrypted secrets store and key management CLI written in Rust.

## Security Model

Derives keys with Argon2id (64 MiB, t=3, p=4), encrypts records with ChaCha20-Poly1305 AEAD using domain-separated AAD, enforces an explicit vault FSM (`Locked`, `Unlocked`, `Modified`, `Sealed`), writes atomically with `0600` permissions, and scrubs sensitive buffers with `zeroize`.

## Usage

Pass the passphrase via `VAULT_PASSPHRASE` or interactive stdin:

```bash
VAULT_PASSPHRASE="your-passphrase" cargo run -- set --key DB_PASSWORD --value "example-secret" --vault ./app.vault
VAULT_PASSPHRASE="your-passphrase" cargo run -- get --key DB_PASSWORD --vault ./app.vault
VAULT_PASSPHRASE="your-passphrase" cargo run -- list --vault ./app.vault
VAULT_PASSPHRASE="your-passphrase" cargo run -- delete --key DB_PASSWORD --vault ./app.vault
```

## License

MIT License. Maintained by [0xlazorr](https://github.com/0xlazorr).
