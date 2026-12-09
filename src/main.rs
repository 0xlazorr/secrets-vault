use clap::{Parser, Subcommand};
use secrets_vault::crypto::MAX_PASSPHRASE_LEN;
use secrets_vault::{derive_key, generate_salt, Vault, VaultError};
use std::io::{BufRead, IsTerminal, Read, Write};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    author = "0xlazorr",
    version = "0.1.0",
    about = "Memory-Safe Secrets Vault"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Store or update a secret in the encrypted vault
    Set {
        #[arg(short = 'k', long)]
        key: String,
        #[arg(short = 'v', long)]
        value: String,
        #[arg(short = 'f', long, default_value = "app.vault")]
        vault: String,
        /// Master passphrase (prefer VAULT_PASSPHRASE env var or stdin to avoid process-list exposure)
        #[arg(short = 'p', long)]
        pass: Option<String>,
    },
    /// Retrieve a secret by key from the encrypted vault
    Get {
        #[arg(short = 'k', long)]
        key: String,
        #[arg(short = 'f', long, default_value = "app.vault")]
        vault: String,
        /// Master passphrase (prefer VAULT_PASSPHRASE env var or stdin to avoid process-list exposure)
        #[arg(short = 'p', long)]
        pass: Option<String>,
    },
    /// List stored secret keys (never prints secret values)
    List {
        #[arg(short = 'f', long, default_value = "app.vault")]
        vault: String,
        /// Master passphrase (prefer VAULT_PASSPHRASE env var or stdin to avoid process-list exposure)
        #[arg(short = 'p', long)]
        pass: Option<String>,
    },
    /// Remove a secret key from the encrypted vault
    Delete {
        #[arg(short = 'k', long)]
        key: String,
        #[arg(short = 'f', long, default_value = "app.vault")]
        vault: String,
        /// Master passphrase (prefer VAULT_PASSPHRASE env var or stdin to avoid process-list exposure)
        #[arg(short = 'p', long)]
        pass: Option<String>,
    },
}

fn resolve_passphrase(
    cli_pass: Option<String>,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    let pass = if let Some(p) = cli_pass {
        eprintln!(
            "Warning: passing passphrases via --pass exposes them in process arguments; \
             prefer VAULT_PASSPHRASE or stdin."
        );
        Zeroizing::new(p.into_bytes())
    } else if let Ok(env_pass) = std::env::var("VAULT_PASSPHRASE") {
        Zeroizing::new(env_pass.into_bytes())
    } else {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            eprint!("Enter vault passphrase: ");
            std::io::stderr().flush()?;
        }
        let mut buf = Zeroizing::new(Vec::new());
        // Read at most MAX_PASSPHRASE_LEN + 3 bytes (CRLF + 1 overflow sentinel byte).
        let max_read = (MAX_PASSPHRASE_LEN + 3) as u64;
        let mut handle = stdin.lock().take(max_read);
        handle.read_until(b'\n', &mut *buf)?;
        while matches!(buf.last().copied(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        buf
    };

    if pass.is_empty() {
        return Err(
            "Passphrase must not be empty. Provide VAULT_PASSPHRASE, pipe via stdin, or use --pass."
                .into(),
        );
    }
    if pass.len() > MAX_PASSPHRASE_LEN {
        return Err("Passphrase exceeds maximum allowed length".into());
    }
    Ok(pass)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Set {
            key,
            value,
            vault: path,
            pass,
        } => {
            let mut value = Zeroizing::new(value);
            let pass_bytes = resolve_passphrase(pass)?;
            let (salt, master_key, mut vault) =
                match Vault::open_with_passphrase(&path, pass_bytes.as_slice()) {
                    Ok((v, k, s)) => (s, k, v),
                    Err(VaultError::Io(ref io_err))
                        if io_err.kind() == std::io::ErrorKind::NotFound =>
                    {
                        let salt = generate_salt();
                        let k = derive_key(pass_bytes.as_slice(), &salt)?;
                        (salt, k, Vault::with_salt(salt))
                    }
                    Err(e) => return Err(Box::new(e)),
                };
            drop(pass_bytes);

            let owned_value = std::mem::take(&mut *value);
            vault.insert(key.clone(), owned_value)?;
            vault.save_with_salt(&path, &master_key, &salt)?;
            vault.seal();
            println!("🔒 Secret key '{}' saved securely to {}", key, path);
        }
        Commands::Get {
            key,
            vault: path,
            pass,
        } => {
            let pass_bytes = resolve_passphrase(pass)?;
            let (mut vault, _master_key, _salt) =
                Vault::open_with_passphrase(&path, pass_bytes.as_slice())?;
            drop(pass_bytes);
            match vault.get(&key) {
                Some(val) => println!("🔓 Found Secret [{}]: {}", key, val),
                None => println!("❌ Key '{}' not found in vault", key),
            }
            vault.seal();
        }
        Commands::List { vault: path, pass } => {
            let pass_bytes = resolve_passphrase(pass)?;
            let (mut vault, _master_key, _salt) =
                Vault::open_with_passphrase(&path, pass_bytes.as_slice())?;
            drop(pass_bytes);
            let keys = vault.keys()?;
            if keys.is_empty() {
                println!("(vault is empty)");
            } else {
                for key in keys {
                    println!("{}", key);
                }
            }
            vault.seal();
        }
        Commands::Delete {
            key,
            vault: path,
            pass,
        } => {
            let pass_bytes = resolve_passphrase(pass)?;
            let (mut vault, master_key, salt) =
                Vault::open_with_passphrase(&path, pass_bytes.as_slice())?;
            drop(pass_bytes);
            if vault.remove(&key)? {
                vault.save_with_salt(&path, &master_key, &salt)?;
                println!("🗑️ Secret key '{}' removed from {}", key, path);
            } else {
                println!("❌ Key '{}' not found in vault", key);
            }
            vault.seal();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_command_definitions_are_valid() {
        Cli::command().debug_assert();
    }
}
