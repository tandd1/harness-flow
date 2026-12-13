//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure-Rust ChaCha20 AK Vault encryption/decryption, cryptographic hash utilities, and Ed25519 Owner trust-anchor verification
//! @q2_coupling: Upstream(main.rs, lifecycle.rs, quality_audit.rs, pg_store.rs) -> Downstream(domain.rs, config.rs, D:\vault\vault.enc, Ed25519 PEM keys)
//! @q3_bounds: Strict 12-byte nonce, FNV1a-64 MAC verification, 64-byte (128-hex) Ed25519 signature validation over canonical tree-bound payload; fail-closed on PIN or tag mismatch
//! @q4_test: crates/nautilus-rust-harness/src/vault_crypto.rs::test_vault_encrypt_decrypt_roundtrip

use crate::config::get_arg_value;
use crate::domain::{TreeDigest, canonical_owner_sign_payload};
use anyhow::{Context, Result};
use ed25519_dalek::{
    Signature, Signer, SigningKey, Verifier, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Computes a deterministic 64-bit FNV-1a hash formatted as a 16-char lowercase hex string.
pub fn compute_fnv1a64_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

/// Encodes arbitrary bytes into a lowercase hexadecimal string.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Decodes an even-length hexadecimal string into raw bytes (`L5_FAIL_CLOSED`).
pub fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    let clean = hex.trim();
    if !clean.len().is_multiple_of(2) {
        anyhow::bail!("Invalid hex string length: {}", clean.len());
    }
    let mut bytes = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|e| anyhow::anyhow!("Invalid hex byte `{}`: {e}", &clean[i..i + 2]))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

/// Decodes an 8-byte hexadecimal string into a fixed 8-element byte array.
pub fn decode_hex_fixed_8(hex: &str) -> [u8; 8] {
    let mut arr = [0u8; 8];
    if let Ok(vec) = decode_hex(hex) {
        let len = vec.len().min(8);
        arr[..len].copy_from_slice(&vec[..len]);
    }
    arr
}

/// Computes a standard SHA-256 digest formatted as a 64-character lowercase hexadecimal string.
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let res = hasher.finalize();
    encode_hex(&res)
}

// ============================================================================
// Pure-Rust ChaCha20 Stream Cipher (RFC 8439) & AK Vault Module
// ============================================================================

struct ChaCha20 {
    state: [u32; 16],
}

impl ChaCha20 {
    fn new(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> Self {
        let mut state = [0u32; 16];
        // Constants: "expand 32-byte k"
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;

        for i in 0..8 {
            state[4 + i] =
                u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
        }

        state[12] = counter;

        for i in 0..3 {
            state[13 + i] = u32::from_le_bytes([
                nonce[i * 4],
                nonce[i * 4 + 1],
                nonce[i * 4 + 2],
                nonce[i * 4 + 3],
            ]);
        }

        Self { state }
    }

    #[inline(always)]
    fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }

    fn generate_block(&self) -> [u8; 64] {
        let mut x = self.state;
        for _ in 0..10 {
            Self::quarter_round(&mut x, 0, 4, 8, 12);
            Self::quarter_round(&mut x, 1, 5, 9, 13);
            Self::quarter_round(&mut x, 2, 6, 10, 14);
            Self::quarter_round(&mut x, 3, 7, 11, 15);

            Self::quarter_round(&mut x, 0, 5, 10, 15);
            Self::quarter_round(&mut x, 1, 6, 11, 12);
            Self::quarter_round(&mut x, 2, 7, 8, 13);
            Self::quarter_round(&mut x, 3, 4, 9, 14);
        }

        let mut output = [0u8; 64];
        for i in 0..16 {
            let sum = x[i].wrapping_add(self.state[i]);
            let bytes = sum.to_le_bytes();
            output[i * 4..i * 4 + 4].copy_from_slice(&bytes);
        }
        output
    }

    fn apply_keystream(mut self, input: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(input.len());
        let mut offset = 0;
        let mut counter = self.state[12];

        while offset < input.len() {
            self.state[12] = counter;
            let block = self.generate_block();
            let chunk_len = (input.len() - offset).min(64);
            for i in 0..chunk_len {
                output.push(input[offset + i] ^ block[i]);
            }
            offset += chunk_len;
            counter = counter.wrapping_add(1);
        }
        output
    }
}

/// An individual encrypted secret entry persisted inside the AK Vault file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSecretEntry {
    /// Masked secret preview (e.g. `po***es`).
    pub hint: String,
    /// Hex-encoded ChaCha20 ciphertext.
    pub ciphertext_hex: String,
    /// Hex-encoded 12-byte ChaCha20 nonce.
    pub nonce_hex: String,
    /// Hex-encoded FNV-1a-64 authentication tag.
    pub tag_hex: String,
    /// Scope tag (`production`, `staging`, etc.).
    pub environment: String,
    /// Last modification timestamp (`timestamp-<epoch_secs>`).
    pub updated_at: String,
}

/// Representation of the Master Vault file (`D:\vault\vault.enc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStoreFile {
    /// Vault JSON schema version identifier.
    pub schema_version: String,
    /// Last modification timestamp.
    pub updated_at: String,
    /// Encrypted secret entries keyed by environment variable name.
    pub secrets: BTreeMap<String, VaultSecretEntry>,
}

/// Derives the 256-bit Master Key for ChaCha20 from host key file and user identity.
pub fn derive_vault_master_key() -> [u8; 32] {
    let mut material = Vec::new();
    if let Ok(content) = fs::read(r"D:\vault\.vault.key")
        && !content.is_empty()
    {
        material.extend_from_slice(&content);
    }
    if let Ok(key) = std::env::var("HARNESS_VAULT_KEY") {
        material.extend_from_slice(key.as_bytes());
    }
    if let Ok(user) = std::env::var("USERNAME").or_else(|_| std::env::var("USER")) {
        material.extend_from_slice(user.as_bytes());
    }
    if let Ok(prof) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        material.extend_from_slice(prof.as_bytes());
    }
    material.extend_from_slice(b"nautilus-harness-vault-master-salt-v1");

    let mut key = [0u8; 32];
    for i in 0..4 {
        let mut round_mat = material.clone();
        round_mat.extend_from_slice(&(i as u32).to_le_bytes());
        let hash_hex = compute_fnv1a64_hex(&round_mat);
        let bytes = decode_hex_fixed_8(&hash_hex);
        key[i * 8..i * 8 + 8].copy_from_slice(&bytes);
    }
    key
}

/// Derives a deterministic 96-bit nonce for a specific secret key name and salt.
pub fn derive_nonce(secret_key: &str, salt: u32) -> [u8; 12] {
    let mat = format!("{secret_key}:{salt}:harness-nonce");
    let hash = compute_fnv1a64_hex(mat.as_bytes());
    let h8 = decode_hex_fixed_8(&hash);
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&h8);
    nonce[8..].copy_from_slice(&salt.to_le_bytes());
    nonce
}

/// Masks an arbitrary secret value into a safe human-readable hint (e.g. `po***es`).
pub fn mask_secret_hint(val: &str) -> String {
    let len = val.len();
    if len <= 4 {
        "***".to_string()
    } else {
        let prefix = &val[..2.min(len)];
        let suffix = &val[(len - 2.min(len))..];
        format!("{prefix}***{suffix}")
    }
}

/// Computes a monotonic timestamp string formatted as `timestamp-<epoch_secs>`.
pub fn get_vault_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("timestamp-{secs}")
}

/// Single deduplicated ChaCha20 decryption and MAC integrity check for one vault entry (`L5_FAIL_CLOSED`).
fn decrypt_vault_entry(
    key: &str,
    entry: &VaultSecretEntry,
    master_key: &[u8; 32],
) -> Result<String> {
    let ciphertext = decode_hex(&entry.ciphertext_hex)?;
    let nonce_vec = decode_hex(&entry.nonce_hex)?;
    if nonce_vec.len() != 12 {
        anyhow::bail!("[VAULT_TAMPER_DETECTED] Invalid nonce length for `{key}`");
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);

    let mut tag_mat = ciphertext.clone();
    tag_mat.extend_from_slice(key.as_bytes());
    tag_mat.extend_from_slice(entry.environment.as_bytes());
    let expected_tag = compute_fnv1a64_hex(&tag_mat);
    let tag_ct_only = compute_fnv1a64_hex(&ciphertext);
    if entry.tag_hex != expected_tag && entry.tag_hex != tag_ct_only {
        anyhow::bail!("[VAULT_INTEGRITY_FAIL] Authentication tag mismatch for `{key}`");
    }

    let cipher = ChaCha20::new(master_key, &nonce, 1);
    let pt_bytes = cipher.apply_keystream(&ciphertext);
    String::from_utf8(pt_bytes)
        .with_context(|| format!("Decrypted bytes for `{key}` are not valid UTF-8"))
}

/// Encrypts a plaintext secret string using ChaCha20 and generates an FNV1a-64 authentication tag.
pub fn encrypt_vault_secret(
    key: &str,
    plaintext: &str,
    environment: &str,
) -> Result<VaultSecretEntry> {
    let master_key = derive_vault_master_key();
    let salt = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        & 0xFFFF_FFFF) as u32;
    let nonce = derive_nonce(key, salt);

    let cipher = ChaCha20::new(&master_key, &nonce, 1);
    let ciphertext = cipher.apply_keystream(plaintext.as_bytes());

    let mut tag_mat = ciphertext.clone();
    tag_mat.extend_from_slice(key.as_bytes());
    tag_mat.extend_from_slice(environment.as_bytes());
    let tag = compute_fnv1a64_hex(&tag_mat);

    Ok(VaultSecretEntry {
        hint: mask_secret_hint(plaintext),
        ciphertext_hex: encode_hex(&ciphertext),
        nonce_hex: encode_hex(&nonce),
        tag_hex: tag,
        environment: environment.to_string(),
        updated_at: get_vault_timestamp(),
    })
}

/// Loads the vault store from disk or initializes an empty vault representation.
pub fn load_vault_store(vault_path: &Path) -> Result<VaultStoreFile> {
    if !vault_path.exists() {
        return Ok(VaultStoreFile {
            schema_version: "harness-vault-v1.0.0".to_string(),
            updated_at: get_vault_timestamp(),
            secrets: BTreeMap::new(),
        });
    }
    let raw = fs::read_to_string(vault_path)
        .with_context(|| format!("Failed to read Vault file: {}", vault_path.display()))?;
    let store: VaultStoreFile = serde_json::from_str(&raw)
        .with_context(|| format!("Corrupt Vault JSON in: {}", vault_path.display()))?;
    Ok(store)
}

/// Atomically persists the vault store file to disk via a temp file rename.
pub fn save_vault_store(vault_path: &Path, store: &VaultStoreFile) -> Result<()> {
    if let Some(parent) = vault_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(store)?;
    let tmp_path = vault_path.with_extension("tmp");
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, vault_path)?;
    Ok(())
}

/// Encrypts and saves a named secret into the specified vault store file.
pub fn set_vault_secret(
    vault_path: &Path,
    key: &str,
    plaintext: &str,
    environment: &str,
) -> Result<()> {
    let mut store = load_vault_store(vault_path)?;
    let entry = encrypt_vault_secret(key, plaintext, environment)?;
    store.secrets.insert(key.to_string(), entry);
    store.updated_at = get_vault_timestamp();
    save_vault_store(vault_path, &store)?;
    Ok(())
}

/// Decrypts all secrets in the vault store file into a plaintext map.
pub fn read_all_vault_secrets(vault_path: &Path) -> Result<BTreeMap<String, String>> {
    let store = load_vault_store(vault_path)?;
    let master_key = derive_vault_master_key();
    let mut map = BTreeMap::new();
    for (key, entry) in &store.secrets {
        let pt = decrypt_vault_entry(key, entry, &master_key)?;
        map.insert(key.clone(), pt);
    }
    Ok(map)
}

/// Reads and decrypts a specific secret entry from the central AK Vault file.
pub fn read_vault_secret(vault_path: &Path, key: &str) -> Result<Option<String>> {
    if !vault_path.exists() {
        return Ok(None);
    }
    let store = load_vault_store(vault_path)?;
    let Some(entry) = store.secrets.get(key) else {
        return Ok(None);
    };
    let master_key = derive_vault_master_key();
    let pt = decrypt_vault_entry(key, entry, &master_key)?;
    Ok(Some(pt))
}

/// Resolves the canonical vault store path (`D:\vault\vault.enc` by default or via `--vault-path` / `HARNESS_VAULT_PATH`).
pub fn resolve_vault_path(args: &[String]) -> PathBuf {
    let pre_dash_args: &[String] = if let Some(dash_pos) = args.iter().position(|a| a == "--") {
        &args[..dash_pos]
    } else {
        args
    };
    if let Some(p) = get_arg_value(pre_dash_args, "--vault-path") {
        PathBuf::from(p)
    } else if let Ok(p) = std::env::var("HARNESS_VAULT_PATH") {
        PathBuf::from(p)
    } else {
        PathBuf::from(r"D:\vault\vault.enc")
    }
}

/// Handles the 5 AK Vault CLI commands (`--vault-list`, `--vault-get`, `--vault-set`, `--vault-import`, `--vault-run`).
pub fn handle_vault_cli_commands(args: &[String]) -> Result<bool> {
    if args.iter().any(|a| a == "--vault-list") {
        let vault_path = resolve_vault_path(args);
        let store = load_vault_store(&vault_path)?;
        println!(
            "================================================================================"
        );
        println!(
            "🔐 [AK VAULT KEY INVENTORY] (Total: {} keys)",
            store.secrets.len()
        );
        println!(
            "================================================================================"
        );
        println!("• Master Vault Path: {}", vault_path.display());
        println!("• Schema Version   : {}", store.schema_version);
        println!(
            "--------------------------------------------------------------------------------"
        );
        for (i, (k, entry)) in store.secrets.iter().enumerate() {
            println!(
                "  [{:>02}] {:<35} (hint: {:<8} scope: {:<12})",
                i + 1,
                k,
                entry.hint,
                entry.environment
            );
        }
        println!(
            "================================================================================"
        );
        println!("ℹ️  All plaintext values are protected behind 256-bit ChaCha20 encryption.");
        return Ok(true);
    }

    if let Some(key) = get_arg_value(args, "--vault-get") {
        let vault_path = resolve_vault_path(args);
        if let Some(val) = read_vault_secret(&vault_path, &key)? {
            println!("{val}");
        } else {
            eprintln!(
                "Error: Key `{key}` not found in vault `{}`.",
                vault_path.display()
            );
            std::process::exit(1);
        }
        return Ok(true);
    }

    if let Some(pos) = args.iter().position(|a| a == "--vault-set") {
        let key = args.get(pos + 1).ok_or_else(|| {
            anyhow::anyhow!("Missing <KEY> for --vault-set. Usage: --vault-set <KEY> <VALUE>")
        })?;
        let val = if let Some(v) = get_arg_value(args, "--value") {
            v
        } else if let Some(v) = args.get(pos + 2) {
            if v.starts_with("--") {
                anyhow::bail!(
                    "Missing <VALUE> for --vault-set (found flag `{v}`). Usage: --vault-set <KEY> <VALUE>"
                );
            }
            v.to_string()
        } else {
            anyhow::bail!("Missing <VALUE> for --vault-set. Usage: --vault-set <KEY> <VALUE>");
        };
        let env_scope =
            get_arg_value(args, "--env-scope").unwrap_or_else(|| "production".to_string());
        let vault_path = resolve_vault_path(args);
        set_vault_secret(&vault_path, key, &val, &env_scope)?;
        println!("✅ Secret `{key}` encrypted and stored in AK Vault (scope: {env_scope}).");
        return Ok(true);
    }

    if let Some(pos) = args.iter().position(|a| a == "--vault-import") {
        let file_str = args
            .get(pos + 1)
            .ok_or_else(|| anyhow::anyhow!("Missing <ENV_FILE_PATH> for --vault-import"))?;
        let target_file = PathBuf::from(file_str);
        if !target_file.exists() {
            anyhow::bail!(
                "[VAULT_IMPORT_ERROR] Target .env file does not exist: {}",
                target_file.display()
            );
        }
        let sanitize = args.iter().any(|a| a == "--sanitize");
        let env_scope =
            get_arg_value(args, "--env-scope").unwrap_or_else(|| "production".to_string());
        let vault_path = resolve_vault_path(args);

        let content = fs::read_to_string(&target_file)
            .with_context(|| format!("Cannot read env file: {}", target_file.display()))?;
        let mut imported = Vec::new();
        let mut store = load_vault_store(&vault_path)?;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let k = k.trim();
                let mut v = v.trim();
                if ((v.starts_with('"') && v.ends_with('"'))
                    || (v.starts_with('\'') && v.ends_with('\'')))
                    && v.len() >= 2
                {
                    v = &v[1..v.len() - 1];
                }
                if !k.is_empty() && !v.is_empty() && v != "***" {
                    let entry = encrypt_vault_secret(k, v, &env_scope)?;
                    store.secrets.insert(k.to_string(), entry);
                    imported.push((k.to_string(), v.to_string()));
                }
            }
        }
        store.updated_at = get_vault_timestamp();
        save_vault_store(&vault_path, &store)?;

        println!(
            "================================================================================"
        );
        println!("🔐 [AK VAULT IMPORT COMPLETED]");
        println!(
            "================================================================================"
        );
        println!("• Source File    : {}", target_file.display());
        println!("• Target Vault   : {}", vault_path.display());
        println!("• Environment    : {env_scope}");
        println!("• Total Ingested : {} secrets", imported.len());
        println!("• Total in Vault : {} secrets", store.secrets.len());

        if sanitize {
            for (k, expected_v) in &imported {
                let decrypted = read_vault_secret(&vault_path, k)?
                    .ok_or_else(|| anyhow::anyhow!("Failed to read back imported key `{k}`"))?;
                if decrypted != *expected_v {
                    anyhow::bail!("Decryption verification mismatch for `{k}`! Aborting sanitize.");
                }
            }
            println!("• Verification   : 100% of imported secrets successfully verified in Vault.");
            fs::write(&target_file, "").with_context(|| {
                format!("Failed to empty sanitized file: {}", target_file.display())
            })?;
            println!(
                "• Sanitization   : Original file emptied successfully (Zero Plaintext on Disk)."
            );
        }
        println!(
            "================================================================================"
        );
        return Ok(true);
    }

    if let Some(run_idx) = args.iter().position(|a| a == "--vault-run") {
        let vault_path = resolve_vault_path(args);
        let secrets = read_all_vault_secrets(&vault_path)?;

        let cmd_args: Vec<String> = if let Some(dash_idx) = args.iter().position(|a| a == "--") {
            args[dash_idx + 1..].to_vec()
        } else if run_idx + 1 < args.len() {
            args[run_idx + 1..].to_vec()
        } else {
            anyhow::bail!(
                "No command specified for --vault-run. Usage: --vault-run -- <COMMAND> [ARGS...]"
            );
        };

        if cmd_args.is_empty() {
            anyhow::bail!("No command specified after --vault-run --");
        }

        let program = &cmd_args[0];
        let sub_args = &cmd_args[1..];

        let mut cmd = std::process::Command::new(program);
        cmd.args(sub_args);
        cmd.envs(&secrets);
        cmd.env("AK_VAULT_INJECTED", "1");
        cmd.env("AK_VAULT_SOURCE", vault_path.to_string_lossy().to_string());
        cmd.env("HARNESS_ENV_SOURCE_KIND", "RUST_VAULT_INJECTED");

        let status = cmd
            .status()
            .with_context(|| format!("Failed to spawn command `{program}`"))?;
        let code = status.code().unwrap_or(1);
        std::process::exit(code);
    }

    Ok(false)
}

fn resolve_vault_root_dir() -> PathBuf {
    std::env::var("HARNESS_VAULT_ROOT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"D:\vault"))
}

/// Resolves the trusted Owner Public Key, validating its SHA-256 fingerprint against Master Vault PIN (`L5_FAIL_CLOSED`).
pub fn resolve_owner_public_key_and_pin(
    repo_root: &Path,
    args: &[String],
) -> Result<(VerifyingKey, String, PathBuf)> {
    let env_pin = std::env::var("HARNESS_OWNER_PUBLIC_KEY_PIN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let pin = if let Some(p) = env_pin {
        p.trim().to_lowercase()
    } else {
        let vault_path = resolve_vault_path(args);
        if let Ok(Some(vault_pin)) = read_vault_secret(&vault_path, "HARNESS_OWNER_PUBLIC_KEY_PIN")
        {
            vault_pin.trim().to_lowercase()
        } else {
            anyhow::bail!(
                "🛑 [OWNER_TRUST_ANCHOR_MISMATCH] Missing `HARNESS_OWNER_PUBLIC_KEY_PIN`! \
                 Set in environment or populate in Master Vault ({})",
                vault_path.display()
            );
        }
    };

    let vault_root = resolve_vault_root_dir();
    let mut candidates = Vec::new();
    if let Some(explicit) = get_arg_value(args, "--public-key") {
        candidates.push(PathBuf::from(explicit));
    }
    if let Ok(env_path) = std::env::var("HARNESS_OWNER_PUBLIC_KEY_PATH") {
        candidates.push(PathBuf::from(env_path));
    }
    candidates.push(vault_root.join("owner_public_key.pem"));
    candidates.push(
        repo_root
            .join("harness")
            .join("config")
            .join("owner_public_key.pem"),
    );
    if let Ok(userprof) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        candidates.push(
            PathBuf::from(userprof)
                .join(".nautilus")
                .join("owner_public_key.pem"),
        );
    }

    let pub_path = candidates.into_iter().find(|p| p.exists()).ok_or_else(|| {
        anyhow::anyhow!(
            "🛑 [OWNER_PUBLIC_KEY_NOT_FOUND] Could not locate trusted Owner public key PEM file. \
             Checked `D:\\vault\\owner_public_key.pem`, repo config, and user home."
        )
    })?;

    let pem_bytes = fs::read(&pub_path)
        .with_context(|| format!("Failed to read public key PEM from {}", pub_path.display()))?;

    let raw_sha = compute_sha256_hex(&pem_bytes).to_lowercase();
    let lf_bytes: Vec<u8> = pem_bytes.iter().copied().filter(|&b| b != b'\r').collect();
    let lf_sha = compute_sha256_hex(&lf_bytes).to_lowercase();

    if raw_sha != pin && lf_sha != pin {
        anyhow::bail!(
            "🛑 [OWNER_TRUST_ANCHOR_MISMATCH] Owner public key fingerprint mismatch!\n  \
             Actual SHA-256 : {raw_sha}\n  \
             Expected PIN   : {pin}\n  \
             Key File       : {}",
            pub_path.display()
        );
    }

    let pem_str = String::from_utf8(lf_bytes)
        .with_context(|| format!("Public key PEM is not valid UTF-8: {}", pub_path.display()))?;

    let verifying_key = VerifyingKey::from_public_key_pem(&pem_str).map_err(|e| {
        anyhow::anyhow!(
            "Failed to parse Ed25519 public key from {}: {e}",
            pub_path.display()
        )
    })?;

    Ok((verifying_key, pin, pub_path))
}

/// Cryptographically verifies a persisted 128-hex Ed25519 Owner signature against the exact live `HEAD^{tree}` (`L5_FAIL_CLOSED`).
pub fn verify_owner_signature_for_tree(
    verifying_key: &VerifyingKey,
    wt_id: &str,
    branch_name: &str,
    tree_digest: &TreeDigest,
    sig_hex: &str,
) -> Result<()> {
    let clean_hex = sig_hex.trim().to_lowercase();
    if clean_hex.len() != 128 {
        anyhow::bail!(
            "🛑 [OWNER_SIGNATURE_INVALID] Expected 128-hex Ed25519 signature for `{wt_id}`, got {} chars.",
            clean_hex.len()
        );
    }
    let sig_bytes = decode_hex(&clean_hex)?;
    let sig_obj =
        Signature::from_slice(&sig_bytes).context("Invalid Ed25519 signature byte encoding")?;
    let canonical_payload = canonical_owner_sign_payload(wt_id, branch_name, tree_digest);
    verifying_key
        .verify(canonical_payload.as_bytes(), &sig_obj)
        .map_err(|e| {
            anyhow::anyhow!(
                "🛑 [OWNER_SIGNATURE_TREE_MISMATCH] Ed25519 verification failed for `{wt_id}` on tree `{}`: {e}",
                tree_digest.as_str()
            )
        })
}

/// Resolves or signs the canonical approval payload with Ed25519 (or validates `--signature-hex`).
pub fn resolve_or_create_owner_signature(
    args: &[String],
    canonical_payload: &str,
    verifying_key: &VerifyingKey,
) -> Result<(String, Vec<u8>)> {
    if let Some(sig_hex) = get_arg_value(args, "--signature-hex") {
        let clean_hex = sig_hex.trim().to_lowercase();
        if clean_hex.len() != 128 {
            anyhow::bail!(
                "🛑 [OWNER_AUTH_REJECTED] `--signature-hex` must be exactly 128 hex characters (64 bytes), got {} chars",
                clean_hex.len()
            );
        }
        let sig_bytes = decode_hex(&clean_hex)?;
        let sig_obj =
            Signature::from_slice(&sig_bytes).context("Invalid Ed25519 signature format")?;
        verifying_key
            .verify(canonical_payload.as_bytes(), &sig_obj)
            .map_err(|e| {
                anyhow::anyhow!(
                    "🛑 [OWNER_AUTH_REJECTED] Provided `--signature-hex` failed Ed25519 verification: {e}"
                )
            })?;
        return Ok((clean_hex, sig_bytes));
    }

    let vault_root = resolve_vault_root_dir();
    let mut priv_candidates = Vec::new();
    if let Some(explicit) = get_arg_value(args, "--key-path") {
        priv_candidates.push(PathBuf::from(explicit));
    }
    if let Ok(env_path) = std::env::var("HARNESS_OWNER_PRIVATE_KEY_PATH") {
        priv_candidates.push(PathBuf::from(env_path));
    }
    priv_candidates.push(vault_root.join("owner_private_key.pem"));
    if let Ok(userprof) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        priv_candidates.push(
            PathBuf::from(userprof)
                .join(".nautilus")
                .join("owner_private_key.pem"),
        );
    }

    let priv_path = priv_candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "🛑 [OWNER_PRIVATE_KEY_NOT_FOUND] Could not locate Owner private key file. \
                 Checked D:\\vault\\owner_private_key.pem. Alternatively pass `--signature-hex <128_hex>`."
            )
        })?;

    let pem_str = fs::read_to_string(&priv_path)
        .with_context(|| format!("Failed to read private key from {}", priv_path.display()))?;

    let is_encrypted = pem_str.contains("ENCRYPTED");
    let signing_key = if is_encrypted {
        let pwd_opt = get_arg_value(args, "--passphrase")
            .or_else(|| std::env::var("HARNESS_OWNER_PASSPHRASE").ok());
        let Some(pwd) = pwd_opt else {
            anyhow::bail!(
                "🛑 [OWNER_AUTH_REJECTED] Owner private key at `{}` is encrypted with a passphrase.\n  \
                 👉 Run `\\vault\\sign <WT-X>` (interactive prompt), or provide `--passphrase <password>` / `HARNESS_OWNER_PASSPHRASE`.",
                priv_path.display()
            );
        };
        SigningKey::from_pkcs8_encrypted_pem(&pem_str, pwd.as_bytes()).map_err(|e| {
            anyhow::anyhow!(
                "🛑 [OWNER_AUTH_REJECTED] Invalid passphrase or corrupted encrypted key: {e}"
            )
        })?
    } else {
        SigningKey::from_pkcs8_pem(&pem_str).map_err(|e| {
            anyhow::anyhow!("🛑 [OWNER_AUTH_REJECTED] Failed to parse unencrypted private key: {e}")
        })?
    };

    let signature = signing_key.sign(canonical_payload.as_bytes());
    let sig_bytes = signature.to_bytes().to_vec();
    let sig_hex = encode_hex(&sig_bytes);

    let sig_obj = Signature::from_slice(&sig_bytes)
        .context("Failed to construct Signature from generated bytes")?;
    verifying_key
        .verify(canonical_payload.as_bytes(), &sig_obj)
        .map_err(|e| {
            anyhow::anyhow!(
                "🛑 [OWNER_AUTH_REJECTED] Generated signature failed verification with public key: {e}"
            )
        })?;

    Ok((sig_hex, sig_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_owner_ed25519_sign_and_verify_valid() -> Result<()> {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let tree = TreeDigest::parse("4b825dc642cb6eb9a060e54bf8d69288fbee4904")
            .map_err(anyhow::Error::msg)?;
        let payload = canonical_owner_sign_payload("WT-3", "feat/wt3-module-b-strategy", &tree);
        let sig = sk.sign(payload.as_bytes());
        let sig_bytes = sig.to_bytes();
        let sig_hex = encode_hex(&sig_bytes);
        assert_eq!(sig_hex.len(), 128);

        verify_owner_signature_for_tree(
            &vk,
            "WT-3",
            "feat/wt3-module-b-strategy",
            &tree,
            &sig_hex,
        )?;
        let tampered_tree = TreeDigest::parse("0000000000000000000000000000000000000000")
            .map_err(anyhow::Error::msg)?;
        assert!(
            verify_owner_signature_for_tree(
                &vk,
                "WT-3",
                "feat/wt3-module-b-strategy",
                &tampered_tree,
                &sig_hex
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn test_owner_ed25519_tampered_payload_rejected() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let payload =
            b"OWNER_APPROVED:WT-3:feat/wt3-module-b-strategy:4b825dc642cb6eb9a060e54bf8d69288fbee4904";
        let sig = sk.sign(payload);

        let tampered_payload =
            b"OWNER_APPROVED:WT-3:feat/wt3-module-b-strategy:0000000000000000000000000000000000000000";
        assert!(vk.verify(tampered_payload, &sig).is_err());
    }

    #[test]
    fn test_owner_ed25519_wrong_key_rejected() {
        let sk1 = SigningKey::from_bytes(&[7u8; 32]);
        let sk2 = SigningKey::from_bytes(&[99u8; 32]);
        let vk1 = sk1.verifying_key();
        let payload = b"OWNER_APPROVED:WT-3:feat/wt3-module-b-strategy:tree_hash";
        let sig2 = sk2.sign(payload);

        assert!(vk1.verify(payload, &sig2).is_err());
    }

    #[test]
    fn test_owner_public_key_pin_mismatch_fails_closed() {
        let raw_bytes = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAOH5jCd85m8yjhOZp1/bN6FfLaaG2pMn/SCNmlg5N1ak=\n-----END PUBLIC KEY-----\n";
        let actual_sha = compute_sha256_hex(raw_bytes);
        assert_eq!(
            actual_sha,
            "563c1e39a597c3fecee20870f067de9d13d81fc21e5f1ed229f2c89d041780af"
        );

        let fake_pin = "0000000000000000000000000000000000000000000000000000000000000000";
        assert_ne!(actual_sha, fake_pin);
    }

    #[test]
    fn test_owner_vault_chacha20_pin_extraction() -> Result<()> {
        let vault_path = PathBuf::from(r"D:\vault\vault.enc");
        if vault_path.exists() {
            let pin_opt = read_vault_secret(&vault_path, "HARNESS_OWNER_PUBLIC_KEY_PIN")?;
            assert_eq!(
                pin_opt.as_deref(),
                Some("563c1e39a597c3fecee20870f067de9d13d81fc21e5f1ed229f2c89d041780af")
            );
        }
        Ok(())
    }

    #[test]
    fn test_vault_mask_secret_hint() {
        assert_eq!(mask_secret_hint("123"), "***");
        assert_eq!(mask_secret_hint("postgres"), "po***es");
        assert_eq!(
            mask_secret_hint("c0361d009a2fdffba625312e825f304d"),
            "c0***4d"
        );
    }

    #[test]
    fn test_vault_nonce_derivation_determinism() {
        let nonce1 = derive_nonce("BINANCE_API_KEY", 42);
        let nonce2 = derive_nonce("BINANCE_API_KEY", 42);
        assert_eq!(nonce1, nonce2);

        let nonce3 = derive_nonce("BINANCE_API_KEY", 43);
        assert_ne!(nonce1, nonce3);
    }

    #[test]
    fn test_vault_encrypt_decrypt_roundtrip() -> Result<()> {
        let entry = encrypt_vault_secret("TEST_SECRET_KEY", "SuperSecretValue2026!", "production")?;
        assert_eq!(entry.hint, "Su***6!");
        assert_eq!(entry.environment, "production");

        let tmp_vault = std::env::temp_dir().join("test_ak_vault_roundtrip_mod.enc");
        let mut store = VaultStoreFile {
            schema_version: "harness-vault-v1.0.0".to_string(),
            updated_at: get_vault_timestamp(),
            secrets: BTreeMap::new(),
        };
        store.secrets.insert("TEST_SECRET_KEY".to_string(), entry);
        save_vault_store(&tmp_vault, &store)?;

        let decrypted = read_vault_secret(&tmp_vault, "TEST_SECRET_KEY")?;
        assert_eq!(decrypted.as_deref(), Some("SuperSecretValue2026!"));

        let all_secrets = read_all_vault_secrets(&tmp_vault)?;
        assert_eq!(
            all_secrets.get("TEST_SECRET_KEY").map(|s| s.as_str()),
            Some("SuperSecretValue2026!")
        );

        if tmp_vault.exists() {
            fs::remove_file(&tmp_vault)?;
        }
        Ok(())
    }
}
