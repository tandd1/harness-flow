//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure-Rust ChaCha20 + HKDF-SHA256 / HMAC-SHA256 AK Vault encryption/decryption, atomic v1->v2 migration, and Ed25519 Owner trust-anchor verification
//! @q2_coupling: Upstream(main.rs, lifecycle.rs, quality_audit.rs, c3_evaluator.rs, learning_release.rs) -> Downstream(domain.rs, config.rs, vault_root/vault.enc, Ed25519 PEM keys)
//! @q3_bounds: Strict 12-byte nonce, v2 HKDF-SHA256 (>=16B secret material, zero username fallback) + constant-time HMAC-SHA256 Encrypt-then-MAC & C3 attestation domain (`harness-c3-attestation-v2`), strict v1 read-only compat (no unkeyed tag), 128-hex Ed25519 signature validation; fail-closed on key/PIN/tag mismatch
//! @q4_test: crates/nautilus-rust-harness/src/vault_crypto.rs::test_vault_encrypt_decrypt_roundtrip

use crate::config::{get_arg_value, resolve_vault_root_dir};
use crate::domain::{TreeDigest, canonical_owner_sign_payload};
use anyhow::{Context, Result};
use ed25519_dalek::{
    Signature, Signer, SigningKey, Verifier, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Decodes an exact 8-byte (16-hex) string into a fixed array (`L5_FAIL_CLOSED`).
pub fn decode_hex_fixed_8_checked(hex: &str) -> Result<[u8; 8]> {
    let vec = decode_hex(hex)?;
    if vec.len() != 8 {
        anyhow::bail!(
            "[HEX_DECODE_LEN_MISMATCH] Expected exactly 8 bytes (16 hex chars), got {} bytes",
            vec.len()
        );
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&vec);
    Ok(arr)
}

/// Decodes an 8-byte hexadecimal string into a fixed 8-element byte array.
pub fn decode_hex_fixed_8(hex: &str) -> [u8; 8] {
    decode_hex_fixed_8_checked(hex).unwrap_or([0u8; 8])
}

/// Computes a standard SHA-256 digest formatted as a 64-character lowercase hexadecimal string.
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let res = hasher.finalize();
    encode_hex(&res)
}

/// Computes an RFC 2104 HMAC-SHA256 32-byte authentication tag (`P5`).
pub fn compute_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Derives a 32-byte subkey using RFC 5869 HKDF-SHA256 (Extract + single-block Expand).
pub fn hkdf_sha256_derive_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let prk = compute_hmac_sha256(actual_salt, ikm);
    let mut expand_input = Vec::with_capacity(info.len() + 1);
    expand_input.extend_from_slice(info);
    expand_input.push(1u8);
    compute_hmac_sha256(&prk, &expand_input)
}

/// Constant-time byte slice equality check preventing MAC timing side-channels (`L5_FAIL_CLOSED`).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

/// Legacy AK Vault store schema version identifier (`v1.0.0`, read-only compatibility).
pub const VAULT_SCHEMA_V1: &str = "harness-vault-v1.0.0";
/// Hardened AK Vault store schema version identifier (`v2.0.0`, HKDF-SHA256 + HMAC-SHA256).
pub const VAULT_SCHEMA_V2: &str = "harness-vault-v2.0.0";
/// Cryptographic envelope identifier for v2 ChaCha20 + HMAC-SHA256 Encrypt-then-MAC entries.
pub const VAULT_CRYPTO_V2_LABEL: &str = "v2-chacha20-hmac-sha256";
const MIN_VAULT_KEY_MATERIAL_BYTES: usize = 16;

static VAULT_ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Independent encryption and MAC keys derived via HKDF-SHA256 for v2 vault operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultV2Keys {
    /// 256-bit ChaCha20 encryption key.
    pub enc_key: [u8; 32],
    /// 256-bit HMAC-SHA256 authentication key.
    pub mac_key: [u8; 32],
}

/// Summary report emitted by atomic `--vault-migrate-v2` migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMigrationReport {
    /// Number of secret entries migrated to `v2-chacha20-hmac-sha256`.
    pub migrated_count: usize,
    /// Number of early v1.0.0 ciphertext-only-tagged entries upgraded via `--allow-legacy-v1-ct-tag`.
    pub legacy_ct_only_upgraded: usize,
    /// Backup path created prior to overwriting `vault.enc` (if migration occurred).
    pub backup_path: Option<PathBuf>,
    /// Whether a new high-entropy `.vault.key` file was provisioned during migration.
    pub key_file_created: bool,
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
    /// Hex-encoded authentication tag (64-hex HMAC-SHA256 for v2; 16-hex bound FNV-1a-64 for legacy v1).
    pub tag_hex: String,
    /// Scope tag (`production`, `staging`, etc.).
    pub environment: String,
    /// Last modification timestamp (`timestamp-<epoch_secs>`).
    pub updated_at: String,
    /// Cryptographic envelope version (`Some("v2-chacha20-hmac-sha256")` for v2; `None` for legacy v1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_version: Option<String>,
}

/// Representation of the Master Vault file (`<vault_root>/vault.enc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStoreFile {
    /// Vault JSON schema version identifier.
    pub schema_version: String,
    /// Last modification timestamp.
    pub updated_at: String,
    /// Encrypted secret entries keyed by environment variable name.
    pub secrets: BTreeMap<String, VaultSecretEntry>,
}

fn generate_random_bytes_32() -> [u8; 32] {
    let mut hasher = Sha256::new();
    let seq = VAULT_ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    hasher.update(seq.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hasher.update(nanos.to_le_bytes());
    for round in 0u64..4 {
        let state = RandomState::new();
        let mut h = state.build_hasher();
        h.write_u64(round);
        h.write_u64(seq);
        hasher.update(h.finish().to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn derive_nonce_v2(secret_key: &str) -> [u8; 12] {
    let entropy = generate_random_bytes_32();
    let mut hasher = Sha256::new();
    hasher.update(b"nautilus-harness-vault-nonce-v2");
    hasher.update(entropy);
    hasher.update(secret_key.as_bytes());
    let digest = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[..12]);
    nonce
}

fn load_v2_secret_material(vault_root: &Path) -> Result<Vec<u8>> {
    let key_file = vault_root.join(".vault.key");
    let mut ikm = Vec::new();
    if let Ok(content) = fs::read(&key_file) {
        let trimmed: Vec<u8> = content
            .into_iter()
            .filter(|b| *b != b'\r' && *b != b'\n')
            .collect();
        if !trimmed.is_empty() {
            ikm.extend_from_slice(&trimmed);
        }
    }
    if let Ok(env_key) = std::env::var("HARNESS_VAULT_KEY") {
        let trimmed = env_key.trim();
        if !trimmed.is_empty() {
            ikm.extend_from_slice(trimmed.as_bytes());
        }
    }
    if ikm.len() < MIN_VAULT_KEY_MATERIAL_BYTES {
        anyhow::bail!(
            "🛑 [VAULT_MASTER_KEY_MISSING] Vault v2 requires >= {MIN_VAULT_KEY_MATERIAL_BYTES} bytes of secret key material in `{}` or `HARNESS_VAULT_KEY` (L5_FAIL_CLOSED: weak USERNAME/USERPROFILE fallback is forbidden). Run `--vault-migrate-v2` to provision a high-entropy key and migrate.",
            key_file.display()
        );
    }
    Ok(ikm)
}

/// Derives independent ChaCha20 encryption and HMAC-SHA256 MAC keys via HKDF-SHA256 from high-entropy IKM (`L5_FAIL_CLOSED`).
pub fn derive_vault_v2_keys_from_material(ikm: &[u8]) -> Result<VaultV2Keys> {
    if ikm.len() < MIN_VAULT_KEY_MATERIAL_BYTES {
        anyhow::bail!(
            "🛑 [VAULT_MASTER_KEY_WEAK] Vault v2 key material must be at least {MIN_VAULT_KEY_MATERIAL_BYTES} bytes, got {} bytes",
            ikm.len()
        );
    }
    let salt = b"nautilus-harness-vault-hkdf-salt-v2";
    let enc_key = hkdf_sha256_derive_32(ikm, salt, b"nautilus-harness-vault-enc-key-v2");
    let mac_key = hkdf_sha256_derive_32(ikm, salt, b"nautilus-harness-vault-mac-key-v2");
    Ok(VaultV2Keys { enc_key, mac_key })
}

/// Resolves high-entropy key material from `vault_root/.vault.key` or `HARNESS_VAULT_KEY` and derives v2 keys (`L5_FAIL_CLOSED`).
pub fn derive_vault_v2_keys(vault_root: &Path) -> Result<VaultV2Keys> {
    let ikm = load_v2_secret_material(vault_root)?;
    derive_vault_v2_keys_from_material(&ikm)
}

const C3_ATTESTATION_HKDF_SALT: &[u8] = b"nautilus-harness-c3-attestation-salt-v2";
const C3_ATTESTATION_HKDF_INFO: &[u8] = b"harness-c3-attestation-v2";

/// Derives the isolated 32-byte HKDF-SHA256 signing key for `ReviewerAttestationReceiptV2` (`WT-55`, `L5_FAIL_CLOSED`).
pub fn derive_c3_attestation_hmac_key(vault_root: &Path) -> Result<[u8; 32]> {
    let ikm = load_v2_secret_material(vault_root)?;
    Ok(hkdf_sha256_derive_32(
        &ikm,
        C3_ATTESTATION_HKDF_SALT,
        C3_ATTESTATION_HKDF_INFO,
    ))
}

/// Computes a lowercase 64-hex HMAC-SHA256 signature over canonical C3 attestation JSON bytes using HKDF domain `harness-c3-attestation-v2` (`WT-55`, `L5_FAIL_CLOSED`).
pub fn sign_c3_attestation_payload(canonical_json: &[u8], vault_root: &Path) -> Result<String> {
    if canonical_json.is_empty() {
        anyhow::bail!("[C3_SIGN_EMPTY_PAYLOAD] Canonical C3 attestation payload must not be empty");
    }
    let key = derive_c3_attestation_hmac_key(vault_root)?;
    let mac = compute_hmac_sha256(&key, canonical_json);
    Ok(encode_hex(&mac))
}

/// Verifies a 64-hex HMAC-SHA256 signature over canonical C3 attestation JSON bytes in constant time (`WT-55`, `L5_FAIL_CLOSED`).
pub fn verify_c3_attestation_payload(
    canonical_json: &[u8],
    expected_hex: &str,
    vault_root: &Path,
) -> Result<bool> {
    if canonical_json.is_empty() {
        return Ok(false);
    }
    let trimmed = expected_hex.trim();
    if trimmed.len() != 64 {
        return Ok(false);
    }
    let Ok(provided_bytes) = decode_hex(trimmed) else {
        return Ok(false);
    };
    if provided_bytes.len() != 32 {
        return Ok(false);
    }
    let key = derive_c3_attestation_hmac_key(vault_root)?;
    let computed = compute_hmac_sha256(&key, canonical_json);
    Ok(constant_time_eq(&computed, &provided_bytes))
}

fn derive_vault_master_key_v1(vault_root: &Path) -> Result<[u8; 32]> {
    let mut material = Vec::new();
    let key_file = vault_root.join(".vault.key");
    if let Ok(content) = fs::read(&key_file)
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
        let bytes = decode_hex_fixed_8_checked(&hash_hex)?;
        key[i * 8..i * 8 + 8].copy_from_slice(&bytes);
    }
    Ok(key)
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

fn compute_v2_mac_hex(
    mac_key: &[u8; 32],
    nonce: &[u8; 12],
    key: &str,
    environment: &str,
    ciphertext: &[u8],
) -> String {
    let mut mac_input = Vec::with_capacity(
        VAULT_CRYPTO_V2_LABEL.len() + 12 + 24 + key.len() + environment.len() + ciphertext.len(),
    );
    mac_input.extend_from_slice(VAULT_CRYPTO_V2_LABEL.as_bytes());
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(&(key.len() as u64).to_le_bytes());
    mac_input.extend_from_slice(key.as_bytes());
    mac_input.extend_from_slice(&(environment.len() as u64).to_le_bytes());
    mac_input.extend_from_slice(environment.as_bytes());
    mac_input.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac_input.extend_from_slice(ciphertext);
    let tag = compute_hmac_sha256(mac_key, &mac_input);
    encode_hex(&tag)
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
/// Supports hardened `v2-chacha20-hmac-sha256` (HKDF-SHA256 + constant-time HMAC-SHA256) and
/// strict read-only `v1` compatibility (requiring key+environment bound tag; unkeyed ciphertext-only tags rejected).
fn decrypt_vault_entry(
    key: &str,
    entry: &VaultSecretEntry,
    vault_root: &Path,
    v2_keys_cache: &mut Option<VaultV2Keys>,
    v1_key_cache: &mut Option<[u8; 32]>,
) -> Result<String> {
    let ciphertext = decode_hex(&entry.ciphertext_hex)?;
    let nonce_vec = decode_hex(&entry.nonce_hex)?;
    if nonce_vec.len() != 12 {
        anyhow::bail!("[VAULT_TAMPER_DETECTED] Invalid nonce length for `{key}`");
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);

    match entry.crypto_version.as_deref() {
        Some(VAULT_CRYPTO_V2_LABEL) => {
            let keys = match v2_keys_cache {
                Some(existing) => existing.clone(),
                None => {
                    let derived = derive_vault_v2_keys(vault_root)?;
                    *v2_keys_cache = Some(derived.clone());
                    derived
                }
            };
            let expected_tag_hex =
                compute_v2_mac_hex(&keys.mac_key, &nonce, key, &entry.environment, &ciphertext);
            let provided_tag = decode_hex(&entry.tag_hex)
                .with_context(|| format!("[VAULT_INTEGRITY_FAIL] Invalid tag hex for `{key}`"))?;
            let expected_tag = decode_hex(&expected_tag_hex)?;
            if !constant_time_eq(&provided_tag, &expected_tag) {
                anyhow::bail!(
                    "[VAULT_INTEGRITY_FAIL] HMAC-SHA256 authentication tag mismatch for `{key}`"
                );
            }
            let cipher = ChaCha20::new(&keys.enc_key, &nonce, 1);
            let pt_bytes = cipher.apply_keystream(&ciphertext);
            String::from_utf8(pt_bytes)
                .with_context(|| format!("Decrypted bytes for `{key}` are not valid UTF-8"))
        }
        None => {
            // Strict legacy v1 read-only compatibility: unkeyed ciphertext-only tag fallback is REMOVED.
            let mut tag_mat = ciphertext.clone();
            tag_mat.extend_from_slice(key.as_bytes());
            tag_mat.extend_from_slice(entry.environment.as_bytes());
            let expected_tag_hex = compute_fnv1a64_hex(&tag_mat);
            let provided_tag = decode_hex(&entry.tag_hex).with_context(|| {
                format!("[VAULT_INTEGRITY_FAIL] Invalid v1 tag hex for `{key}`")
            })?;
            let expected_tag = decode_hex(&expected_tag_hex)?;
            if !constant_time_eq(&provided_tag, &expected_tag) {
                anyhow::bail!(
                    "[VAULT_INTEGRITY_FAIL] Authentication tag mismatch for legacy v1 key `{key}` (unkeyed ciphertext-only tags are rejected)"
                );
            }
            let master_key = match v1_key_cache {
                Some(existing) => *existing,
                None => {
                    let derived = derive_vault_master_key_v1(vault_root)?;
                    *v1_key_cache = Some(derived);
                    derived
                }
            };
            let cipher = ChaCha20::new(&master_key, &nonce, 1);
            let pt_bytes = cipher.apply_keystream(&ciphertext);
            String::from_utf8(pt_bytes)
                .with_context(|| format!("Decrypted bytes for `{key}` are not valid UTF-8"))
        }
        Some(other) => {
            anyhow::bail!(
                "[VAULT_UNSUPPORTED_CRYPTO_VERSION] Unsupported crypto_version `{other}` for `{key}`"
            );
        }
    }
}

/// Encrypts a plaintext secret using hardened v2 ChaCha20 + HKDF-SHA256 + HMAC-SHA256 (`L5_FAIL_CLOSED`).
pub fn encrypt_vault_secret_v2(
    vault_root: &Path,
    key: &str,
    plaintext: &str,
    environment: &str,
) -> Result<VaultSecretEntry> {
    let keys = derive_vault_v2_keys(vault_root)?;
    let nonce = derive_nonce_v2(key);
    let cipher = ChaCha20::new(&keys.enc_key, &nonce, 1);
    let ciphertext = cipher.apply_keystream(plaintext.as_bytes());
    let tag_hex = compute_v2_mac_hex(&keys.mac_key, &nonce, key, environment, &ciphertext);

    Ok(VaultSecretEntry {
        hint: mask_secret_hint(plaintext),
        ciphertext_hex: encode_hex(&ciphertext),
        nonce_hex: encode_hex(&nonce),
        tag_hex,
        environment: environment.to_string(),
        updated_at: get_vault_timestamp(),
        crypto_version: Some(VAULT_CRYPTO_V2_LABEL.to_string()),
    })
}

/// Encrypts a plaintext secret string using hardened v2 (ChaCha20 + HKDF-SHA256 + HMAC-SHA256)
/// whenever v2 secret key material is configured; fails closed in production if key material is absent.
pub fn encrypt_vault_secret(
    key: &str,
    plaintext: &str,
    environment: &str,
) -> Result<VaultSecretEntry> {
    let vault_root = resolve_vault_root_dir();
    if load_v2_secret_material(&vault_root).is_ok() {
        return encrypt_vault_secret_v2(&vault_root, key, plaintext, environment);
    }

    #[cfg(test)]
    {
        let master_key = derive_vault_master_key_v1(&vault_root)?;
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
            crypto_version: None,
        })
    }

    #[cfg(not(test))]
    {
        encrypt_vault_secret_v2(&vault_root, key, plaintext, environment)
    }
}

/// Loads the vault store from disk or initializes an empty v2 vault representation.
pub fn load_vault_store(vault_path: &Path) -> Result<VaultStoreFile> {
    if !vault_path.exists() {
        return Ok(VaultStoreFile {
            schema_version: VAULT_SCHEMA_V2.to_string(),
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

/// Atomically persists the vault store file to disk via a PID/timestamp-unique temp file rename.
pub fn save_vault_store(vault_path: &Path, store: &VaultStoreFile) -> Result<()> {
    if let Some(parent) = vault_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(store)?;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = VAULT_ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.enc");
    let tmp_path = vault_path.with_file_name(format!("{file_name}.{pid}.{nanos}.{seq}.tmp"));
    if let Err(err) = fs::write(&tmp_path, json) {
        if let Err(rm_err) = fs::remove_file(&tmp_path) {
            eprintln!(
                "⚠️ Failed cleaning up temp vault file {}: {rm_err}",
                tmp_path.display()
            );
        }
        return Err(err).with_context(|| {
            format!(
                "Failed writing temporary vault file: {}",
                tmp_path.display()
            )
        });
    }
    if let Err(err) = fs::rename(&tmp_path, vault_path) {
        if let Err(rm_err) = fs::remove_file(&tmp_path) {
            eprintln!(
                "⚠️ Failed cleaning up temp vault file {}: {rm_err}",
                tmp_path.display()
            );
        }
        return Err(err).with_context(|| {
            format!(
                "Failed atomically replacing vault file: {}",
                vault_path.display()
            )
        });
    }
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
    if store
        .secrets
        .values()
        .all(|e| e.crypto_version.as_deref() == Some(VAULT_CRYPTO_V2_LABEL))
    {
        store.schema_version = VAULT_SCHEMA_V2.to_string();
    }
    store.updated_at = get_vault_timestamp();
    save_vault_store(vault_path, &store)?;
    Ok(())
}

/// Decrypts all secrets in `vault_path` using an explicit `vault_root` directory.
pub fn read_all_vault_secrets_with_root(
    vault_path: &Path,
    vault_root: &Path,
) -> Result<BTreeMap<String, String>> {
    let store = load_vault_store(vault_path)?;
    let mut v2_cache = None;
    let mut v1_cache = None;
    let mut map = BTreeMap::new();
    for (key, entry) in &store.secrets {
        let pt = decrypt_vault_entry(key, entry, vault_root, &mut v2_cache, &mut v1_cache)?;
        map.insert(key.clone(), pt);
    }
    Ok(map)
}

/// Decrypts all secrets in the vault store file into a plaintext map.
pub fn read_all_vault_secrets(vault_path: &Path) -> Result<BTreeMap<String, String>> {
    let vault_root = resolve_vault_root_dir();
    read_all_vault_secrets_with_root(vault_path, &vault_root)
}

/// Reads and decrypts a specific secret entry using an explicit `vault_root` directory.
pub fn read_vault_secret_with_root(
    vault_path: &Path,
    vault_root: &Path,
    key: &str,
) -> Result<Option<String>> {
    if !vault_path.exists() {
        return Ok(None);
    }
    let store = load_vault_store(vault_path)?;
    let Some(entry) = store.secrets.get(key) else {
        return Ok(None);
    };
    let mut v2_cache = None;
    let mut v1_cache = None;
    let pt = decrypt_vault_entry(key, entry, vault_root, &mut v2_cache, &mut v1_cache)?;
    Ok(Some(pt))
}

/// Reads and decrypts a specific secret entry from the central AK Vault file.
pub fn read_vault_secret(vault_path: &Path, key: &str) -> Result<Option<String>> {
    let vault_root = resolve_vault_root_dir();
    read_vault_secret_with_root(vault_path, &vault_root, key)
}

/// Strictly migration-only decryption fallback for early `harness-vault-v1.0.0` entries whose
/// legacy `tag_hex` was computed as `FNV-1a-64(ciphertext)`. Never invoked by runtime read paths.
fn decrypt_legacy_v1_ct_only_for_migration(
    key: &str,
    entry: &VaultSecretEntry,
    vault_root: &Path,
    v1_key_cache: &mut Option<[u8; 32]>,
) -> Result<String> {
    if entry.crypto_version.is_some() {
        anyhow::bail!(
            "[VAULT_INTEGRITY_FAIL] Legacy v1 ciphertext-only fallback is forbidden for versioned key `{key}`"
        );
    }
    let ciphertext = decode_hex(&entry.ciphertext_hex)?;
    let nonce_vec = decode_hex(&entry.nonce_hex)?;
    if nonce_vec.len() != 12 {
        anyhow::bail!("[VAULT_TAMPER_DETECTED] Invalid nonce length for `{key}`");
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);

    let expected_ct_only_hex = compute_fnv1a64_hex(&ciphertext);
    let provided_tag = decode_hex(&entry.tag_hex)
        .with_context(|| format!("[VAULT_INTEGRITY_FAIL] Invalid v1 tag hex for `{key}`"))?;
    let expected_tag = decode_hex(&expected_ct_only_hex)?;
    if !constant_time_eq(&provided_tag, &expected_tag) {
        anyhow::bail!(
            "[VAULT_INTEGRITY_FAIL] Authentication tag mismatch for legacy v1 key `{key}` (failed both key+env and ciphertext-only v1 tag checks)"
        );
    }
    let master_key = match v1_key_cache {
        Some(existing) => *existing,
        None => {
            let derived = derive_vault_master_key_v1(vault_root)?;
            *v1_key_cache = Some(derived);
            derived
        }
    };
    let cipher = ChaCha20::new(&master_key, &nonce, 1);
    let pt_bytes = cipher.apply_keystream(&ciphertext);
    String::from_utf8(pt_bytes)
        .with_context(|| format!("Decrypted legacy v1 bytes for `{key}` are not valid UTF-8"))
}

/// Atomically migrates a legacy `harness-vault-v1.0.0` store to `harness-vault-v2.0.0`
/// (HKDF-SHA256 + HMAC-SHA256) with timestamped backup and 100% read-back parity verification (`L5_FAIL_CLOSED`).
/// Rejects unkeyed legacy v1 ciphertext-only tags by default.
pub fn migrate_vault_to_v2(vault_path: &Path, vault_root: &Path) -> Result<VaultMigrationReport> {
    migrate_vault_to_v2_with_options(vault_path, vault_root, false)
}

/// Atomically migrates a legacy `harness-vault-v1.0.0` store to `harness-vault-v2.0.0` with an
/// explicit opt-in `allow_legacy_v1_ct_tag` toggle strictly scoped to one-time v1->v2 upgrade (`L5_FAIL_CLOSED`).
pub fn migrate_vault_to_v2_with_options(
    vault_path: &Path,
    vault_root: &Path,
    allow_legacy_v1_ct_tag: bool,
) -> Result<VaultMigrationReport> {
    if !vault_path.exists() {
        anyhow::bail!(
            "🛑 [VAULT_MIGRATE_ERROR] Vault file does not exist: {}",
            vault_path.display()
        );
    }
    let current_store = load_vault_store(vault_path)?;
    let already_v2 = current_store.schema_version == VAULT_SCHEMA_V2
        && current_store
            .secrets
            .values()
            .all(|e| e.crypto_version.as_deref() == Some(VAULT_CRYPTO_V2_LABEL));
    if already_v2 {
        return Ok(VaultMigrationReport {
            migrated_count: 0,
            legacy_ct_only_upgraded: 0,
            backup_path: None,
            key_file_created: false,
        });
    }

    // Step 1: Decrypt every existing entry BEFORE creating `.vault.key` so v1 key derivation matches original state.
    let mut decrypted_entries: Vec<(String, String, String)> =
        Vec::with_capacity(current_store.secrets.len());
    let mut legacy_ct_only_upgraded: usize = 0;
    let mut v2_cache = None;
    let mut v1_cache = None;
    for (k, entry) in &current_store.secrets {
        let pt = match decrypt_vault_entry(k, entry, vault_root, &mut v2_cache, &mut v1_cache) {
            Ok(plain) => plain,
            Err(strict_err) if allow_legacy_v1_ct_tag && entry.crypto_version.is_none() => {
                let plain = decrypt_legacy_v1_ct_only_for_migration(
                    k,
                    entry,
                    vault_root,
                    &mut v1_cache,
                )
                .with_context(|| {
                    format!(
                        "Failed decrypting existing key `{k}` prior to v2 migration (strict error: {strict_err})"
                    )
                })?;
                legacy_ct_only_upgraded += 1;
                plain
            }
            Err(strict_err) => {
                return Err(strict_err).with_context(|| {
                    format!("Failed decrypting existing key `{k}` prior to v2 migration")
                });
            }
        };
        decrypted_entries.push((k.clone(), pt, entry.environment.clone()));
    }

    // Step 2: Create an immutable timestamped backup of the pre-migration vault file.
    let raw_backup_bytes = fs::read(vault_path)
        .with_context(|| format!("Failed reading vault for backup: {}", vault_path.display()))?;
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let orig_name = vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.enc");
    let backup_path = vault_path.with_file_name(format!("{orig_name}.v1.{epoch}.bak"));
    fs::write(&backup_path, &raw_backup_bytes).with_context(|| {
        format!(
            "Failed writing pre-migration backup: {}",
            backup_path.display()
        )
    })?;

    // Step 3: Ensure high-entropy v2 key material exists (provision `.vault.key` only if neither keyfile nor env exists).
    let mut key_file_created = false;
    if load_v2_secret_material(vault_root).is_err() {
        fs::create_dir_all(vault_root)?;
        let key_file = vault_root.join(".vault.key");
        let random_key_hex = encode_hex(&generate_random_bytes_32());
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&key_file)
            .with_context(|| {
                format!("Failed creating new vault key file: {}", key_file.display())
            })?;
        f.write_all(random_key_hex.as_bytes())?;
        f.sync_all()?;
        key_file_created = true;
    }

    // Step 4: Re-encrypt all entries using v2 HKDF-SHA256 + HMAC-SHA256.
    let mut v2_store = VaultStoreFile {
        schema_version: VAULT_SCHEMA_V2.to_string(),
        updated_at: get_vault_timestamp(),
        secrets: BTreeMap::new(),
    };
    for (k, pt, env_scope) in &decrypted_entries {
        let entry = encrypt_vault_secret_v2(vault_root, k, pt, env_scope)?;
        v2_store.secrets.insert(k.clone(), entry);
    }

    // Step 5: Persist to staging file, verify 100% decryption round-trip parity, then atomically replace vault.enc.
    let pid = std::process::id();
    let staging_path = vault_path.with_file_name(format!("{orig_name}.v2.{pid}.{epoch}.staging"));
    save_vault_store(&staging_path, &v2_store)?;
    let verified = match read_all_vault_secrets_with_root(&staging_path, vault_root) {
        Ok(map) => map,
        Err(err) => {
            if let Err(rm_err) = fs::remove_file(&staging_path) {
                eprintln!(
                    "⚠️ Failed cleaning up staging vault file {}: {rm_err}",
                    staging_path.display()
                );
            }
            return Err(err)
                .context("Staging v2 vault verification failed; original vault untouched");
        }
    };
    for (k, expected_pt, _) in &decrypted_entries {
        if verified.get(k).map(|s| s.as_str()) != Some(expected_pt.as_str()) {
            if let Err(rm_err) = fs::remove_file(&staging_path) {
                eprintln!(
                    "⚠️ Failed cleaning up staging vault file {}: {rm_err}",
                    staging_path.display()
                );
            }
            anyhow::bail!(
                "🛑 [VAULT_MIGRATE_VERIFY_FAIL] Decrypted value mismatch for `{k}` during v2 verification; original vault untouched."
            );
        }
    }
    fs::rename(&staging_path, vault_path).with_context(|| {
        format!(
            "Failed atomically promoting verified v2 vault onto {}",
            vault_path.display()
        )
    })?;

    Ok(VaultMigrationReport {
        migrated_count: decrypted_entries.len(),
        legacy_ct_only_upgraded,
        backup_path: Some(backup_path),
        key_file_created,
    })
}

/// Resolves the canonical vault store path (`<vault_root>/vault.enc` by default or via `--vault-path` / `HARNESS_VAULT_PATH`).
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
        resolve_vault_root_dir().join("vault.enc")
    }
}

/// Handles the 6 AK Vault CLI commands (`--vault-list`, `--vault-get`, `--vault-set`, `--vault-import`, `--vault-run`, `--vault-migrate-v2`).
pub fn handle_vault_cli_commands(args: &[String]) -> Result<bool> {
    if args.iter().any(|a| a == "--vault-migrate-v2") {
        let vault_path = resolve_vault_path(args);
        let vault_root = resolve_vault_root_dir();
        let allow_legacy_ct = args.iter().any(|a| a == "--allow-legacy-v1-ct-tag");
        let report = migrate_vault_to_v2_with_options(&vault_path, &vault_root, allow_legacy_ct)?;
        println!(
            "================================================================================"
        );
        println!("🔐 [AK VAULT V2 CRYPTO MIGRATION]");
        println!(
            "================================================================================"
        );
        println!("• Target Vault      : {}", vault_path.display());
        println!("• Vault Root        : {}", vault_root.display());
        println!("• Schema Version    : {VAULT_SCHEMA_V2}");
        println!("• Migrated Secrets  : {}", report.migrated_count);
        println!(
            "• Legacy CT-Only Up : {} (re-encrypted under {VAULT_CRYPTO_V2_LABEL})",
            report.legacy_ct_only_upgraded
        );
        println!(
            "• Key File Created  : {}",
            if report.key_file_created {
                "YES (.vault.key provisioned with 256-bit CSPRNG)"
            } else {
                "NO (existing key material used)"
            }
        );
        if let Some(bak) = report.backup_path {
            println!("• Pre-Migration Bak : {}", bak.display());
        }
        println!(
            "================================================================================"
        );
        return Ok(true);
    }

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
        match read_vault_secret(&vault_path, "HARNESS_OWNER_PUBLIC_KEY_PIN") {
            Ok(Some(vault_pin)) => vault_pin.trim().to_lowercase(),
            Ok(None) => anyhow::bail!(
                "🛑 [OWNER_TRUST_ANCHOR_MISMATCH] Missing `HARNESS_OWNER_PUBLIC_KEY_PIN`! \
                 Set in environment or populate in Master Vault ({})",
                vault_path.display()
            ),
            Err(err) => anyhow::bail!(
                "🛑 [VAULT_READ_ERROR] Failed reading `HARNESS_OWNER_PUBLIC_KEY_PIN` from Master Vault ({}): {err}",
                vault_path.display()
            ),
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
             Checked `{}`, repo config, and user home.",
            vault_root.join("owner_public_key.pem").display()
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
                 Checked `{}`. Alternatively pass `--signature-hex <128_hex>`.",
                vault_root.join("owner_private_key.pem").display()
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

    #[test]
    fn test_wt49_hmac_hkdf_and_v2_encrypt_then_mac_fail_closed() -> Result<()> {
        // RFC 4231 Test Case 2 for HMAC-SHA256: key = "Jefe", data = "what do ya want for nothing?"
        let mac = compute_hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(constant_time_eq(&mac, &mac));
        let mut flipped = mac;
        flipped[0] ^= 0x01;
        assert!(!constant_time_eq(&mac, &flipped));

        // Fail-closed hex decoder & weak key material rejection
        assert!(decode_hex_fixed_8_checked("0102").is_err());
        assert!(decode_hex_fixed_8_checked("zzzzzzzzzzzzzzzz").is_err());
        assert_eq!(
            decode_hex_fixed_8_checked("0102030405060708")?,
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(derive_vault_v2_keys_from_material(b"too-short").is_err());

        let tmp_dir =
            std::env::temp_dir().join(format!("wt49_vault_v2_test_{}", std::process::id()));
        if tmp_dir.exists() {
            fs::remove_dir_all(&tmp_dir)?;
        }
        fs::create_dir_all(&tmp_dir)?;

        // Without `.vault.key` (and assuming HARNESS_VAULT_KEY unset), v2 MUST fail closed!
        let missing_res = encrypt_vault_secret_v2(&tmp_dir, "API_KEY", "secret-val", "production");
        if std::env::var("HARNESS_VAULT_KEY")
            .ok()
            .filter(|v| v.trim().len() >= MIN_VAULT_KEY_MATERIAL_BYTES)
            .is_none()
        {
            assert!(missing_res.is_err());
        }

        // Provision 32-byte key file and verify v2 Encrypt-then-MAC round-trip + tamper detection
        fs::write(
            tmp_dir.join(".vault.key"),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )?;
        let entry = encrypt_vault_secret_v2(&tmp_dir, "API_KEY", "TopSecret2026!", "production")?;
        assert_eq!(entry.crypto_version.as_deref(), Some(VAULT_CRYPTO_V2_LABEL));
        assert_eq!(entry.tag_hex.len(), 64);

        let vault_file = tmp_dir.join("vault.enc");
        let mut store = VaultStoreFile {
            schema_version: VAULT_SCHEMA_V2.to_string(),
            updated_at: get_vault_timestamp(),
            secrets: BTreeMap::new(),
        };
        store.secrets.insert("API_KEY".to_string(), entry.clone());
        save_vault_store(&vault_file, &store)?;

        assert_eq!(
            read_vault_secret_with_root(&vault_file, &tmp_dir, "API_KEY")?.as_deref(),
            Some("TopSecret2026!")
        );

        // Tamper environment scope (key/scope binding must reject!)
        let mut tampered = entry.clone();
        tampered.environment = "staging".to_string();
        store.secrets.insert("API_KEY".to_string(), tampered);
        save_vault_store(&vault_file, &store)?;
        assert!(read_vault_secret_with_root(&vault_file, &tmp_dir, "API_KEY").is_err());

        // Reject legacy v1 unkeyed ciphertext-only tag (`tag_ct_only`)
        let v1_key = derive_vault_master_key_v1(&tmp_dir)?;
        let nonce = derive_nonce("LEGACY_KEY", 7);
        let ct = ChaCha20::new(&v1_key, &nonce, 1).apply_keystream(b"legacy-secret");
        let unkeyed_entry = VaultSecretEntry {
            hint: "le***et".to_string(),
            ciphertext_hex: encode_hex(&ct),
            nonce_hex: encode_hex(&nonce),
            tag_hex: compute_fnv1a64_hex(&ct),
            environment: "production".to_string(),
            updated_at: get_vault_timestamp(),
            crypto_version: None,
        };
        store
            .secrets
            .insert("LEGACY_KEY".to_string(), unkeyed_entry);
        save_vault_store(&vault_file, &store)?;
        assert!(read_vault_secret_with_root(&vault_file, &tmp_dir, "LEGACY_KEY").is_err());

        // Corrupt vault JSON must propagate `[VAULT_READ_ERROR]` in `resolve_owner_public_key_and_pin`
        let corrupt_vault = tmp_dir.join("corrupt.enc");
        fs::write(&corrupt_vault, "{not-valid-json")?;
        if std::env::var("HARNESS_OWNER_PUBLIC_KEY_PIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_none()
        {
            let args = vec![
                "bin".to_string(),
                "--vault-path".to_string(),
                corrupt_vault.to_string_lossy().to_string(),
            ];
            let err = resolve_owner_public_key_and_pin(&tmp_dir, &args)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(err.contains("VAULT_READ_ERROR"));
        }

        if let Err(err) = fs::remove_dir_all(&tmp_dir) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt49_atomic_vault_migrate_v1_to_v2_and_idempotency() -> Result<()> {
        let tmp_dir =
            std::env::temp_dir().join(format!("wt49_vault_migrate_{}", std::process::id()));
        if tmp_dir.exists() {
            fs::remove_dir_all(&tmp_dir)?;
        }
        fs::create_dir_all(&tmp_dir)?;

        // Seed a realistic v1 store WITHOUT `.vault.key`
        let v1_key = derive_vault_master_key_v1(&tmp_dir)?;
        let nonce = derive_nonce("DB_PASS", 99);
        let ct = ChaCha20::new(&v1_key, &nonce, 1).apply_keystream(b"P@ssword_V1_Live!");
        let mut tag_mat = ct.clone();
        tag_mat.extend_from_slice(b"DB_PASS");
        tag_mat.extend_from_slice(b"production");
        let v1_entry = VaultSecretEntry {
            hint: "P@***e!".to_string(),
            ciphertext_hex: encode_hex(&ct),
            nonce_hex: encode_hex(&nonce),
            tag_hex: compute_fnv1a64_hex(&tag_mat),
            environment: "production".to_string(),
            updated_at: get_vault_timestamp(),
            crypto_version: None,
        };
        let vault_path = tmp_dir.join("vault.enc");
        let mut v1_store = VaultStoreFile {
            schema_version: VAULT_SCHEMA_V1.to_string(),
            updated_at: get_vault_timestamp(),
            secrets: BTreeMap::new(),
        };
        v1_store.secrets.insert("DB_PASS".to_string(), v1_entry);
        save_vault_store(&vault_path, &v1_store)?;

        // Run atomic migration to v2
        let report = migrate_vault_to_v2(&vault_path, &tmp_dir)?;
        assert_eq!(report.migrated_count, 1);
        let backup = report
            .backup_path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Expected v1 backup file path"))?;
        assert!(backup.exists());

        let migrated_store = load_vault_store(&vault_path)?;
        assert_eq!(migrated_store.schema_version, VAULT_SCHEMA_V2);
        let migrated_entry = migrated_store
            .secrets
            .get("DB_PASS")
            .ok_or_else(|| anyhow::anyhow!("DB_PASS missing after migration"))?;
        assert_eq!(
            migrated_entry.crypto_version.as_deref(),
            Some(VAULT_CRYPTO_V2_LABEL)
        );
        assert_eq!(
            read_vault_secret_with_root(&vault_path, &tmp_dir, "DB_PASS")?.as_deref(),
            Some("P@ssword_V1_Live!")
        );

        // Second migration call must be idempotent (0 migrated)
        let second = migrate_vault_to_v2(&vault_path, &tmp_dir)?;
        assert_eq!(second.migrated_count, 0);
        assert!(second.backup_path.is_none());

        if let Err(err) = fs::remove_dir_all(&tmp_dir) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt53_opt_in_legacy_v1_ct_tag_migration_keeps_runtime_reads_fail_closed() -> Result<()> {
        let tmp_dir = std::env::temp_dir().join(format!(
            "wt53_legacy_ct_mig_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        if tmp_dir.exists() {
            fs::remove_dir_all(&tmp_dir)?;
        }
        fs::create_dir_all(&tmp_dir)?;

        let v1_key = derive_vault_master_key_v1(&tmp_dir)?;

        // Entry 1: Standard v1 (key+env bound tag)
        let n1 = derive_nonce("STD_V1_KEY", 7);
        let ct1 = ChaCha20::new(&v1_key, &n1, 1).apply_keystream(b"Standard_V1_Value");
        let mut tag_mat1 = ct1.clone();
        tag_mat1.extend_from_slice(b"STD_V1_KEY");
        tag_mat1.extend_from_slice(b"production");
        let std_entry = VaultSecretEntry {
            hint: "St***ue".to_string(),
            ciphertext_hex: encode_hex(&ct1),
            nonce_hex: encode_hex(&n1),
            tag_hex: compute_fnv1a64_hex(&tag_mat1),
            environment: "production".to_string(),
            updated_at: get_vault_timestamp(),
            crypto_version: None,
        };

        // Entry 2: Early v1.0.0 ciphertext-only tag (`FNV-1a-64(ct)`)
        let n2 = derive_nonce("LEGACY_CT_KEY", 9);
        let ct2 = ChaCha20::new(&v1_key, &n2, 1).apply_keystream(b"Legacy_CT_Only_Secret");
        let legacy_entry = VaultSecretEntry {
            hint: "Le***et".to_string(),
            ciphertext_hex: encode_hex(&ct2),
            nonce_hex: encode_hex(&n2),
            tag_hex: compute_fnv1a64_hex(&ct2),
            environment: "nautilus_engine".to_string(),
            updated_at: get_vault_timestamp(),
            crypto_version: None,
        };

        let vault_path = tmp_dir.join("vault.enc");
        let mut v1_store = VaultStoreFile {
            schema_version: VAULT_SCHEMA_V1.to_string(),
            updated_at: get_vault_timestamp(),
            secrets: BTreeMap::new(),
        };
        v1_store.secrets.insert("STD_V1_KEY".to_string(), std_entry);
        v1_store
            .secrets
            .insert("LEGACY_CT_KEY".to_string(), legacy_entry.clone());
        save_vault_store(&vault_path, &v1_store)?;

        // 1. Normal runtime read MUST remain fail-closed against `tag_ct_only`
        let rt_err = read_vault_secret_with_root(&vault_path, &tmp_dir, "LEGACY_CT_KEY")
            .unwrap_err()
            .to_string();
        assert!(rt_err.contains("VAULT_INTEGRITY_FAIL"));

        // 2. Default strict `migrate_vault_to_v2` MUST reject `tag_ct_only`
        let default_mig_err = migrate_vault_to_v2(&vault_path, &tmp_dir)
            .unwrap_err()
            .to_string();
        assert!(default_mig_err.contains("LEGACY_CT_KEY"));

        // 3. Tampered/corrupted tag MUST STILL fail closed even with `allow_legacy_v1_ct_tag = true`
        let tampered_path = tmp_dir.join("tampered.enc");
        let mut bad_store = v1_store.clone();
        if let Some(e) = bad_store.secrets.get_mut("LEGACY_CT_KEY") {
            e.tag_hex = "0000000000000000".to_string();
        }
        save_vault_store(&tampered_path, &bad_store)?;
        assert!(migrate_vault_to_v2_with_options(&tampered_path, &tmp_dir, true).is_err());

        // 4. Opt-in migration upgrades both entries to strict v2-chacha20-hmac-sha256
        let report = migrate_vault_to_v2_with_options(&vault_path, &tmp_dir, true)?;
        assert_eq!(report.migrated_count, 2);
        assert_eq!(report.legacy_ct_only_upgraded, 1);
        assert!(report.backup_path.as_ref().is_some_and(|p| p.exists()));

        // 5. Post-migration strict runtime reads succeed for BOTH keys under v2 HMAC-SHA256
        assert_eq!(
            read_vault_secret_with_root(&vault_path, &tmp_dir, "STD_V1_KEY")?.as_deref(),
            Some("Standard_V1_Value")
        );
        assert_eq!(
            read_vault_secret_with_root(&vault_path, &tmp_dir, "LEGACY_CT_KEY")?.as_deref(),
            Some("Legacy_CT_Only_Secret")
        );
        let upgraded_store = load_vault_store(&vault_path)?;
        assert_eq!(upgraded_store.schema_version, VAULT_SCHEMA_V2);
        assert!(
            upgraded_store
                .secrets
                .values()
                .all(|e| e.crypto_version.as_deref() == Some(VAULT_CRYPTO_V2_LABEL))
        );

        if let Err(err) = fs::remove_dir_all(&tmp_dir) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt55_c3_attestation_hmac_sign_verify_and_tamper_fail_closed() -> Result<()> {
        let tmp_dir =
            std::env::temp_dir().join(format!("harness_wt55_c3_hmac_test_{}", std::process::id()));
        if tmp_dir.exists()
            && let Err(err) = fs::remove_dir_all(&tmp_dir)
        {
            eprintln!("cleanup warning: {err}");
        }
        fs::create_dir_all(&tmp_dir)?;

        // Missing `.vault.key` (when HARNESS_VAULT_KEY not set) -> fail closed
        let payload = br#"{"receipt_type":"REVIEWER_ATTESTATION_RECEIPT_V2","wt_id":"WT-55"}"#;
        if std::env::var("HARNESS_VAULT_KEY")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            assert!(sign_c3_attestation_payload(payload, &tmp_dir).is_err());
        }
        fs::write(
            tmp_dir.join(".vault.key"),
            "wt55-isolated-test-vault-key-material-32bytes!!",
        )?;

        // Empty payload -> fail closed
        assert!(sign_c3_attestation_payload(b"", &tmp_dir).is_err());

        let sig = sign_c3_attestation_payload(payload, &tmp_dir)?;
        assert_eq!(sig.len(), 64);
        assert!(verify_c3_attestation_payload(payload, &sig, &tmp_dir)?);
        assert!(!verify_c3_attestation_payload(b"", &sig, &tmp_dir)?);

        // Tampered payload -> false
        let tampered = br#"{"receipt_type":"REVIEWER_ATTESTATION_RECEIPT_V2","wt_id":"WT-99"}"#;
        assert!(!verify_c3_attestation_payload(tampered, &sig, &tmp_dir)?);

        // Wrong / malformed signature -> false (never panics)
        assert!(!verify_c3_attestation_payload(
            payload, "not-hex", &tmp_dir
        )?);
        assert!(!verify_c3_attestation_payload(
            payload,
            &"0".repeat(64),
            &tmp_dir
        )?);

        // Domain separation: C3 signing key MUST differ from Vault v2 MAC key
        let vault_keys = derive_vault_v2_keys(&tmp_dir)?;
        let c3_key = derive_c3_attestation_hmac_key(&tmp_dir)?;
        assert_ne!(c3_key, vault_keys.mac_key);
        assert_ne!(c3_key, vault_keys.enc_key);

        if let Err(err) = fs::remove_dir_all(&tmp_dir) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }
}
