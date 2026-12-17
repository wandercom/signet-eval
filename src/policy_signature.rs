//! Detached signatures for the system policy and optional user rules.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

use crate::{policy, vault};

pub const PUBKEY_ENV: &str = "SIGNET_POLICY_PUBKEY";
const DOMAIN: &[u8] = b"signet-policy-sig-v2\0";

fn signature_path(path: &Path) -> PathBuf {
    let mut sidecar = path.as_os_str().to_owned();
    sidecar.push(".sig");
    PathBuf::from(sidecar)
}

/// Both sidecars sign the same file pair, each under its own role: a file from one signed bundle can't be combined
/// with a file from another signed with the same key. An absent rules file counts as empty content.
fn message(role: &str, policy: &[u8], rules: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    [
        DOMAIN,
        role.as_bytes(),
        b"\0",
        &Sha256::digest(policy),
        &Sha256::digest(rules),
    ]
    .concat()
}

fn decode_hex<const N: usize>(hex: &[u8]) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let high = (hex[2 * index] as char).to_digit(16)? as u8;
        let low = (hex[2 * index + 1] as char).to_digit(16)? as u8;
        *byte = (high << 4) | low;
    }
    Some(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0xf) as usize] as char);
    }
    hex
}

fn read_hex<const N: usize>(path: &Path, lowercase: bool) -> io::Result<Option<[u8; N]>> {
    let mut raw = Vec::new();
    // Read at most the expected length plus CRLF and one byte to detect excess.
    File::open(path)?
        .take((N * 2 + 3) as u64)
        .read_to_end(&mut raw)?;
    let hex = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(&raw);
    if lowercase && hex.iter().any(u8::is_ascii_uppercase) {
        return Ok(None);
    }
    Ok(decode_hex(hex))
}

fn read_rules(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // A dangling symlink is present but unreadable.
            match fs::symlink_metadata(path) {
                Err(missing) if missing.kind() == io::ErrorKind::NotFound => Ok(None),
                _ => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

fn stage_signature(
    key: &SigningKey,
    path: &Path,
    role: &str,
    pair: (&[u8], &[u8]),
) -> io::Result<(NamedTempFile, PathBuf)> {
    let signature = key.sign(&message(role, pair.0, pair.1));
    let sidecar = signature_path(path);
    let directory = sidecar
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = NamedTempFile::new_in(directory)?;
    writeln!(staged, "{}", encode_hex(&signature.to_bytes()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    Ok((staged, sidecar))
}

fn parse_rule_bytes(bytes: &[u8]) -> Result<Vec<policy::PolicyRule>, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "Rules file is not UTF-8")?;
    policy::parse_rules(text).map_err(|_| "Invalid rules YAML")
}

fn validate_for_signing(system: &[u8], rules: Option<&[u8]>) -> Result<(), &'static str> {
    let system = std::str::from_utf8(system).map_err(|_| "System policy file is not UTF-8")?;
    let config = policy::parse_policy_config(system).map_err(|_| "Invalid system policy YAML")?;
    if policy::validate_system_policy(&config)
        .iter()
        .any(|diagnostic| diagnostic.severity == policy::DiagnosticSeverity::Error)
    {
        return Err("System policy failed validation");
    }
    if let Some(rules) = rules {
        let config = policy::PolicyConfig {
            version: 1,
            default_action: policy::Decision::Allow,
            rules: parse_rule_bytes(rules)?,
        };
        if policy::validate_policy(&config)
            .iter()
            .any(|diagnostic| diagnostic.severity == policy::DiagnosticSeverity::Error)
        {
            return Err("User rules failed validation");
        }
    }
    Ok(())
}

/// The file a path names: an existing file resolved to its final target, a missing one (a sidecar not written yet)
/// through its directory.
fn resolved(path: &Path) -> std::path::PathBuf {
    if let Ok(target) = fs::canonicalize(path) {
        return target;
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    match (fs::canonicalize(parent), path.file_name()) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    }
}

/// Whether two paths name the same file: the same resolved path, or (when both exist) the same filesystem
/// identity, so two hard-linked names for one file count as one.
fn same_file(a: &Path, b: &Path) -> bool {
    if resolved(a) == resolved(b) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (fs::metadata(a), fs::metadata(b)) {
            return a.dev() == b.dev() && a.ino() == b.ino();
        }
    }
    false
}

pub fn sign(key_path: &Path, policy_path: &Path, rules_path: &Path) -> Result<String, String> {
    // Publishing a sidecar over the seed or a YAML file would destroy it, and one file in both roles can't verify
    if same_file(policy_path, rules_path) {
        return Err("Policy and rules paths name the same file".into());
    }
    if same_file(key_path, policy_path) || same_file(key_path, rules_path) {
        return Err("The private key file is also the policy or rules file".into());
    }
    let (policy_sig, rules_sig) = (signature_path(policy_path), signature_path(rules_path));
    // Publishing a sidecar over any input would destroy it
    if [key_path, policy_path, rules_path]
        .iter()
        .any(|input| same_file(input, &policy_sig) || same_file(input, &rules_sig))
    {
        return Err("A signature path is also the private key, policy or rules file".into());
    }
    let seed = read_hex::<32>(key_path, true)
        .map_err(|err| format!("Cannot read Ed25519 private key file: {err}"))?
        .ok_or("Invalid Ed25519 private key file (expected a 64-character lowercase hex seed)")?;
    let key = SigningKey::from_bytes(&seed);
    let policy = fs::read(policy_path).map_err(|err| format!("Cannot read policy file: {err}"))?;
    let rules = read_rules(rules_path).map_err(|err| format!("Cannot read rules file: {err}"))?;
    validate_for_signing(&policy, rules.as_deref())?;
    // An absent rules file is signed as empty, so deleting rules.yaml (and its .sig) can't drop signed rules.
    let pair = (policy.as_slice(), rules.as_deref().unwrap_or_default());
    let system = stage_signature(&key, policy_path, "policy", pair)
        .map_err(|err| format!("Cannot stage policy signature: {err}"))?;
    let user = stage_signature(&key, rules_path, "rules", pair)
        .map_err(|err| format!("Cannot stage rules signature: {err}"))?;

    // Publish complete files. A partial update still has to verify on the reader.
    for (staged, sidecar) in [system, user] {
        staged
            .persist(sidecar)
            .map_err(|err| format!("Cannot publish policy signature: {}", err.error))?;
    }
    Ok(encode_hex(key.verifying_key().as_bytes()))
}

fn verify_file(
    key: &VerifyingKey,
    path: &Path,
    role: &str,
    pair: (&[u8], &[u8]),
) -> Result<(), String> {
    let signature = read_hex::<64>(&signature_path(path), false)
        .map_err(|_| format!("Cannot read {role} signature"))?
        .ok_or_else(|| format!("Malformed {role} signature"))?;
    key.verify_strict(
        &message(role, pair.0, pair.1),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| format!("Invalid {role} signature"))
}

pub struct VerifiedPolicy {
    pub system: String,
    pub rules: Option<Vec<u8>>,
}

impl VerifiedPolicy {
    pub fn verify_hmac(
        &self,
        policy_path: &Path,
        rules_path: &Path,
        session_key: Option<&[u8; 32]>,
    ) -> Result<(), &'static str> {
        let Some(key) = session_key else {
            return match vault::policy_vault_exists() {
                Ok(false) => Ok(()),
                Ok(true) => Err("vault session key unavailable"),
                Err(_) => Err("vault metadata unavailable"),
            };
        };
        if !vault::verify_policy_hmac(key, policy_path, &self.system) {
            return Err("policy HMAC verification failed");
        }
        if let Some(rules) = &self.rules {
            if !vault::verify_policy_hmac(key, rules_path, rules) {
                return Err("rules HMAC verification failed");
            }
        }
        Ok(())
    }

    pub fn parse_rules(&self) -> Result<Option<Vec<policy::PolicyRule>>, &'static str> {
        self.rules.as_deref().map(parse_rule_bytes).transpose()
    }

    pub fn compile(&self) -> Result<policy::CompiledPolicy, &'static str> {
        let system =
            policy::parse_policy_config(&self.system).map_err(|_| "Invalid policy YAML")?;
        let user_rules = match self.parse_rules() {
            Ok(rules) => rules.unwrap_or_default(),
            Err(error) => {
                eprintln!("WARNING: {error}. Using only the verified system policy.");
                Vec::new()
            }
        };
        Ok(policy::compile_merged_policy(system, &user_rules))
    }
}

pub enum VerificationError {
    InvalidPin,
    UnreadablePolicy(&'static str),
    IntegrityFailure(String),
}

impl VerificationError {
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidPin => "Malformed SIGNET_POLICY_PUBKEY",
            Self::UnreadablePolicy(message) => message,
            Self::IntegrityFailure(message) => message,
        }
    }
}

/// An absent pin selects legacy loading. Every other value requires verification.
pub fn verify(
    policy_path: &Path,
    rules_path: &Path,
) -> Option<Result<VerifiedPolicy, VerificationError>> {
    let pin = std::env::var_os(PUBKEY_ENV)?;
    Some((|| {
        let key = pin
            .to_str()
            .and_then(|hex| decode_hex::<32>(hex.as_bytes()))
            .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
            .filter(|key| !key.is_weak())
            .ok_or(VerificationError::InvalidPin)?;
        let system = fs::read(policy_path)
            .map_err(|_| VerificationError::UnreadablePolicy("Cannot read policy file"))?;
        let rules = read_rules(rules_path)
            .map_err(|_| VerificationError::UnreadablePolicy("Cannot read rules file"))?;
        // Each signature covers both files; a missing rules file counts as empty content (see `sign`)
        let pair = (system.as_slice(), rules.as_deref().unwrap_or_default());
        verify_file(&key, policy_path, "policy", pair)
            .map_err(VerificationError::IntegrityFailure)?;
        verify_file(&key, rules_path, "rules", pair)
            .map_err(VerificationError::IntegrityFailure)?;
        let system = String::from_utf8(system)
            .map_err(|_| VerificationError::UnreadablePolicy("Policy file is not UTF-8"))?;
        Ok(VerifiedPolicy { system, rules })
    })())
}

/// Whether a signing key is pinned. When it is, nothing in the sandbox may switch enforcement off: the disable and
/// pause state files are outside signature coverage, so the hook ignores them.
pub fn pinned() -> bool {
    std::env::var_os(PUBKEY_ENV).is_some()
}

pub fn warn(error: &str) {
    eprintln!("WARNING: Policy signature/integrity check failed ({error}). Denying every call.");
}

/// Fails closed: no rules and a deny default, so every call is denied. Built-in rules are left out on purpose: their
/// ASK and ENSURE outcomes would turn a signed DENY into a prompt once a check fails.
pub fn fallback(error: &str) -> policy::CompiledPolicy {
    warn(error);
    policy::CompiledPolicy {
        rules: Vec::new(),
        default_action: policy::Decision::Deny,
        has_inject_rules: false,
    }
}

pub fn load_for_decision(
    policy_path: &Path,
    rules_path: &Path,
    session_key: Option<&[u8; 32]>,
) -> Option<policy::CompiledPolicy> {
    verify(policy_path, rules_path).map(|result| {
        let files = match result {
            Ok(files) => files,
            Err(error) => return fallback(error.message()),
        };
        let key = session_key.copied().or_else(vault::cached_session_key);
        files
            .verify_hmac(policy_path, rules_path, key.as_ref())
            .and_then(|()| files.compile())
            .unwrap_or_else(fallback)
    })
}
