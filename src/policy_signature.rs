//! Detached signatures for the system policy and optional user rules.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

use crate::{policy, vault};

pub const PUBKEY_ENV: &str = "SIGNET_POLICY_PUBKEY";
const DOMAIN: &[u8] = b"signet-policy-sig-v1\0";

fn signature_path(path: &Path) -> PathBuf {
    let mut sidecar = path.as_os_str().to_owned();
    sidecar.push(".sig");
    PathBuf::from(sidecar)
}

fn message(role: &str, contents: &[u8]) -> Vec<u8> {
    [DOMAIN, role.as_bytes(), b"\0", contents].concat()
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
    contents: &[u8],
) -> io::Result<(NamedTempFile, PathBuf)> {
    let signature = key.sign(&message(role, contents));
    let sidecar = signature_path(path);
    let directory = sidecar
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = NamedTempFile::new_in(directory)?;
    writeln!(staged, "{}", encode_hex(&signature.to_bytes()))?;
    Ok((staged, sidecar))
}

pub fn sign(key_path: &Path, policy_path: &Path, rules_path: &Path) -> Result<String, String> {
    let seed = read_hex::<32>(key_path, true)
        .map_err(|err| format!("Cannot read Ed25519 private key file: {err}"))?
        .ok_or("Invalid Ed25519 private key file (expected a 64-character lowercase hex seed)")?;
    let key = SigningKey::from_bytes(&seed);
    let policy = fs::read(policy_path).map_err(|err| format!("Cannot read policy file: {err}"))?;
    let rules = read_rules(rules_path).map_err(|err| format!("Cannot read rules file: {err}"))?;
    let system = stage_signature(&key, policy_path, "policy", &policy)
        .map_err(|err| format!("Cannot stage policy signature: {err}"))?;
    let user = rules
        .as_deref()
        .map(|bytes| stage_signature(&key, rules_path, "rules", bytes))
        .transpose()
        .map_err(|err| format!("Cannot stage rules signature: {err}"))?;

    // Publish complete files. A partial update still has to verify on the reader.
    for (staged, sidecar) in std::iter::once(system).chain(user) {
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
    contents: Vec<u8>,
) -> Result<String, String> {
    let signature = read_hex::<64>(&signature_path(path), false)
        .map_err(|_| format!("Cannot read {role} signature"))?
        .ok_or_else(|| format!("Malformed {role} signature"))?;
    key.verify_strict(
        &message(role, &contents),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| format!("Invalid {role} signature"))?;
    String::from_utf8(contents).map_err(|_| format!("{role} file is not UTF-8"))
}

pub struct VerifiedPolicy {
    pub system: String,
    pub rules: Option<String>,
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

    pub fn compile(&self) -> Result<policy::CompiledPolicy, &'static str> {
        let system =
            policy::parse_policy_config(&self.system).map_err(|_| "Invalid policy YAML")?;
        let mut user_rules = Vec::new();
        if let Some(rules) = &self.rules {
            user_rules = policy::parse_rules(rules).map_err(|_| "Invalid rules YAML")?;
        }
        Ok(policy::compile_merged_policy(system, &user_rules))
    }
}

/// An absent pin selects legacy loading. Every other value requires verification.
pub fn verify(policy_path: &Path, rules_path: &Path) -> Option<Result<VerifiedPolicy, String>> {
    let pin = std::env::var_os(PUBKEY_ENV)?;
    Some((|| {
        let key = pin
            .to_str()
            .and_then(|hex| decode_hex::<32>(hex.as_bytes()))
            .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
            .filter(|key| !key.is_weak())
            .ok_or("Malformed SIGNET_POLICY_PUBKEY")?;
        let system = fs::read(policy_path).map_err(|_| "Cannot read policy file")?;
        let system = verify_file(&key, policy_path, "policy", system)?;
        let rules = read_rules(rules_path).map_err(|_| "Cannot read rules file")?;
        let rules = rules
            .map(|bytes| verify_file(&key, rules_path, "rules", bytes))
            .transpose()?;
        Ok(VerifiedPolicy { system, rules })
    })())
}

pub fn warn(error: &str) {
    eprintln!("WARNING: Policy signature/integrity check failed ({error}). Using safe defaults.");
}

pub fn fallback(error: &str) -> policy::CompiledPolicy {
    warn(error);
    policy::default_policy()
}

pub fn load_for_decision(
    policy_path: &Path,
    rules_path: &Path,
    session_key: Option<&[u8; 32]>,
) -> Option<policy::CompiledPolicy> {
    verify(policy_path, rules_path).map(|result| {
        result
            .and_then(|files| {
                let key = session_key.copied().or_else(vault::cached_session_key);
                files.verify_hmac(policy_path, rules_path, key.as_ref())?;
                Ok(files.compile()?)
            })
            .unwrap_or_else(|error| fallback(&error))
    })
}
