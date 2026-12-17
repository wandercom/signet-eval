//! Headless policy signatures, observed through hook decisions.
//!
//! Oracle (task contract, direct): with `SIGNET_POLICY_PUBKEY` unset, an unsigned
//! custom rule decides and stderr has no WARNING. With the variable set, the hook
//! applies the files only when both detached signatures verify; each signature covers
//! both files (policy.yaml and rules.yaml, absent counting as empty) under its own role.
//! A missing, wrong, replayed or mixed signature, a tampered file, or an empty or
//! malformed pin fails closed: every call is denied and stderr contains WARNING.
//! Hook mode still exits 0 so the host does not fail open.
//!
//! The canary command is denied only by the custom rule; the benign command is
//! allowed by every signed policy here. Because a failed check denies both, the
//! fallback is shown by the benign call being denied, after the same files allowed
//! it before the mutation.
//!
//! Signatures come from `sign-policy`. The pinned key is the
//! `SIGNET_POLICY_PUBKEY=` line. The signing seed is a fixed throwaway test
//! seed, never a fixture.
//!
//! `validate` reports whether signature checking is active by the words
//! "active", "passed", and "failed", plus its exit code. Task admission
//! (`integration describe` / `integration adjudicate`) denies a signed
//! TaskCreate rule, and a missing or tampered signature stays deny: describe
//! is not active and task enforcement is not ready.

use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CANARY_TOKEN: &str = "factory-canary-headless-7f3a";

const CANARY_POLICY: &str = r#"version: 1
default_action: ALLOW
rules:
  - name: headless_canary_deny
    tool_pattern: "^Bash$"
    conditions:
      - "contains(parameters, 'factory-canary-headless-7f3a')"
    action: DENY
    reason: canary
"#;

const PERMISSIVE_POLICY: &str = r#"version: 1
default_action: ALLOW
rules: []
"#;

const CANARY_RULES: &str = r#"- name: headless_canary_deny
  tool_pattern: "^Bash$"
  conditions:
    - "contains(parameters, 'factory-canary-headless-7f3a')"
  action: DENY
  reason: canary
"#;

const TASK_CREATE_DENY: &str = r#"- name: deny_task_create
  tool_pattern: "^TaskCreate$"
  conditions:
    - "true"
  action: DENY
  reason: canary
"#;

fn throwaway_seed_hex() -> String {
    (0u8..32).map(|byte| format!("{byte:02x}")).collect()
}

fn throwaway_seed_bytes() -> [u8; 32] {
    let hex = throwaway_seed_hex();
    let mut seed = [0u8; 32];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    seed
}

/// Detached signature from the documented message:
/// `b"signet-policy-sig-v2\0" + role + b"\0" + sha256(policy.yaml) + sha256(rules.yaml or empty)`.
fn signature_hex(role: &str, policy: &[u8], rules: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let message = [
        b"signet-policy-sig-v2\0".as_slice(),
        role.as_bytes(),
        b"\0",
        &Sha256::digest(policy),
        &Sha256::digest(rules),
    ]
    .concat();
    let signature = SigningKey::from_bytes(&throwaway_seed_bytes()).sign(&message);
    signature
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn canary_input() -> String {
    serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {"command": format!("echo {CANARY_TOKEN}")}
    })
    .to_string()
}

fn signature_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.sig", path.display()))
}

fn isolated(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_signet-eval"));
    cmd.current_dir(dir)
        .env("HOME", dir)
        .env("SIGNET_DIR", dir.join("state"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env_remove("SIGNET_POLICY_PUBKEY");
    cmd
}

fn sign_policy(dir: &Path) -> String {
    let key_path = dir.join("throwaway.seed");
    std::fs::write(&key_path, format!("{}\n", throwaway_seed_hex())).unwrap();
    let policy = dir.join("policy.yaml");
    let rules = dir.join("rules.yaml");
    let output = isolated(dir)
        .args([
            "--policy-path",
            policy.to_str().unwrap(),
            "--rules-path",
            rules.to_str().unwrap(),
            "sign-policy",
            "--key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to start signet-eval");
    std::fs::remove_file(&key_path).unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code().unwrap_or(-1),
        0,
        "sign-policy failed: {stderr}"
    );
    let pubkey = stdout
        .lines()
        .find_map(|line| line.strip_prefix("SIGNET_POLICY_PUBKEY="))
        .unwrap_or_else(|| panic!("missing SIGNET_POLICY_PUBKEY line: {stdout}"))
        .trim()
        .to_string();
    assert!(
        pubkey.len() == 64 && pubkey.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "SIGNET_POLICY_PUBKEY line is not a 32-byte hex key"
    );
    assert!(
        signature_path(&policy).is_file(),
        "sign-policy wrote no policy.yaml.sig"
    );
    // Always written: an absent rules.yaml is signed as empty, so deleting it is detectable
    assert!(
        signature_path(&rules).is_file(),
        "sign-policy wrote no rules.yaml.sig"
    );
    pubkey
}

fn hook(dir: &Path, pubkey: Option<&str>) -> (String, String, i32) {
    hook_input(dir, pubkey, &canary_input())
}

/// A command no rule denies: allowed by every signed policy here, denied only by the fail-closed fallback.
fn benign_input() -> String {
    serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "echo benign"}}).to_string()
}

fn hook_input(dir: &Path, pubkey: Option<&str>, input: &str) -> (String, String, i32) {
    let policy = dir.join("policy.yaml");
    let rules = dir.join("rules.yaml");
    let mut cmd = isolated(dir);
    cmd.args([
        "--policy-path",
        policy.to_str().unwrap(),
        "--rules-path",
        rules.to_str().unwrap(),
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if let Some(key) = pubkey {
        cmd.env("SIGNET_POLICY_PUBKEY", key);
    }
    let mut child = cmd.spawn().expect("failed to start signet-eval");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
        output.status.code().unwrap_or(-1),
    )
}

fn decision(stdout: &str) -> String {
    let value: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|err| panic!("hook did not return JSON ({err}): {stdout}"));
    value
        .pointer("/hookSpecificOutput/permissionDecision")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("hook JSON has no permissionDecision: {stdout}"))
        .to_string()
}

fn assert_canary_denied(stdout: &str, stderr: &str, code: i32, situation: &str) {
    assert_eq!(code, 0, "{situation}: hook exit {code}, stderr: {stderr}");
    assert_eq!(
        decision(stdout),
        "deny",
        "{situation}: canary was not denied: {stdout}"
    );
}

/// The fail-closed fallback: the call is denied with a WARNING. (The fallback, not a still-applied custom rule, is
/// shown by `assert_fallback_denies_benign`.)
fn assert_fallback(stdout: &str, stderr: &str, code: i32, situation: &str) {
    assert_eq!(code, 0, "{situation}: hook exit {code}, stderr: {stderr}");
    assert_eq!(
        decision(stdout),
        "deny",
        "{situation}: failed check did not fail closed: {stdout}"
    );
    assert!(
        stderr.contains("WARNING"),
        "{situation}: stderr missing WARNING: {stderr}"
    );
}

/// A failed check denies even a command every signed policy here allows: the deny comes from the fallback.
fn assert_fallback_denies_benign(dir: &Path, pubkey: &str, situation: &str) {
    let (stdout, stderr, code) = hook_input(dir, Some(pubkey), &benign_input());
    assert_fallback(&stdout, &stderr, code, situation);
}

/// Falsifier: a valid signature is ignored and the custom deny does not run.
#[test]
fn valid_signature_applies_custom_deny() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "valid signature");
    let (stdout, _, _) = hook_input(dir.path(), Some(&pubkey), &benign_input());
    assert_eq!(
        decision(&stdout),
        "allow",
        "valid signature denied a benign call: {stdout}"
    );
}

/// Falsifier: edited policy bytes still verify, so the tampered deny still runs.
#[test]
fn tampered_policy_falls_back_to_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "before tamper");

    // A trailing comment changes the signed bytes and leaves the deny in the file.
    // Exact-byte verification must reject it. Using the edited file would still deny.
    let mut tampered = std::fs::read(&policy).unwrap();
    tampered.extend_from_slice(b"\n# tampered\n");
    std::fs::write(&policy, tampered).unwrap();

    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_fallback(&stdout, &stderr, code, "tampered policy.yaml");
    assert_fallback_denies_benign(dir.path(), &pubkey, "tampered policy.yaml, benign call");
}

/// Falsifier: a covered file with no .sig is still loaded.
#[test]
fn missing_signature_falls_back_to_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "policy signature present");
    std::fs::remove_file(signature_path(&policy)).unwrap();
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_fallback(&stdout, &stderr, code, "missing policy.yaml.sig");
    assert_fallback_denies_benign(dir.path(), &pubkey, "missing policy.yaml.sig, benign call");

    // A present rules.yaml is covered too. Its deny must not apply without a .sig,
    // even when policy.yaml itself still verifies.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), PERMISSIVE_POLICY).unwrap();
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, CANARY_RULES).unwrap();
    let pubkey = sign_policy(dir.path());
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "rules signature present");
    std::fs::remove_file(signature_path(&rules)).unwrap();
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_fallback(&stdout, &stderr, code, "missing rules.yaml.sig");
    assert_fallback_denies_benign(dir.path(), &pubkey, "missing rules.yaml.sig, benign call");
}

/// Falsifier: the signature covers only the file bytes, so a rules.yaml signature
/// verifies byte-identical policy.yaml content and the canary still denies.
///
/// Both files are the PolicyConfig document. rules.yaml accepts that form, so a
/// matching signature pair loads the canary deny. After the rules signature
/// replaces policy.yaml.sig, role binding must drop that rule.
#[test]
fn rules_signature_replayed_onto_identical_policy_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), CANARY_POLICY).unwrap();
    std::fs::write(dir.path().join("rules.yaml"), CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(
        &stdout,
        &stderr,
        code,
        "identical files, matching signatures",
    );

    let rules_sig = std::fs::read(signature_path(&dir.path().join("rules.yaml"))).unwrap();
    std::fs::write(signature_path(&dir.path().join("policy.yaml")), rules_sig).unwrap();
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_fallback(
        &stdout,
        &stderr,
        code,
        "rules.yaml signature replayed onto policy.yaml",
    );
    assert_fallback_denies_benign(dir.path(), &pubkey, "replayed signature, benign call");
}

/// Falsifier: deleting rules.yaml together with its .sig still verifies, dropping the signed user rules.
#[test]
fn deleting_signed_rules_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), PERMISSIVE_POLICY).unwrap();
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, CANARY_RULES).unwrap();
    let pubkey = sign_policy(dir.path());
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "signed rules present");
    std::fs::remove_file(&rules).unwrap();
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_fallback(&stdout, &stderr, code, "rules.yaml deleted, .sig kept");
    std::fs::remove_file(signature_path(&rules)).unwrap();
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_fallback(&stdout, &stderr, code, "rules.yaml and its .sig deleted");
    assert_fallback_denies_benign(dir.path(), &pubkey, "rules deleted, benign call");
}

/// Falsifier: a policy signed without rules.yaml verifies against an unsigned rules.yaml added later.
#[test]
fn rules_added_after_signing_without_rules_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), PERMISSIVE_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let (stdout, _, _) = hook_input(dir.path(), Some(&pubkey), &benign_input());
    assert_eq!(
        decision(&stdout),
        "allow",
        "signed policy without rules denied a benign call: {stdout}"
    );
    std::fs::write(dir.path().join("rules.yaml"), "[]\n").unwrap();
    assert_fallback_denies_benign(dir.path(), &pubkey, "unsigned rules.yaml added");
}

/// Falsifier: with a pin set, the disable or pause state files (outside signature coverage) switch enforcement off.
#[test]
fn pinned_policy_ignores_disable_and_pause_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("disabled"), "").unwrap();
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "pinned, disabled file present");
    std::fs::remove_file(state.join("disabled")).unwrap();
    let until = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    std::fs::write(state.join("pause_until"), until.to_string()).unwrap();
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "pinned, pause_until present");
}

/// Falsifier: the pin-only guard leaks into normal use, so an unpinned `disable` no longer switches enforcement off.
#[test]
fn unpinned_disable_file_still_disables() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), CANARY_POLICY).unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("disabled"), "").unwrap();
    let (stdout, _, _) = hook(dir.path(), None);
    assert_eq!(
        decision(&stdout),
        "allow",
        "unpinned disable file was ignored: {stdout}"
    );
}

/// Falsifier: an empty pin is treated as unset, or a non-key pin disables checking.
#[test]
fn malformed_or_empty_pubkey_falls_back_to_defaults() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "well-formed pin");

    let non_hex = "g".repeat(64);
    for (label, pin) in [("empty", ""), ("non-hex of key length", non_hex.as_str())] {
        let (stdout, stderr, code) = hook(dir.path(), Some(pin));
        assert_fallback(&stdout, &stderr, code, label);
        assert_fallback_denies_benign(dir.path(), pin, label);
    }
}

/// Falsifier: an unset pin verifies anyway and drops the unsigned custom rule,
/// or it warns while still applying today's behavior.
#[test]
fn unset_pubkey_applies_unsigned_rule_without_warning() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), CANARY_POLICY).unwrap();
    let (stdout, stderr, code) = hook(dir.path(), None);
    assert_canary_denied(&stdout, &stderr, code, "unset SIGNET_POLICY_PUBKEY");
    assert!(!stderr.contains("WARNING"), "unset pin warned: {stderr}");
}

/// Falsifier: a malformed seed still exits 0 or leaves a .sig behind.
#[test]
fn malformed_signing_key_writes_no_signature() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();
    std::fs::write(&rules, CANARY_RULES).unwrap();
    let policy_before = std::fs::read(&policy).unwrap();
    let rules_before = std::fs::read(&rules).unwrap();
    let key_path = dir.path().join("throwaway.seed");
    std::fs::write(&key_path, b"not-a-valid-ed25519-seed\n").unwrap();
    let key_before = std::fs::read(&key_path).unwrap();

    let output = isolated(dir.path())
        .args([
            "--policy-path",
            policy.to_str().unwrap(),
            "--rules-path",
            rules.to_str().unwrap(),
            "sign-policy",
            "--key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to start signet-eval");

    assert_ne!(
        output.status.code().unwrap_or(-1),
        0,
        "malformed key exited 0"
    );
    assert_eq!(std::fs::read(&policy).unwrap(), policy_before);
    assert_eq!(std::fs::read(&rules).unwrap(), rules_before);
    assert_eq!(std::fs::read(&key_path).unwrap(), key_before);
    assert_no_sig_files(dir.path());
}

/// Falsifier: sign-policy signs a policy.yaml that is not a valid policy and
/// leaves a .sig behind.
#[test]
fn sign_policy_refuses_invalid_policy() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    // A bare rule list is not a PolicyConfig, so it is not a valid policy.yaml.
    std::fs::write(&policy, CANARY_RULES).unwrap();
    let key_path = dir.path().join("throwaway.seed");
    std::fs::write(&key_path, format!("{}\n", throwaway_seed_hex())).unwrap();
    let output = isolated(dir.path())
        .args([
            "--policy-path",
            policy.to_str().unwrap(),
            "--rules-path",
            dir.path().join("rules.yaml").to_str().unwrap(),
            "sign-policy",
            "--key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to start signet-eval");
    assert_ne!(
        output.status.code().unwrap_or(-1),
        0,
        "invalid policy.yaml was signed"
    );
    assert_no_sig_files(dir.path());
}

/// Falsifier: two names for one file (a hard link) pass as separate policy and rules inputs because only the
/// paths are compared. Refused, with neither input changed and no signature published.
#[cfg(unix)]
#[test]
fn sign_policy_refuses_one_file_under_two_names() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();
    std::fs::hard_link(&policy, &rules).unwrap();
    let key_path = dir.path().join("throwaway.seed");
    std::fs::write(&key_path, format!("{}\n", throwaway_seed_hex())).unwrap();
    let output = isolated(dir.path())
        .args([
            "--policy-path",
            policy.to_str().unwrap(),
            "--rules-path",
            rules.to_str().unwrap(),
            "sign-policy",
            "--key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to start signet-eval");
    assert_ne!(
        output.status.code().unwrap_or(-1),
        0,
        "signed one file as both policy and rules"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("same file"),
        "refusal does not name the cause: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(&policy).unwrap(), CANARY_POLICY);
    assert_eq!(std::fs::read_to_string(&rules).unwrap(), CANARY_POLICY);
    assert_no_sig_files(dir.path());
}

/// Falsifier: sign-policy publishes a sidecar over the seed (destroying it), or signs
/// one file in both roles (unverifiable).
#[test]
fn sign_policy_refuses_colliding_paths() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();
    std::fs::write(&rules, CANARY_RULES).unwrap();
    let seed = format!("{}\n", throwaway_seed_hex());
    let rules_sig = signature_path(&rules);
    let policy_sig = signature_path(&policy);
    for (label, rules_arg, key_path) in [
        ("key is the rules sidecar", &rules, &rules_sig),
        (
            "rules path is the policy sidecar",
            &policy_sig,
            &dir.path().join("throwaway.seed"),
        ),
        (
            "policy and rules are one file",
            &policy,
            &dir.path().join("throwaway.seed"),
        ),
    ] {
        std::fs::write(key_path, &seed).unwrap();
        let output = isolated(dir.path())
            .args([
                "--policy-path",
                policy.to_str().unwrap(),
                "--rules-path",
                rules_arg.to_str().unwrap(),
                "sign-policy",
                "--key",
                key_path.to_str().unwrap(),
            ])
            .output()
            .expect("failed to start signet-eval");
        assert_ne!(
            output.status.code().unwrap_or(-1),
            0,
            "{label}: signed anyway"
        );
        assert_eq!(
            std::fs::read_to_string(key_path).unwrap(),
            seed,
            "{label}: seed overwritten"
        );
        std::fs::remove_file(key_path).unwrap();
        assert_no_sig_files(dir.path());
    }
}

/// Falsifier: a signed rules.yaml that does not parse drops the signed
/// policy.yaml rules (canary allowed), or fails the whole check closed (benign denied).
///
/// sign-policy refuses an unparseable rules file, so both signatures are produced
/// from the documented ed25519 message with the same throwaway seed.
#[test]
fn unparseable_signed_rules_keep_policy_canary() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, "[not: valid: rules").unwrap();
    let (policy_bytes, rules_bytes) = (
        std::fs::read(&policy).unwrap(),
        std::fs::read(&rules).unwrap(),
    );
    for (path, role) in [(&policy, "policy"), (&rules, "rules")] {
        let signature = signature_hex(role, &policy_bytes, &rules_bytes);
        assert_eq!(
            signature.len(),
            128,
            "{role} signature is not 128 hex characters"
        );
        std::fs::write(signature_path(path), format!("{signature}\n")).unwrap();
    }
    let (stdout, stderr, code) = hook(dir.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "unparseable signed rules.yaml");
    assert!(
        stdout.contains("canary"),
        "canary denied by something else: {stdout}"
    );
    assert!(
        stderr.contains("WARNING"),
        "no warning for unparseable rules: {stderr}"
    );
    let (stdout, _, _) = hook_input(dir.path(), Some(&pubkey), &benign_input());
    assert_eq!(
        decision(&stdout),
        "allow",
        "verified policy fell back to deny-all: {stdout}"
    );
}

/// Falsifier: files from two bundles signed with the same key combine into a policy
/// neither bundle signed (here: the rules of one without the deny of the other).
#[test]
fn files_from_different_signed_bundles_do_not_combine() {
    let a = tempfile::tempdir().unwrap();
    std::fs::write(a.path().join("policy.yaml"), PERMISSIVE_POLICY).unwrap();
    std::fs::write(a.path().join("rules.yaml"), CANARY_RULES).unwrap();
    let pubkey = sign_policy(a.path());
    let b = tempfile::tempdir().unwrap();
    std::fs::write(
        b.path().join("policy.yaml"),
        PERMISSIVE_POLICY.replace("rules: []", "rules: []\n# b"),
    )
    .unwrap();
    std::fs::write(b.path().join("rules.yaml"), "[]\n").unwrap();
    assert_eq!(sign_policy(b.path()), pubkey);
    let (stdout, stderr, code) = hook(a.path(), Some(&pubkey));
    assert_canary_denied(&stdout, &stderr, code, "bundle a as signed");
    // a's policy.yaml with b's (empty) rules.yaml: each file is signed, the pair never was
    for name in ["rules.yaml", "rules.yaml.sig"] {
        std::fs::copy(b.path().join(name), a.path().join(name)).unwrap();
    }
    let (stdout, stderr, code) = hook(a.path(), Some(&pubkey));
    assert_fallback(&stdout, &stderr, code, "mixed bundles");
    assert_fallback_denies_benign(a.path(), &pubkey, "mixed bundles, benign call");
}

/// Falsifier: a failed check keeps built-in ASK rules, so a call the signed policy
/// denies becomes a prompt instead of a deny.
#[test]
fn failed_check_denies_instead_of_asking() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), PERMISSIVE_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    std::fs::write(
        dir.path().join("policy.yaml"),
        format!("{PERMISSIVE_POLICY}# tampered\n"),
    )
    .unwrap();
    // A command built-in rules answer with ASK (git push --force)
    let input = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}}).to_string();
    let (stdout, stderr, code) = hook_input(dir.path(), Some(&pubkey), &input);
    assert_fallback(
        &stdout,
        &stderr,
        code,
        "tampered policy, built-in ASK command",
    );
}

/// Falsifier: the signature file is mode 0600 even though the policy is 0644,
/// so other users who can read the policy cannot read the signature.
#[cfg(unix)]
#[test]
fn signature_is_readable_by_others_when_policy_is() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();
    let mut permissions = std::fs::metadata(&policy).unwrap().permissions();
    permissions.set_mode(0o644);
    std::fs::set_permissions(&policy, permissions).unwrap();
    let _pubkey = sign_policy(dir.path());
    let policy_mode = std::fs::metadata(&policy).unwrap().permissions().mode() & 0o777;
    assert_eq!(policy_mode, 0o644, "policy mode changed to {policy_mode:o}");
    let sig_mode = std::fs::metadata(signature_path(&policy))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_ne!(
        sig_mode, 0o600,
        "signature mode is 0600 while policy.yaml is 0644"
    );
    assert_ne!(
        sig_mode & 0o004,
        0,
        "signature mode {sig_mode:o} is not readable by others"
    );
}

fn assert_no_sig_files(dir: &Path) {
    let mut pending = vec![dir.to_path_buf()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(&path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                assert!(
                    !name.ends_with(".sig"),
                    "wrote a signature at {}",
                    path.display()
                );
            }
        }
    }
}

fn output_has_word(output: &str, word: &str) -> bool {
    output
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token == word)
}

fn validate(dir: &Path, pubkey: Option<&str>) -> (String, String, i32) {
    let policy = dir.join("policy.yaml");
    let rules = dir.join("rules.yaml");
    let mut cmd = isolated(dir);
    if let Some(key) = pubkey {
        cmd.env("SIGNET_POLICY_PUBKEY", key);
    }
    let output = cmd
        .args([
            "--policy-path",
            policy.to_str().unwrap(),
            "--rules-path",
            rules.to_str().unwrap(),
            "validate",
        ])
        .output()
        .expect("failed to start signet-eval");
    (
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
        output.status.code().unwrap_or(-1),
    )
}

fn integration(dir: &Path, action: &str, input: &Value, pubkey: Option<&str>) -> Value {
    let policy = dir.join("policy.yaml");
    let rules = dir.join("rules.yaml");
    let mut cmd = isolated(dir);
    if let Some(key) = pubkey {
        cmd.env("SIGNET_POLICY_PUBKEY", key);
    }
    let mut child = cmd
        .args([
            "--policy-path",
            policy.to_str().unwrap(),
            "--rules-path",
            rules.to_str().unwrap(),
            "integration",
            action,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start signet-eval");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|_| panic!("invalid integration response: {stderr} {stdout}"))
}

fn admission_scope(dir: &Path) -> Value {
    serde_json::json!({
        "project_path": dir.to_str().unwrap(),
        "session_id": "session-1",
        "agent": "agent-1"
    })
}

fn admission_request(dir: &Path, id: &str, state: &Value) -> Value {
    let scoped = admission_scope(dir);
    let source = serde_json::json!({"subject": "durable followup"});
    serde_json::json!({
        "protocol_version": 1,
        "operation_id": id,
        "session_id": "session-1",
        "project_path": dir.to_str().unwrap(),
        "agent": "agent-1",
        "policy_revision": state["policy_revision"],
        "source_tool": "TaskCreate",
        "source_input": source,
        "target_tool": "kindex.task.create",
        "input": {
            "operation": "create",
            "args": {"title": "durable followup"},
            "scope": scoped,
            "source_input": source
        }
    })
}

fn write_task_deny(dir: &Path) {
    std::fs::write(dir.join("policy.yaml"), PERMISSIVE_POLICY).unwrap();
    std::fs::write(dir.join("rules.yaml"), TASK_CREATE_DENY).unwrap();
}

/// Falsifier: validate hides whether signature checking is active, or a bad
/// signature still exits 0.
#[test]
fn validate_reports_signature_verification() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();

    let (stdout, stderr, code) = validate(dir.path(), None);
    assert_eq!(
        code, 0,
        "unset pin: validate exit {code}, stdout: {stdout}, stderr: {stderr}"
    );

    let pubkey = sign_policy(dir.path());
    let (stdout, stderr, code) = validate(dir.path(), Some(&pubkey));
    let output = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "valid signature: validate exit {code}: {output}");
    assert!(
        output_has_word(&output, "active"),
        "valid signature did not report active: {output}"
    );
    assert!(
        output_has_word(&output, "passed"),
        "valid signature did not report passed: {output}"
    );

    std::fs::remove_file(signature_path(&policy)).unwrap();
    let (stdout, stderr, code) = validate(dir.path(), Some(&pubkey));
    let output = format!("{stdout}{stderr}");
    assert_ne!(code, 0, "missing .sig: validate exited 0: {output}");
    assert!(
        output_has_word(&output, "active"),
        "missing .sig did not report active: {output}"
    );
    assert!(
        output_has_word(&output, "failed"),
        "missing .sig did not report failed: {output}"
    );

    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let mut tampered = std::fs::read(&policy).unwrap();
    tampered.extend_from_slice(b"\n# tampered\n");
    std::fs::write(&policy, tampered).unwrap();
    let (stdout, stderr, code) = validate(dir.path(), Some(&pubkey));
    let output = format!("{stdout}{stderr}");
    assert_ne!(code, 0, "tampered policy: validate exited 0: {output}");
    assert!(
        output_has_word(&output, "active"),
        "tampered policy did not report active: {output}"
    );
    assert!(
        output_has_word(&output, "failed"),
        "tampered policy did not report failed: {output}"
    );
}

/// Falsifier: sign-policy and validate accept a system policy that pinned task admission rejects. A retired
/// built-in (dropped on load) with an invalid pattern is the case they disagreed on.
#[test]
fn signing_validation_and_admission_agree_on_system_policy() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("policy.yaml"),
        "version: 1\ndefault_action: ALLOW\nrules:\n- name: github_identity_guard\n  tool_pattern: '('\n  conditions: ['true']\n  action: DENY\n  reason: retired\n",
    )
    .unwrap();
    let pubkey = sign_policy(dir.path());
    let (_, stderr, code) = validate(dir.path(), Some(&pubkey));
    assert_eq!(
        code, 0,
        "validate rejected a policy sign-policy accepted: {stderr}"
    );
    let state = integration(
        dir.path(),
        "describe",
        &admission_scope(dir.path()),
        Some(&pubkey),
    );
    assert_eq!(
        state["active"], true,
        "admission rejected a policy signing and validate accept: {state}"
    );
}

/// Falsifier: a signed user deny of TaskCreate is ignored and admission allows it.
#[test]
fn signed_rules_deny_task_admission() {
    let dir = tempfile::tempdir().unwrap();
    write_task_deny(dir.path());
    let pubkey = sign_policy(dir.path());
    let state = integration(
        dir.path(),
        "describe",
        &admission_scope(dir.path()),
        Some(&pubkey),
    );
    assert_eq!(state["active"], true, "signed rules did not load: {state}");
    let result = integration(
        dir.path(),
        "adjudicate",
        &admission_request(dir.path(), "signed-task-deny", &state),
        Some(&pubkey),
    );
    assert_eq!(result["decision"], "deny", "{result}");
}

/// Falsifier: a missing or tampered signature makes task admission allow.
#[test]
fn bad_signature_does_not_open_task_admission() {
    for label in ["missing signature", "tampered signature"] {
        let dir = tempfile::tempdir().unwrap();
        write_task_deny(dir.path());
        let pubkey = sign_policy(dir.path());
        let state = integration(
            dir.path(),
            "describe",
            &admission_scope(dir.path()),
            Some(&pubkey),
        );
        assert_eq!(
            state["active"], true,
            "{label}: signed pair inactive: {state}"
        );
        let admitted = integration(
            dir.path(),
            "adjudicate",
            &admission_request(dir.path(), "before-break", &state),
            Some(&pubkey),
        );
        assert_eq!(admitted["decision"], "deny", "{label}: {admitted}");
        let signed_state = state;

        if label == "missing signature" {
            std::fs::remove_file(signature_path(&dir.path().join("rules.yaml"))).unwrap();
        } else {
            let sig = signature_path(&dir.path().join("rules.yaml"));
            let mut bytes = std::fs::read(&sig).unwrap();
            let digit = bytes
                .iter_mut()
                .find(|byte| byte.is_ascii_hexdigit())
                .expect("signature file has no hex digit");
            *digit = if *digit == b'a' { b'b' } else { b'a' };
            std::fs::write(&sig, bytes).unwrap();
        }

        let state = integration(
            dir.path(),
            "describe",
            &admission_scope(dir.path()),
            Some(&pubkey),
        );
        assert_eq!(state["active"], false, "{label}: {state}");
        assert_eq!(
            state["capabilities"]["task_enforcement"]["ready"], false,
            "{label}: {state}"
        );
        // The revision describe reported while the pair verified: a null one would fail as invalid_intent
        // before any signature check
        let result = integration(
            dir.path(),
            "adjudicate",
            &admission_request(dir.path(), "after-break", &signed_state),
            Some(&pubkey),
        );
        assert_eq!(result["decision"], "deny", "{label}: {result}");
        assert_eq!(
            result["reason"], "policy_integrity_failed",
            "{label}: {result}"
        );
    }
}

/// Falsifier: with a pin set, `disable` and `pause` report success (and `status` says DISABLED)
/// while the hook keeps enforcing, so the operator is told something untrue.
#[test]
fn pinned_disable_and_pause_refuse_and_status_reports_pinned() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.yaml"), CANARY_POLICY).unwrap();
    let pubkey = sign_policy(dir.path());
    let run = |args: &[&str]| {
        isolated(dir.path())
            .env("SIGNET_POLICY_PUBKEY", &pubkey)
            .args(args)
            .output()
            .expect("failed to start signet-eval")
    };
    for args in [&["disable"][..], &["pause", "5"][..]] {
        let output = run(args);
        assert_ne!(output.status.code(), Some(0), "pinned {args:?} succeeded");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("SIGNET_POLICY_PUBKEY"),
            "pinned {args:?} did not say why"
        );
    }
    assert!(
        !dir.path().join("state/disabled").exists()
            && !dir.path().join("state/pause_until").exists(),
        "a refused override still wrote its state file"
    );
    let status = String::from_utf8_lossy(&run(&["status"]).stdout).to_string();
    assert!(
        status.contains("pinned"),
        "status hides the pinned state: {status}"
    );
}
