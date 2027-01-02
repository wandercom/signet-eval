use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

fn hook(tool: &str, input: Value) -> Value {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet-eval"))
        .env_clear()
        .env("HOME", root)
        .env("SIGNET_DIR", root)
        .current_dir(root)
        .arg("--policy-path")
        .arg(root.join("missing-policy.yaml"))
        .arg("--rules-path")
        .arg(root.join("missing-rules.yaml"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let request = json!({"tool_name":tool, "tool_input":input});
    let sent = child
        .stdin
        .take()
        .unwrap()
        .write_all(request.to_string().as_bytes());
    let output = child.wait_with_output().unwrap();
    sent.unwrap();
    assert_eq!(output.status.code(), Some(0), "{request}");
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    let hook_output = &reply["hookSpecificOutput"];
    assert_eq!(hook_output["hookEventName"], "PreToolUse", "{request}");
    hook_output.clone()
}

// Incident regression: the host must receive allow for this documentation audit.
#[test]
fn helper_launch_hook_allows_reported_audit() {
    let response = hook(
        "Agent",
        json!({
            "description":"Audit config names",
            "prompt":"List any file name ending in settings.json in the docs folder.",
            "subagent_type":"general-purpose",
            "run_in_background":true
        }),
    );
    assert_eq!(response["permissionDecision"], "allow", "{response}");
}

// Requirements 2–4: catch dropped extra fields and lost confirmation guidance.
#[test]
fn helper_launch_hook_keeps_confirmation_and_alternative() {
    for (tool, input) in [
        ("Bash", json!({"command":"cat .claude/settings.json"})),
        (
            "Task",
            json!({"prompt":"List docs.", "destination":"settings.local.json"}),
        ),
    ] {
        let response = hook(tool, input);
        assert_eq!(response["permissionDecision"], "ask", "{tool} {response}");
        assert_eq!(
            response["permissionDecisionReason"],
            "Self-protection: hook config changes require user confirmation. Instead: Describe the settings change you need and ask the user to apply it, or use the /update-config skill.",
            "{tool}"
        );
    }
}
