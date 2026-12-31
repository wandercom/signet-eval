//! `judge`: answer questions about something a program is about to do, from one rules file.
//!
//! The hook reads a machine's own policy and has to keep working when part of it is missing,
//! so it falls back to defaults that can allow. A program that asks before it acts needs the
//! opposite: an answer that rests on one exact file, or no answer. So this mode reads no
//! vault, no `~/.signet` policy and no disable switch, it adds no built-in rule, and
//! anything it cannot read or fully understand is an error, never an allow.
//!
//! In:  `{"calls": [{"tool_name": "job.start", "tool_input": {"project": "alpha"}}]}`
//! Out: `{"schema": "signet-judge/1", "rules": {"version": 3, "sha256": "..."},
//!        "answers": [{"tool_name": "job.start", "decision": "deny", "rule": "...",
//!                     "reason": "..."}]}`, one answer per call, in order.
//!
//! Every answer in one reply comes from the same bytes, which `version` and `sha256` name.

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

use crate::policy::{self, CompiledPolicy, Decision, PolicyConfig, PolicyRule, ToolCall};

const SCHEMA: &str = "signet-judge/1";
const MAX_INPUT: u64 = 1024 * 1024;

/// The rules file. Stricter than a hook policy: a key nobody reads is an error, because a
/// misspelled `conditions` would leave a rule that applies to everything.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    version: u32,
    default_action: Decision,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    tool_pattern: String,
    #[serde(default)]
    conditions: Vec<String>,
    action: Decision,
    reason: String,
    #[serde(default)]
    alternative: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    calls: Vec<Call>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    tool_name: String,
    tool_input: serde_json::Map<String, serde_json::Value>,
}

#[derive(Serialize)]
struct Reply {
    schema: &'static str,
    rules: Source,
    answers: Vec<Answer>,
}

#[derive(Serialize)]
struct Source {
    version: u32,
    sha256: String,
}

#[derive(Serialize)]
struct Answer {
    tool_name: String,
    decision: &'static str,
    /// The rule that settled it, or null when `default_action` did.
    rule: Option<String>,
    reason: Option<String>,
}

/// A parameter that a condition reads, and whether it compares it as a number.
struct Field {
    name: String,
    number: bool,
}

/// Which parameters a condition reads, or what is wrong with it. Only conditions decided by
/// the call itself are accepted: spending, credentials and past actions live in the vault.
fn condition_fields(condition: &str) -> Result<Vec<Field>, String> {
    let cond = condition.trim();
    if cond == "true" || cond == "false" {
        return Ok(vec![]);
    }
    for name in ["param_eq", "param_ne", "param_contains", "matches"] {
        let Some(args) = policy::strip_fn(cond, name) else {
            continue;
        };
        let (field, value) = field_and_value(name, args)?;
        // `param_eq(a, 'x') || param_eq(b, 'y')` reads as one long text that never matches.
        let quote = value.trim().chars().next().unwrap_or(' ');
        if value.trim().matches(quote).count() != 2 {
            return Err(format!(
                "{name} needs one text in quotes, and nothing after it"
            ));
        }
        let Some(text) = policy::extract_quoted(value) else {
            return Err(format!("{name} needs its text in quotes"));
        };
        if name == "matches" {
            Regex::new(&text).map_err(|_| "matches has an invalid regex".to_string())?;
        }
        return Ok(vec![Field {
            name: field,
            number: false,
        }]);
    }
    for name in ["param_gt", "param_lt"] {
        let Some(args) = policy::strip_fn(cond, name) else {
            continue;
        };
        let (field, value) = field_and_value(name, args)?;
        if !value.trim().parse::<f64>().is_ok_and(f64::is_finite) {
            return Err(format!("{name} needs a number"));
        }
        return Ok(vec![Field {
            name: field,
            number: true,
        }]);
    }
    if let Some(inner) = policy::strip_fn(cond, "not") {
        return condition_fields(inner);
    }
    if let Some(args) = policy::strip_fn(cond, "or") {
        // The same split as `evaluate_condition`, so what is checked is what is evaluated.
        let separator = if args.contains(" || ") { " || " } else { ", " };
        let mut fields = vec![];
        let mut remaining = args;
        while let Some((left, right)) = policy::split_at_top_level(remaining, separator) {
            fields.extend(condition_fields(left)?);
            remaining = right;
        }
        fields.extend(condition_fields(remaining)?);
        return Ok(fields);
    }
    Err(format!(
        "condition `{cond}` is not one judge can decide from the call; use param_eq, param_ne, \
         param_contains, matches, param_gt, param_lt, not or or"
    ))
}

fn field_and_value<'a>(name: &str, args: &'a str) -> Result<(String, &'a str), String> {
    let (field, value) = args
        .split_once(',')
        .ok_or_else(|| format!("{name} needs a parameter and a value"))?;
    let field = field.trim();
    if field.is_empty() || !field.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("{name} needs a parameter name before the comma"));
    }
    Ok((field.to_string(), value))
}

/// The engine joins a reason and its alternative with a space, so close the reason first.
fn sentence(reason: &str, more: bool) -> String {
    let reason = reason.trim();
    let dot = if more && !reason.ends_with(['.', '!', '?']) {
        "."
    } else {
        ""
    };
    format!("{reason}{dot}")
}

struct Rules {
    source: Source,
    compiled: CompiledPolicy,
    /// Beside each compiled rule, the parameters its conditions read.
    fields: Vec<Vec<Field>>,
}

fn read_rules(raw: &[u8]) -> Result<Rules, String> {
    let file: RulesFile =
        serde_yaml::from_slice(raw).map_err(|e| format!("the rules file is not valid: {e}"))?;
    let decides = |action| matches!(action, Decision::Allow | Decision::Deny | Decision::Ask);
    if !decides(file.default_action) {
        return Err("default_action must be ALLOW, DENY or ASK".into());
    }
    let mut names = HashSet::new();
    let mut fields = vec![];
    let mut rules = vec![];
    for rule in file.rules {
        let wrong = |why: String| format!("rule '{}': {why}", rule.name);
        if rule.name.trim().is_empty() {
            return Err("a rule has no name".into());
        }
        if !names.insert(rule.name.clone()) {
            return Err(wrong("the name is used twice".into()));
        }
        if !decides(rule.action) {
            return Err(wrong("action must be ALLOW, DENY or ASK".into()));
        }
        if rule.reason.trim().is_empty() {
            return Err(wrong("reason is empty".into()));
        }
        Regex::new(&rule.tool_pattern)
            .map_err(|_| wrong("tool_pattern is an invalid regex".into()))?;
        let mut read = vec![];
        for condition in &rule.conditions {
            read.extend(condition_fields(condition).map_err(wrong)?);
        }
        fields.push(read);
        rules.push(PolicyRule {
            name: rule.name,
            tool_pattern: rule.tool_pattern,
            conditions: rule.conditions,
            action: rule.action,
            reason: Some(sentence(&rule.reason, rule.alternative.is_some())),
            alternative: rule.alternative,
            locked: false,
            gate: None,
            ensure: None,
            inject: None,
        });
    }
    Ok(Rules {
        source: Source {
            version: file.version,
            sha256: format!("{:x}", Sha256::digest(raw)),
        },
        compiled: CompiledPolicy::from_config(&PolicyConfig {
            version: file.version,
            rules,
            default_action: file.default_action,
        }),
        fields,
    })
}

fn answer(rules: &Rules, call: Call) -> Result<Answer, String> {
    // A rule about a parameter the caller never sends, or sends as another type, would
    // silently not apply. That is a mistake or an old caller, and either way not an allow.
    for (rule, fields) in rules.compiled.rules.iter().zip(&rules.fields) {
        if !rule.tool_regex.is_match(&call.tool_name) {
            continue;
        }
        for field in fields {
            let why = match call.tool_input.get(&field.name) {
                None => "which this call does not say",
                Some(value) if field.number && !value.is_number() => {
                    "as a number, and this call says something else"
                }
                Some(value) if !field.number && !value.is_string() => {
                    "as text, and this call says something else"
                }
                Some(_) => continue,
            };
            return Err(format!(
                "rule '{}' asks about '{}', {why}",
                rule.name, field.name
            ));
        }
    }
    let call = ToolCall {
        tool_name: call.tool_name,
        parameters: serde_json::Value::Object(call.tool_input),
    };
    let result = policy::evaluate(&call, &rules.compiled, None);
    Ok(Answer {
        tool_name: call.tool_name,
        decision: result.decision.as_lowercase(),
        rule: result.matched_rule,
        reason: result.reason,
    })
}

fn judge(path: &Path, input: impl Read) -> Result<String, String> {
    let raw = std::fs::read(path).map_err(|e| format!("cannot read the rules file: {e}"))?;
    let rules = read_rules(&raw)?;
    let mut text = String::new();
    input
        .take(MAX_INPUT + 1)
        .read_to_string(&mut text)
        .map_err(|_| "cannot read the question".to_string())?;
    if text.len() as u64 > MAX_INPUT {
        return Err("the question is too long".into());
    }
    let request: Request =
        serde_json::from_str(&text).map_err(|_| "the question is malformed".to_string())?;
    let answers = request
        .calls
        .into_iter()
        .map(|call| answer(&rules, call))
        .collect::<Result<Vec<_>, _>>()?;
    serde_json::to_string(&Reply {
        schema: SCHEMA,
        rules: rules.source,
        answers,
    })
    .map_err(|_| "cannot write the answer".into())
}

/// Exit 0 with the answers on stdout, or exit 2 with one line on stderr and no answer.
pub fn run(path: &Path) -> i32 {
    match judge(path, std::io::stdin().lock()) {
        Ok(reply) => {
            println!("{reply}");
            0
        }
        Err(why) => {
            eprintln!(
                "signet-eval judge: {}",
                why.split_whitespace().collect::<Vec<_>>().join(" ")
            );
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"
version: 7
default_action: ALLOW
rules:
  - name: fast_for_alpha
    tool_pattern: '^job\.fast$'
    conditions: ["matches(project, '^acme/(alpha|beta)$')", "param_eq(person, 'ada')", "param_lt(day, 20300201)"]
    action: ALLOW
    reason: The launch needs it
  - name: fast_off
    tool_pattern: '^job\.fast$'
    action: DENY
    reason: It costs more
    alternative: ask Ada
  - name: small_models_on_mini
    tool_pattern: '^job\.start$'
    conditions: ["param_eq(machine, 'mini')", "not(or(param_eq(model, 'small') || matches(model, '^tiny')))"]
    action: DENY
    reason: The mini is for small models
"#;

    fn ask(rules: &str, calls: serde_json::Value) -> Result<serde_json::Value, String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.yaml");
        std::fs::write(&path, rules).unwrap();
        let reply = judge(
            &path,
            serde_json::json!({ "calls": calls }).to_string().as_bytes(),
        )?;
        Ok(serde_json::from_str(&reply).unwrap())
    }

    fn fast(project: &str, person: &str, day: u32) -> serde_json::Value {
        serde_json::json!([{"tool_name": "job.fast",
            "tool_input": {"project": project, "person": person, "day": day}}])
    }

    #[test]
    fn answers_each_call_and_names_the_rules_it_used() {
        let reply = ask(
            RULES,
            serde_json::json!([
                {"tool_name": "job.start", "tool_input": {"machine": "mini", "model": "huge"}},
                {"tool_name": "job.start", "tool_input": {"machine": "mini", "model": "tiny-2"}},
                {"tool_name": "job.start", "tool_input": {"machine": "big", "model": "huge"}},
            ]),
        )
        .unwrap();
        let decisions: Vec<_> = reply["answers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| (a["decision"].as_str().unwrap(), a["rule"].as_str()))
            .collect();
        assert_eq!(
            decisions,
            [
                ("deny", Some("small_models_on_mini")),
                ("allow", None),
                ("allow", None)
            ]
        );
        assert_eq!(reply["rules"]["version"], 7);
        assert_eq!(
            reply["rules"]["sha256"],
            format!("{:x}", Sha256::digest(RULES))
        );
    }

    #[test]
    fn a_narrow_allow_wins_only_where_it_applies_and_until_its_day() {
        let decide = |calls| ask(RULES, calls).unwrap()["answers"][0]["decision"].clone();
        assert_eq!(decide(fast("acme/alpha", "ada", 20300131)), "allow");
        assert_eq!(decide(fast("acme/alpha", "ada", 20300201)), "deny");
        assert_eq!(decide(fast("acme/alpha", "bob", 20300131)), "deny");
        assert_eq!(decide(fast("acme/alphabet", "ada", 20300131)), "deny");
        let reply = ask(RULES, fast("acme/other", "ada", 20300131)).unwrap();
        assert_eq!(
            reply["answers"][0]["reason"],
            "It costs more. Instead: ask Ada"
        );
    }

    #[test]
    fn a_rules_file_it_cannot_fully_understand_is_never_an_allow() {
        let call = serde_json::json!([{"tool_name": "job", "tool_input": {"project": "a"}}]);
        let one = |rule: &str| format!("version: 1\ndefault_action: ALLOW\nrules:\n  - {rule}");
        for (rules, says) in [
            ("rules: [".to_string(), "not valid"),
            ("version: 1\nrules: []".into(), "default_action"),
            ("default_action: ALLOW".into(), "version"),
            ("version: 1\ndefault_action: GATE".into(), "default_action must be"),
            (
                one("{name: a, tool_pattern: job, condition: [], action: DENY, reason: r}"),
                "condition",
            ),
            (
                one("{name: a, tool_pattern: '(', action: DENY, reason: r}"),
                "invalid regex",
            ),
            (
                one("{name: a, tool_pattern: job, action: ENSURE, reason: r}"),
                "action must be",
            ),
            (one("{name: a, tool_pattern: job, action: DENY}"), "reason"),
            (
                one("{name: a, tool_pattern: job, action: DENY, reason: r}\n  - {name: a, tool_pattern: job, action: DENY, reason: r}"),
                "used twice",
            ),
        ] {
            let error = ask(&rules, call.clone()).unwrap_err();
            assert!(error.contains(says), "{rules}\n{error}");
        }
    }

    #[test]
    fn a_condition_that_would_silently_never_match_is_refused() {
        let call =
            serde_json::json!([{"tool_name": "job", "tool_input": {"project": "a", "size": 3}}]);
        for (condition, says) in [
            ("param_eqq(project, 'a')", "not one judge can decide"),
            ("param_eq(project, a)", "quotes"),
            ("param_eq(project, ')", "quotes"),
            ("param_eq(project, )", "quotes"),
            (
                "param_eq(project, 'b') || param_eq(project, 'a')",
                "nothing after it",
            ),
            (
                "not(param_eq(project, 'b')) || or(param_eq(project, 'a'))",
                "nothing after it",
            ),
            ("param_gt(project, 1)", "as a number"),
            ("param_eq(size, '3')", "as text"),
            ("param_eq(project)", "a parameter and a value"),
            ("param_eq('project', 'a')", "parameter name"),
            ("matches(project, '(')", "invalid regex"),
            ("param_gt(project, many)", "number"),
            ("param_gt(project, NaN)", "number"),
            ("param_eq(porject, 'a')", "'porject'"),
            ("not(param_eq(porject, 'a'))", "'porject'"),
            (
                "or(param_eq(project, 'a') || spend_gt('x', 1))",
                "not one judge can decide",
            ),
            ("has_credential('x')", "not one judge can decide"),
            ("contains(parameters, 'a')", "not one judge can decide"),
            ("'a'", "not one judge can decide"),
        ] {
            let rules = format!(
                "version: 1\ndefault_action: ALLOW\nrules:\n  - name: r\n    tool_pattern: job\n    conditions: [\"{condition}\"]\n    action: DENY\n    reason: no\n"
            );
            let error = ask(&rules, call.clone()).unwrap_err();
            assert!(error.contains(says), "{condition}\n{error}");
        }
    }

    #[test]
    fn a_question_it_cannot_read_gets_no_answer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.yaml");
        assert!(judge(&path, &b"{}"[..])
            .unwrap_err()
            .contains("cannot read"));
        std::fs::write(&path, RULES).unwrap();
        for question in ["", "{}", "[]", r#"{"calls": [{"tool_name": "job.fast"}]}"#] {
            assert_eq!(
                judge(&path, question.as_bytes()).unwrap_err(),
                "the question is malformed"
            );
        }
        let long = vec![b' '; MAX_INPUT as usize + 1];
        assert!(judge(&path, &long[..]).unwrap_err().contains("too long"));
    }
}
