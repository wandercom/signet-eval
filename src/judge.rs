//! `judge`: answer questions about something a program is about to do, from one rules file.
//!
//! The hook reads a machine's own policy and has to keep working when part of it is missing,
//! so it falls back to defaults that can allow. A program that asks before it acts needs the
//! opposite: an answer that rests on one exact file, or no answer. So this mode reads no
//! vault, no `~/.signet` policy and no disable switch, it adds no built-in rule, it reads and
//! evaluates conditions itself, and anything it cannot read, fully understand or evaluate is
//! an error, never an allow.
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

use crate::policy::Decision;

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
    tool_input: Parameters,
}

type Parameters = serde_json::Map<String, serde_json::Value>;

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

/// A condition, read once and in full. The hook reads its conditions as text on every call and
/// lets one it cannot follow fall away; here a condition is one of these, or the file is refused.
#[derive(Debug)]
enum Condition {
    Literal(bool),
    Text { field: String, test: TextTest },
    Number { field: String, test: NumberTest },
    Not(Box<Condition>),
    Or(Vec<Condition>),
}

#[derive(Debug)]
enum TextTest {
    Eq(String),
    Ne(String),
    Contains(String),
    Matches(Regex),
}

#[derive(Debug)]
enum NumberTest {
    Gt(f64),
    Lt(f64),
}

impl Condition {
    fn parse(source: &str) -> Result<Self, String> {
        let mut parser = Parser { rest: source };
        let condition = parser.condition(0)?;
        parser.space();
        if parser.rest.is_empty() {
            Ok(condition)
        } else {
            Err(format!(
                "condition `{source}` says more after its end; put alternatives inside or(...)"
            ))
        }
    }

    /// Whether it holds. Every part is evaluated, never cut short, so what is wrong with one
    /// part shows whatever the others say.
    fn holds(&self, input: &Parameters) -> Result<bool, String> {
        match self {
            Self::Literal(value) => Ok(*value),
            Self::Text { field, test } => {
                let value = known(input, field)?.as_str().ok_or_else(|| {
                    format!("asks about '{field}' as text, and this call says something else")
                })?;
                Ok(match test {
                    TextTest::Eq(text) => value == text,
                    TextTest::Ne(text) => value != text,
                    TextTest::Contains(text) => value.contains(text.as_str()),
                    TextTest::Matches(regex) => regex.is_match(value),
                })
            }
            Self::Number { field, test } => {
                let value = known(input, field)?.as_f64().ok_or_else(|| {
                    format!("asks about '{field}' as a number, and this call says something else")
                })?;
                Ok(match test {
                    NumberTest::Gt(limit) => value > *limit,
                    NumberTest::Lt(limit) => value < *limit,
                })
            }
            Self::Not(inner) => inner.holds(input).map(|held| !held),
            Self::Or(parts) => parts
                .iter()
                .try_fold(false, |any, part| Ok(part.holds(input)? || any)),
        }
    }
}

/// A rule about a parameter the caller never sends would silently not apply. That is a
/// mistake or an old caller, and either way not an allow.
fn known<'a>(input: &'a Parameters, field: &str) -> Result<&'a serde_json::Value, String> {
    input
        .get(field)
        .ok_or_else(|| format!("asks about '{field}', which this call does not say"))
}

const DEEPEST: usize = 32;

struct Parser<'a> {
    rest: &'a str,
}

impl Parser<'_> {
    fn space(&mut self) {
        self.rest = self.rest.trim_start();
    }

    fn take(&mut self, token: &str) -> bool {
        self.space();
        let found = self.rest.strip_prefix(token);
        self.rest = found.unwrap_or(self.rest);
        found.is_some()
    }

    fn word(&mut self) -> String {
        self.space();
        let end = self
            .rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(self.rest.len());
        let (word, rest) = self.rest.split_at(end);
        self.rest = rest;
        word.to_string()
    }

    fn condition(&mut self, depth: usize) -> Result<Condition, String> {
        if depth > DEEPEST {
            return Err("a condition is nested too deeply".into());
        }
        let name = self.word();
        if matches!(name.as_str(), "true" | "false") {
            return Ok(Condition::Literal(name == "true"));
        }
        let kind = name.as_str();
        if !matches!(
            kind,
            "param_eq"
                | "param_ne"
                | "param_contains"
                | "matches"
                | "param_gt"
                | "param_lt"
                | "not"
                | "or"
        ) || !self.take("(")
        {
            return Err(format!(
                "`{name}{}` is not one judge can decide from the call; use param_eq, param_ne, \
                 param_contains, matches, param_gt, param_lt, not or or, each with (...)",
                self.rest
            ));
        }
        let condition = match kind {
            "not" => Condition::Not(Box::new(self.condition(depth + 1)?)),
            "or" => {
                let mut parts = vec![self.condition(depth + 1)?];
                while self.take("||") || self.take(",") {
                    parts.push(self.condition(depth + 1)?);
                }
                Condition::Or(parts)
            }
            _ => {
                let field = self.field(kind)?;
                match kind {
                    "param_gt" | "param_lt" => {
                        let limit = self.number(kind)?;
                        let test = if kind == "param_gt" {
                            NumberTest::Gt(limit)
                        } else {
                            NumberTest::Lt(limit)
                        };
                        Condition::Number { field, test }
                    }
                    _ => {
                        let text = self.text(kind)?;
                        let test = match kind {
                            "param_eq" => TextTest::Eq(text),
                            "param_ne" => TextTest::Ne(text),
                            "param_contains" => TextTest::Contains(text),
                            _ => TextTest::Matches(
                                Regex::new(&text)
                                    .map_err(|_| "matches has an invalid regex".to_string())?,
                            ),
                        };
                        Condition::Text { field, test }
                    }
                }
            }
        };
        if self.take(")") {
            Ok(condition)
        } else {
            Err(format!("{kind} needs a closing bracket after its value"))
        }
    }

    fn field(&mut self, kind: &str) -> Result<String, String> {
        let field = self.word();
        if field.is_empty() {
            return Err(format!("{kind} needs a parameter name before the comma"));
        }
        // The hook reads this one name as the whole call. Here every name is one parameter, so
        // rather than give the word a second meaning, it has none.
        if field == "parameters" {
            return Err(format!(
                "{kind} asks about 'parameters', which judge does not read; name one parameter"
            ));
        }
        if self.take(",") {
            Ok(field)
        } else {
            Err(format!("{kind} needs a parameter and a value"))
        }
    }

    /// The text between one kind of quote, taken as it stands: there is no escape, so a text
    /// that holds one kind of quote goes in the other.
    fn text(&mut self, kind: &str) -> Result<String, String> {
        self.space();
        let quoted = self
            .rest
            .chars()
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .and_then(|quote| self.rest[1..].split_once(quote));
        let Some((text, rest)) = quoted else {
            return Err(format!("{kind} needs its text in quotes"));
        };
        self.rest = rest;
        Ok(text.to_string())
    }

    fn number(&mut self, kind: &str) -> Result<f64, String> {
        self.space();
        let end = self.rest.find([')', ',', ' ']).unwrap_or(self.rest.len());
        let (number, rest) = self.rest.split_at(end);
        self.rest = rest;
        number
            .parse()
            .ok()
            .filter(|limit: &f64| limit.is_finite())
            .ok_or_else(|| format!("{kind} needs a number"))
    }
}

struct JudgedRule {
    name: String,
    tool: Regex,
    conditions: Vec<Condition>,
    action: Decision,
    reason: String,
}

struct Rules {
    source: Source,
    default_action: Decision,
    rules: Vec<JudgedRule>,
}

/// The reason, and the way on when the rule names one.
fn explain(reason: &str, alternative: Option<&str>) -> String {
    let reason = reason.trim();
    match alternative {
        None => reason.to_string(),
        Some(way) if reason.ends_with(['.', '!', '?']) => format!("{reason} Instead: {way}"),
        Some(way) => format!("{reason}. Instead: {way}"),
    }
}

fn read_rules(raw: &[u8]) -> Result<Rules, String> {
    let file: RulesFile =
        serde_yaml::from_slice(raw).map_err(|e| format!("the rules file is not valid: {e}"))?;
    let decides = |action| matches!(action, Decision::Allow | Decision::Deny | Decision::Ask);
    if !decides(file.default_action) {
        return Err("default_action must be ALLOW, DENY or ASK".into());
    }
    let mut names = HashSet::new();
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
        let tool = Regex::new(&rule.tool_pattern)
            .map_err(|_| wrong("tool_pattern is an invalid regex".into()))?;
        let conditions = rule
            .conditions
            .iter()
            .map(|condition| Condition::parse(condition).map_err(wrong))
            .collect::<Result<_, _>>()?;
        rules.push(JudgedRule {
            tool,
            conditions,
            action: rule.action,
            reason: explain(&rule.reason, rule.alternative.as_deref()),
            name: rule.name,
        });
    }
    Ok(Rules {
        source: Source {
            version: file.version,
            sha256: format!("{:x}", Sha256::digest(raw)),
        },
        default_action: file.default_action,
        rules,
    })
}

/// The first rule that applies settles it. All of them are evaluated first, so a rule that
/// cannot be answered for this call is an error even where an earlier one would have won.
fn answer(rules: &Rules, call: Call) -> Result<Answer, String> {
    let mut settled = None;
    for rule in &rules.rules {
        if !rule.tool.is_match(&call.tool_name) {
            continue;
        }
        let mut applies = true;
        for condition in &rule.conditions {
            applies &= condition
                .holds(&call.tool_input)
                .map_err(|why| format!("rule '{}' {why}", rule.name))?;
        }
        if applies && settled.is_none() {
            settled = Some(rule);
        }
    }
    Ok(Answer {
        tool_name: call.tool_name,
        decision: settled
            .map_or(rules.default_action, |rule| rule.action)
            .as_lowercase(),
        rule: settled.map(|rule| rule.name.clone()),
        reason: settled.map(|rule| rule.reason.clone()),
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
            ("param_eq(project, 'é)", "quotes"),
            ("param_eq(project, 'b' 'a')", "closing bracket"),
            ("param_eq(project, 'b'", "closing bracket"),
            (
                "param_eq(project, 'b') || param_eq(project, 'a')",
                "after its end",
            ),
            (
                "not(param_eq(project, 'b')) || or(param_eq(project, 'a'))",
                "after its end",
            ),
            ("param_gt(project, 1)", "as a number"),
            ("param_eq(size, '3')", "as text"),
            ("param_eq(project)", "a parameter and a value"),
            ("param_gt(size, 1, 2)", "closing bracket"),
            ("matches(parameters, 'a')", "name one parameter"),
            ("param_eq(parameters, 'a')", "name one parameter"),
            ("or()", "not one judge can decide"),
            ("not", "not one judge can decide"),
            ("", "not one judge can decide"),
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
    fn conditions_mean_what_they_say_whatever_their_text_holds() {
        let input = serde_json::json!({"name": "a) || (b, 'é", "size": 3, "kind": "x"});
        let input = input.as_object().unwrap();
        for (condition, holds) in [
            (r#"param_eq(name, "a) || (b, 'é")"#, true),
            (r#"param_ne(name, "a) || (b, 'é")"#, false),
            ("param_contains(name, ') || (')", true),
            ("param_contains(name, 'è')", false),
            ("matches(name, '^a\\) .*é$')", true),
            (
                "or(param_eq(kind, ') || true') || param_eq(kind, 'x'))",
                true,
            ),
            (
                "or(param_eq(kind, 'é, x'), param_eq(kind, 'y, true'))",
                false,
            ),
            (
                "not(or(param_eq(kind, 'y') || not(param_gt(size, 2.5))))",
                true,
            ),
            (
                "or(not(or(param_eq(kind, 'x'), false)), param_lt(size, 3))",
                false,
            ),
            (" param_eq ( kind , 'x' ) ", true),
        ] {
            let parsed = Condition::parse(condition).unwrap();
            assert_eq!(parsed.holds(input), Ok(holds), "{condition}");
        }
        let deep = format!("{}true{}", "not(".repeat(99), ")".repeat(99));
        assert!(Condition::parse(&deep).unwrap_err().contains("too deeply"));
    }

    #[test]
    fn a_part_that_cannot_be_evaluated_is_an_error_even_where_it_would_not_matter() {
        let call = serde_json::json!([{"tool_name": "job", "tool_input": {"kind": "x"}}]);
        for conditions in [
            // After a part that already holds, after one that does not, and in a later rule.
            r#"["or(param_eq(kind, 'x') || param_eq(size, 'y'))"]"#,
            r#"["param_eq(kind, 'z')", "param_gt(size, 1)"]"#,
            r#"[]
    action: ALLOW
    reason: yes, always
  - name: later
    tool_pattern: job
    conditions: ["param_gt(kind, 1)"]"#,
        ] {
            let rules = format!(
                "version: 1\ndefault_action: ALLOW\nrules:\n  - name: r\n    tool_pattern: job\n    conditions: {conditions}\n    action: ALLOW\n    reason: fine\n"
            );
            let error = ask(&rules, call.clone()).unwrap_err();
            assert!(error.contains("asks about"), "{conditions}\n{error}");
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
