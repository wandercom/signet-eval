"""Tests of the registered command ``signet-decide`` (the decision-service hook).

Runs without Claude Code or Codex.  Every expectation is derived from the
public contract ("Decision-service hook: public contract"), never from an
implementation.  Section names below (Outcomes, Block codes, Settings,
Request, Answer) refer to that contract.

Required environment:

    SIGNET_DECIDE_WRAPPER   path of the registered command (hooks/signet-decide)
    SIGNET_EVAL_BINARY      path of the program the wrapper runs

If either is unset the whole file fails; it never passes vacuously.

    SIGNET_DECIDE_WRAPPER=... SIGNET_EVAL_BINARY=... \
        python3 -m unittest -v tests/test_decision_hook.py

Each test builds its own scratch folder, settings file and pretend decision
service on a Unix socket, and removes them (and every process) afterwards.
Each denial sits beside a positive control in the same fixture, so a command
that blocks everything fails every test here.

Authority: every test is normative (it protects a stated item).
"""

import decimal
import json
import os
import random
import sys
import unittest

# Never leave bytecode (tests/__pycache__) in the tree the tests run from.
sys.dont_write_bytecode = True

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from decision_support import (  # noqa: E402
    MIB, NO, YES, Scratch, answer, clean_env, delayed, drip, http_response,
    parse_block_line, run_command, send_raw, send_then_close, send_then_hang)

WRAPPER = os.environ.get("SIGNET_DECIDE_WRAPPER")
PROGRAM = os.environ.get("SIGNET_EVAL_BINARY")

# Outcomes table, row 2.
CLAUDE_ALLOW = {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                       "permissionDecision": "allow"}}
CLAUDE_ALLOW_TEXT = json.dumps(CLAUDE_ALLOW)

DEFAULT_DEADLINE = 8.0       # "--deadline ... default 8"
DEFAULT_SERVICE_TIMEOUT = 3.0  # "service.timeout_ms: default 3000"
# "A block is reported no later than about one second after the wrapper's
# deadline."  One second is the contract; the half second is this harness's
# own cost, because its clock starts before the command has been started.
LATE = 1.0 + 0.5
# After the command has returned, whatever it started must be gone.  Ending a
# killed process is asynchronous, so the condition is polled for this long.
GONE_WITHIN = 3.0

DROP = object()


def setUpModule():
    missing = [name for name, value in (("SIGNET_DECIDE_WRAPPER", WRAPPER),
                                        ("SIGNET_EVAL_BINARY", PROGRAM)) if not value]
    if missing:
        raise RuntimeError(
            "%s must be set: this file tests the registered command and cannot "
            "pass without it" % " and ".join(missing))
    for name, value in (("SIGNET_DECIDE_WRAPPER", WRAPPER), ("SIGNET_EVAL_BINARY", PROGRAM)):
        if not os.path.isfile(value):
            raise RuntimeError("%s=%r is not a file" % (name, value))


def hook_input(tool_name="Bash", tool_input=DROP, **changes):
    """One PreToolUse hook input.  Made-up values only.

    A keyword set to DROP removes that member; any other value replaces it,
    also for ``tool_name`` and ``tool_input`` (so ``tool_input=None`` is a
    JSON null, not the default).
    """
    data = {
        "session_id": "session-4411",
        "transcript_path": "/scratch/transcripts/session-4411.jsonl",
        "cwd": "/scratch/projects/acme-widgets",
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": {"command": "true"} if tool_input is DROP else tool_input,
        "tool_use_id": "call-0007",
        "model": "example-model-1",
    }
    for key in (changes.pop("drop", ""),):
        data.pop(key, None)
    for key, value in changes.items():
        if value is DROP:
            data.pop(key, None)
        else:
            data[key] = value
    return data


def expected_request(host, action, tool_name="Bash", tool_input=None, person="unknown",
                     model="example-model-1", session_id="session-4411",
                     kind="unknown", ref="", cwd="/scratch/projects/acme-widgets",
                     call_id="call-0007"):
    """The request body, written out from the contract's Request section."""
    return {
        "subject": {"type": "person", "id": person},
        "action": {"name": action},
        "resource": {
            "type": "tool",
            "id": tool_name,
            "properties": {"input": {"command": "true"} if tool_input is None else tool_input},
        },
        "context": {
            "agent": {"program": host, "model": model, "session_id": session_id},
            "instruction_source": {"kind": kind, "ref": ref},
            "cwd": cwd,
            "call_id": call_id,
        },
    }


def same_json(left, right):
    """JSON equality.  ``true`` is not ``1``; ``1`` and ``1.0`` are one number."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if left is None or right is None:
        return left is None and right is None
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if isinstance(left, str) and isinstance(right, str):
        return left == right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(same_json(a, b) for a, b in zip(left, right))
    if isinstance(left, dict) and isinstance(right, dict):
        return (set(left) == set(right)
                and all(same_json(left[key], right[key]) for key in left))
    return False


class HookCase(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.scratch = Scratch()
        self.addCleanup(self.scratch.cleanup)

    # -- arranging --------------------------------------------------------

    def settings_for(self, service, service_extra=None, **top):
        data = {"service": {"socket": service.path}}
        if service_extra:
            data["service"].update(service_extra)
        data.update(top)
        return self.scratch.settings(data)

    def invoke(self, host="claude", stdin=None, settings=None, deadline=None, env=None,
               program=DROP, argv=None, hard_timeout=None):
        if stdin is None:
            stdin = hook_input()
        if not isinstance(stdin, bytes):
            stdin = json.dumps(stdin).encode("utf-8")
        if argv is None:
            argv = ["--host", host]
            if settings is not None:
                argv += ["--settings", settings]
            if deadline is not None:
                argv += ["--deadline", str(deadline)]
        if hard_timeout is None:
            hard_timeout = (DEFAULT_DEADLINE if deadline is None else deadline) + 7.0
        if program is DROP:
            program = PROGRAM
        return run_command(self.scratch, [WRAPPER] + argv, stdin,
                           clean_env(self.scratch, program, env), hard_timeout)

    def ask(self, behaviour, host="claude", service_extra=None, top=None, **invoke):
        """One call against a fresh pretend service.  Returns (result, service)."""
        service = self.scratch.service(behaviour)
        settings = self.settings_for(service, service_extra, **(top or {}))
        result = self.invoke(host=host, settings=settings, **invoke)
        return result, service

    # -- judging ----------------------------------------------------------

    def assertAllowed(self, result, host, on_yes="allow"):
        self.assertEqual(result.exit, 0, "expected a yes: " + result.describe())
        if host == "claude" and on_yes == "allow":
            try:
                shape = json.loads(result.stdout.decode("utf-8"))
            except ValueError:
                self.fail("stdout is not exactly one JSON value: " + result.describe())
            self.assertEqual(shape, CLAUDE_ALLOW, result.describe())
        else:
            self.assertEqual(result.stdout, b"", result.describe())

    def assertBlocked(self, result, code):
        """Exit 2, empty stdout, one stderr line carrying CODE.  Returns DETAIL."""
        self.assertEqual(result.exit, 2, "expected a block: " + result.describe())
        self.assertEqual(result.stdout, b"", "a block prints nothing on stdout: "
                         + result.describe())
        try:
            got, detail = parse_block_line(result.stderr)
        except ValueError as exc:
            self.fail("%s: %s" % (exc, result.describe()))
        self.assertEqual(got, code, result.describe())
        return detail

    def assertOneRequest(self, service):
        self.assertEqual((service.connections, len(service.requests)), (1, 1),
                         "expected exactly one request; service errors: %r" % (service.errors,))

    def yes_control(self, host="claude", **invoke):
        """The positive control: same fixture, the service says yes."""
        result, service = self.ask(answer(YES), host=host, **invoke)
        self.assertAllowed(result, host)
        self.assertOneRequest(service)


# ==========================================================================
# Yes and no
# ==========================================================================


class YesAndNo(HookCase):

    # Outcomes rows 1-3.  Falsifier: a command that prints the Claude shape for
    # codex, prints nothing for claude, or ignores claude.on_yes.
    def test_yes_gives_each_host_its_allow_shape(self):
        for host, top, on_yes in (
                ("codex", {}, "allow"),
                ("claude", {}, "allow"),
                ("claude", {"claude": {"on_yes": "allow"}}, "allow"),
                ("claude", {"claude": {"on_yes": "prompt"}}, "prompt"),
                ("claude", {"claude": {}}, "allow"),
                ("codex", {"claude": {"on_yes": "prompt"}}, "prompt"),
                ("codex", {"claude": {"on_yes": "allow"}}, "allow")):
            with self.subTest(host=host, settings=top):
                result, service = self.ask(answer(YES), host=host, top=top)
                self.assertAllowed(result, host, on_yes)
                self.assertOneRequest(service)

    # Answer: "Other members are ignored except context.reason on a no."
    # Falsifier: a yes refused because the answer carries more than `decision`,
    # or a nested `decision` mistaken for a second top-level one.
    def test_yes_with_other_members_is_still_yes(self):
        for body in (
                {"decision": True, "context": {"reason": "within policy", "id": 7}},
                {"context": {"decision": False}, "decision": True, "extra": [1, {"decision": False}]},
                b'  {\n  "decision"\t:\ttrue\n}\n'):
            with self.subTest(body=body):
                result, _ = self.ask(answer(body), host="claude")
                self.assertAllowed(result, "claude")

    # Block codes: decision-denied; DETAIL is context.reason when a string.
    # Falsifier: a no that lets the call through, or that loses the reason.
    def test_no_blocks_with_the_reason(self):
        for host in ("claude", "codex"):
            with self.subTest(host=host):
                result, service = self.ask(
                    answer({"decision": False,
                            "context": {"reason": "spend limit reached for acme-widgets"}}),
                    host=host)
                detail = self.assertBlocked(result, "decision-denied")
                self.assertEqual(detail, "spend limit reached for acme-widgets")
                self.assertOneRequest(service)
                self.yes_control(host)

    # A no stays a no whatever else the answer says.
    def test_no_is_not_softened_by_other_members(self):
        for body in ({"decision": False, "allow": True, "context": {"decision": True}},
                     {"decision": False, "permissionDecision": "allow"}):
            with self.subTest(body=body):
                result, _ = self.ask(answer(body), host="codex",
                                     top={"claude": {"on_yes": "prompt"}})
                self.assertBlocked(result, "decision-denied")
        self.yes_control("codex")

    # "control characters (including line breaks) removed, at most 300
    # characters, so the stderr line stays one line."
    # Derived: C0 controls and DEL are control characters; a 300-character
    # reason is within "at most 300" and so arrives whole.
    # Falsifier: a reason that splits the stderr line, smuggles an escape
    # sequence to the terminal, or floods it.
    def test_reason_is_cleaned(self):
        exactly_300 = ("budget " * 43)[:300]
        self.assertEqual(len(exactly_300), 300)
        cases = (
            ("first\nsecond\r\nthird\tend\x00\x1b[31mred\x07\x7f", "firstsecondthirdend[31mred"),
            (exactly_300, exactly_300),
            ("r\u00e9sum\u00e9 \u2603 \U0001f600 ok", "r\u00e9sum\u00e9 \u2603 \U0001f600 ok"),
        )
        for reason, cleaned in cases:
            with self.subTest(reason=reason[:30]):
                result, _ = self.ask(answer({"decision": False, "context": {"reason": reason}}))
                self.assertEqual(self.assertBlocked(result, "decision-denied"), cleaned)
        for reason in ("x" * 301, "abcdefghij" * 500, "\u00e9" * 400, "\U0001f600" * 350):
            with self.subTest(long_reason=reason[:5]):
                result, _ = self.ask(answer({"decision": False, "context": {"reason": reason}}))
                detail = self.assertBlocked(result, "decision-denied")
                self.assertIsNotNone(detail)
                self.assertLessEqual(len(detail), 300)
                # Inferred: shortening keeps the start of the reason.
                self.assertEqual(detail[:200], reason[:200])
        self.yes_control()

    # "DETAIL is the service's context.reason when it is a string": any other
    # reason is still a plain no.  Only the code is judged.
    def test_no_without_a_string_reason_still_blocks(self):
        for body in ({"decision": False},
                     {"decision": False, "context": {}},
                     {"decision": False, "context": {"reason": 7}},
                     {"decision": False, "context": {"reason": None}},
                     {"decision": False, "context": {"reason": {"text": "no"}}},
                     {"decision": False, "context": ["reason"]},
                     {"decision": False, "context": "reason"}):
            with self.subTest(body=body):
                result, _ = self.ask(answer(body))
                self.assertBlocked(result, "decision-denied")
        self.yes_control()


# ==========================================================================
# The request the service received
# ==========================================================================


class TheRequest(HookCase):

    # Request: "POST <service.path>, Content-Type: application/json,
    # Content-Length set, Connection: close", HTTP/1.1; one request per call.
    def test_request_line_and_headers(self):
        for extra, path in (({}, "/access/v1/evaluation"),
                            ({"path": "/acme/decide/v9"}, "/acme/decide/v9")):
            with self.subTest(path=path):
                result, service = self.ask(answer(YES), service_extra=extra)
                self.assertAllowed(result, "claude")
                self.assertOneRequest(service)
                request = service.requests[0]
                self.assertTrue(request.complete, request)
                self.assertEqual((request.method, request.target, request.version),
                                 ("POST", path, "HTTP/1.1"))
                self.assertEqual(request.header("Content-Length"), [str(len(request.body))])
                self.assertEqual(len(request.header("Content-Type")), 1)
                media = request.header("Content-Type")[0].split(";")[0].strip().lower()
                self.assertEqual(media, "application/json")
                self.assertEqual([v.lower() for v in request.header("Connection")], ["close"])

    # Request body, whole: person, agent and instruction source are three
    # separate objects, each with its own distinct value.
    # Falsifier: the person written into the agent, the instruction source
    # folded into the subject, a field renamed or missing.
    def test_body_keeps_person_agent_and_source_apart(self):
        top = {"person": "person-ada-example",
               "instruction_source": {"kind": "ticket", "ref": "EXAMPLE-42 tidy the widgets"}}
        for host in ("claude", "codex"):
            with self.subTest(host=host):
                result, service = self.ask(answer(YES), host=host, top=top)
                self.assertAllowed(result, host)
                self.assertOneRequest(service)
                want = expected_request(host, "shell", person="person-ada-example",
                                        kind="ticket", ref="EXAMPLE-42 tidy the widgets")
                got = service.requests[0].json()
                self.assertTrue(same_json(got, want), "got %r\nwant %r" % (got, want))

    # "`unknown` and empty defaults when values are missing", and "never
    # decides because one is missing": the call still goes to the service and
    # its yes still stands.
    def test_defaults_when_values_are_missing(self):
        stdin = hook_input(model=DROP, session_id=DROP, cwd=DROP, tool_use_id=DROP)
        for host in ("claude", "codex"):
            with self.subTest(host=host):
                result, service = self.ask(answer(YES), host=host, stdin=stdin)
                self.assertAllowed(result, host)
                self.assertOneRequest(service)
                want = expected_request(host, "shell", person="unknown", model="unknown",
                                        session_id="unknown", kind="unknown", ref="",
                                        cwd="", call_id="")
                got = service.requests[0].json()
                self.assertTrue(same_json(got, want), "got %r\nwant %r" % (got, want))

    # action.name: the contract's table, row by row.  Every call is sent.
    # `bash` and `shell` are "every other tool name".
    def test_action_name_for_shell_edit_and_unknown_tools(self):
        table = (
            ("claude", "Bash", "shell"),
            ("codex", "Bash", "shell"),
            ("claude", "Edit", "edit"),
            ("claude", "Write", "edit"),
            ("claude", "MultiEdit", "edit"),
            ("claude", "NotebookEdit", "edit"),
            ("codex", "apply_patch", "edit"),
            ("claude", "Read", "unknown"),
            ("claude", "WebFetch", "unknown"),
            ("claude", "mcp__acme-docs__search", "unknown"),
            ("claude", "ToolThatDoesNotExistYet", "unknown"),
            ("claude", "bash", "unknown"),
            ("codex", "shell", "unknown"),
            ("codex", "mcp__acme-docs__search", "unknown"),
            ("codex", "view_image", "unknown"),
        )
        for host, tool, action in table:
            with self.subTest(host=host, tool=tool):
                tool_input = {"target": "widgets/%s.txt" % tool}
                result, service = self.ask(answer(YES), host=host,
                                           stdin=hook_input(tool, tool_input))
                self.assertAllowed(result, host)
                self.assertOneRequest(service)
                got = service.requests[0].json()
                want = expected_request(host, action, tool, tool_input)
                self.assertTrue(same_json(got, want), "got %r\nwant %r" % (got, want))

    # "Every tool call is sent.  None is skipped, and none is answered without
    # asking."  Falsifier: a harmless-looking or unrecognised tool waved
    # through without (or against) the service.
    def test_no_tool_is_let_through_unasked(self):
        for host, tool in (("claude", "Read"), ("claude", "mcp__acme-docs__search"),
                           ("claude", "ToolThatDoesNotExistYet"), ("codex", "view_image"),
                           ("codex", "apply_patch"), ("claude", "Bash")):
            with self.subTest(host=host, tool=tool):
                result, service = self.ask(answer(NO), host=host,
                                           stdin=hook_input(tool, {"x": 1}))
                self.assertBlocked(result, "decision-denied")
                self.assertOneRequest(service)
                self.assertEqual(service.requests[0].json()["resource"]["id"], tool)
        self.yes_control()

    # "tool_name exactly as the host sent it" and "tool_input exactly as the
    # host sent it".  Falsifier: an input re-encoded with loss (a large integer
    # rounded, a character dropped, an empty value removed), or a member of the
    # input mistaken for part of the request.
    def test_tool_name_and_input_pass_through_unchanged(self):
        deep = {"leaf": [None, True, 0]}
        for _ in range(40):
            deep = {"d": [deep]}
        tool_input = {
            "command": "printf '%s\\n' \"two words\" 'single' \\\\ && echo $HOME | tr a-z A-Z # \u00fc \u2603 \U0001f600",
            "empty_string": "", "empty_object": {}, "empty_array": [], "nothing": None,
            "yes": True, "no": False, "zero": 0, "negative": -17,
            "beyond_double_precision": 9007199254740993,
            "quarter": 0.25,
            "": "empty key",
            "controls": "tab\there\nline\rreturn\x00nul\x1bescape\x7f",
            "\u043a\u043b\u044e\u0447": "\u0437\u043d\u0430\u0447\u0435\u043d\u0438\u0435",
            "markup": "<script>alert('&amp;')</script> </tool_input>",
            "slashes": "a/b\\c\\/d",
            "decision": True,
            "subject": {"type": "person", "id": "someone-else"},
            "context": {"agent": {"program": "other"}},
            "deep": deep,
        }
        tool_name = "mcp__acme-docs__search.v2 (b\u00eata)"
        for ensure_ascii in (True, False):
            with self.subTest(ensure_ascii=ensure_ascii):
                stdin = json.dumps(hook_input(tool_name, tool_input),
                                   ensure_ascii=ensure_ascii, indent=2).encode("utf-8") + b"\n"
                result, service = self.ask(answer(YES), host="codex", stdin=stdin)
                self.assertAllowed(result, "codex")
                self.assertOneRequest(service)
                got = service.requests[0].json()
                want = expected_request("codex", "unknown", tool_name, tool_input)
                self.assertTrue(same_json(got, want), "got %r\nwant %r" % (got, want))

    # The same rule as a property over generated inputs (round trip).  The seed
    # is fixed, so a failing case is reproduced by its index.
    def test_generated_inputs_pass_through_unchanged(self):
        seed = 20261228
        rng = random.Random(seed)
        alphabet = ["a", "Z", "0", " ", "\"", "\\", "/", "'", "\n", "\t", "\x00", "\x1f",
                    "\u00e9", "\u2028", "\u4e2d", "\U0001f9ea", "{", "}", "[", "]", ":", ",", "$"]

        def text():
            return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))

        def value(depth):
            kind = rng.randint(0, 8 if depth < 4 else 5)
            if kind == 0:
                return None
            if kind == 1:
                return rng.choice([True, False])
            if kind == 2:
                return rng.randint(-(2 ** 62), 2 ** 62)
            if kind == 3:
                return rng.randint(-10 ** 6, 10 ** 6) / 8.0
            if kind in (4, 5):
                return text()
            if kind in (6, 7):
                return [value(depth + 1) for _ in range(rng.randint(0, 4))]
            return dict((text(), value(depth + 1)) for _ in range(rng.randint(0, 4)))

        for index in range(25):
            tool_input = dict((text(), value(0)) for _ in range(rng.randint(0, 5)))
            tool_name = text().strip() or "T"
            if tool_name in ("Bash", "Edit", "Write", "MultiEdit", "NotebookEdit", "apply_patch"):
                tool_name += "_"
            with self.subTest(seed=seed, index=index):
                result, service = self.ask(answer(YES), host="claude",
                                           stdin=hook_input(tool_name, tool_input))
                self.assertAllowed(result, "claude")
                self.assertOneRequest(service)
                got = service.requests[0].json()
                want = expected_request("claude", "unknown", tool_name, tool_input)
                self.assertTrue(same_json(got, want), "got %r\nwant %r" % (got, want))

    # Contract additions: "resource.properties.input carries the same JSON
    # value the host sent ...; an input the hook cannot forward without
    # changing a value is input-unreadable, never forwarded altered."
    # For a number that a common number type cannot hold exactly, exactly two
    # outcomes are right: the same number reaches the service, or the call is
    # input-unreadable.  The service would say yes.
    # Falsifier: 1e400 forwarded as Infinity, null or a huge finite number; a
    # 40-digit integer forwarded rounded; a long decimal forwarded shortened.
    def test_a_number_is_forwarded_exactly_or_the_call_is_refused(self):
        def refuse_constant(name):
            raise ValueError("not a JSON number: " + name)

        def number_sent(request):
            body = json.loads(request.body.decode("utf-8"), parse_int=decimal.Decimal,
                              parse_float=decimal.Decimal, parse_constant=refuse_constant)
            return body["resource"]["properties"]["input"]["n"]

        template = json.dumps(hook_input("Bash", {"command": "true", "n": "NUMBER-HERE"}))
        hard = ("1234567890123456789012345678901234567890",
                "-1234567890123456789012345678901234567890",
                "1e400", "-1e400", "1e-400",
                "0.1234567890123456789012345678901234567890")
        plain = ("12345", "-17", "0.25", "0")
        for host in ("claude", "codex"):
            for literal in hard + plain:
                with self.subTest(number=literal, host=host):
                    stdin = template.replace('"NUMBER-HERE"', literal).encode("utf-8")
                    self.assertEqual(json.loads(stdin.decode())["tool_input"]["command"], "true")
                    result, service = self.ask(answer(YES), host=host, stdin=stdin)
                    want = decimal.Decimal(literal)
                    for request in service.requests:
                        try:
                            got = number_sent(request)
                        except (ValueError, KeyError, TypeError) as exc:
                            self.fail("the number was forwarded as something else (%s): %r"
                                      % (exc, request.body[-200:]))
                        self.assertIsInstance(got, decimal.Decimal, request.body[-200:])
                        self.assertEqual(got, want, "forwarded as a different value")
                    if literal in plain or result.exit == 0:
                        # Control rows must go through; a hard row that is
                        # allowed must have been asked about, exactly.
                        self.assertAllowed(result, host)
                        self.assertOneRequest(service)
                    else:
                        self.assertBlocked(result, "input-unreadable")


# ==========================================================================
# Settings
# ==========================================================================


class Settings(HookCase):

    def body_for(self, top, env=None, host="claude"):
        result, service = self.ask(answer(YES), host=host, top=top, env=env)
        self.assertAllowed(result, host)
        self.assertOneRequest(service)
        return service.requests[0].json()

    # "The environment variables ... override the file when set and non-empty".
    # Falsifier: the file winning over the environment, an empty variable
    # wiping the file's value, or one variable feeding another field.
    def test_environment_overrides_the_file(self):
        top = {"person": "file-person", "instruction_source": {"kind": "file-kind", "ref": "file ref"}}
        env_all = {"SIGNET_DECISION_PERSON": "env-person",
                   "SIGNET_DECISION_SOURCE_KIND": "env-kind",
                   "SIGNET_DECISION_SOURCE_REF": "env ref: EXAMPLE-9"}
        cases = (
            ("file only", top, {}, ("file-person", "file-kind", "file ref")),
            ("all from environment", top, env_all, ("env-person", "env-kind", "env ref: EXAMPLE-9")),
            ("environment without file values", {}, env_all,
             ("env-person", "env-kind", "env ref: EXAMPLE-9")),
            ("person only", top, {"SIGNET_DECISION_PERSON": "env-person"},
             ("env-person", "file-kind", "file ref")),
            ("kind only", top, {"SIGNET_DECISION_SOURCE_KIND": "env-kind"},
             ("file-person", "env-kind", "file ref")),
            ("ref only", top, {"SIGNET_DECISION_SOURCE_REF": "env ref"},
             ("file-person", "file-kind", "env ref")),
            ("empty variables do not override", top,
             {"SIGNET_DECISION_PERSON": "", "SIGNET_DECISION_SOURCE_KIND": "",
              "SIGNET_DECISION_SOURCE_REF": ""}, ("file-person", "file-kind", "file ref")),
            ("empty variables, no file values", {},
             {"SIGNET_DECISION_PERSON": "", "SIGNET_DECISION_SOURCE_KIND": "",
              "SIGNET_DECISION_SOURCE_REF": ""}, ("unknown", "unknown", "")),
            ("kind in file, ref missing", {"instruction_source": {"kind": "file-kind"}}, {},
             ("unknown", "file-kind", "")),
        )
        for name, file_top, env, (person, kind, ref) in cases:
            with self.subTest(name):
                got = self.body_for(file_top, env, host="codex")
                want = expected_request("codex", "shell", person=person, kind=kind, ref=ref)
                self.assertTrue(same_json(got, want), "got %r\nwant %r" % (got, want))

    # "Location, first that applies: --settings FILE; SIGNET_DECISION_SETTINGS;
    # $HOME/.signet/decision.json."  Three services, one per location: the one
    # that receives the request shows which file was used.
    def test_settings_location_order(self):
        by_flag = self.scratch.service(answer(YES))
        by_env = self.scratch.service(answer(YES))
        by_home = self.scratch.service(answer(YES))
        flag_file = self.settings_for(by_flag)
        env_file = self.settings_for(by_env)
        self.scratch.write(os.path.join(self.scratch.home, ".signet", "decision.json"),
                           {"service": {"socket": by_home.path}})
        env = {"SIGNET_DECISION_SETTINGS": env_file}

        result = self.invoke(settings=flag_file, env=env)
        self.assertAllowed(result, "claude")
        self.assertEqual((by_flag.connections, by_env.connections, by_home.connections), (1, 0, 0))

        result = self.invoke(env=env)
        self.assertAllowed(result, "claude")
        self.assertEqual((by_flag.connections, by_env.connections, by_home.connections), (1, 1, 0))

        result = self.invoke()
        self.assertAllowed(result, "claude")
        self.assertEqual((by_flag.connections, by_env.connections, by_home.connections), (1, 1, 1))

    # No settings anywhere: "There is no default service address."
    def test_no_settings_file_anywhere_blocks(self):
        self.assertBlocked(self.invoke(), "settings-unreadable")
        self.yes_control()

    # Block codes: settings-unreadable.  Each broken file is the working file
    # with one fault, and names a service that would say yes.
    # Falsifier: a broken or half-valid settings file treated as usable.
    def test_unreadable_settings_block(self):
        service = self.scratch.service(answer(YES))
        good = {"service": {"socket": service.path}}

        def with_service(**extra):
            return {"service": dict(good["service"], **extra)}

        broken = (
            ("not JSON", b'{"service": {"socket": '),
            ("empty file", b""),
            ("an array", json.dumps([good]).encode()),
            ("a string", json.dumps(service.path).encode()),
            ("null", b"null"),
            ("service is a string", {"service": service.path}),
            ("socket is a number", {"service": {"socket": 7}}),
            ("path is a number", with_service(path=7)),
            ("timeout is a string", with_service(timeout_ms="3000")),
            ("timeout is zero", with_service(timeout_ms=0)),
            ("timeout is negative", with_service(timeout_ms=-500)),
            ("timeout is a fraction", with_service(timeout_ms=2500.5)),
            ("timeout is a boolean", with_service(timeout_ms=True)),
            ("person is a number", dict(good, person=7)),
            ("instruction_source is a string", dict(good, instruction_source="ticket")),
            ("kind is a number", dict(good, instruction_source={"kind": 7})),
            ("ref is a list", dict(good, instruction_source={"ref": ["EXAMPLE-1"]})),
            ("claude is a string", dict(good, claude="allow")),
            ("on_yes is unknown", dict(good, claude={"on_yes": "always"})),
            ("on_yes has the wrong case", dict(good, claude={"on_yes": "Allow"})),
            ("on_yes is a boolean", dict(good, claude={"on_yes": True})),
        )
        for name, content in broken:
            with self.subTest(name):
                result = self.invoke(settings=self.scratch.settings(content))
                self.assertBlocked(result, "settings-unreadable")
        with self.subTest("missing file"):
            result = self.invoke(settings=self.scratch.path("no-such-settings.json"))
            self.assertBlocked(result, "settings-unreadable")
        with self.subTest("a folder"):
            result = self.invoke(settings=self.scratch.home)
            self.assertBlocked(result, "settings-unreadable")
        with self.subTest("no read permission"):
            if os.geteuid() == 0:
                self.skipTest("file permissions do not bind the superuser")
            locked = self.scratch.settings(good)
            os.chmod(locked, 0)
            self.assertBlocked(self.invoke(settings=locked), "settings-unreadable")
        self.assertEqual(service.connections, 0, "a broken settings file reached the service")
        # Positive controls: the unbroken file, and the same file with every
        # optional key valid plus a key the contract does not know.
        result = self.invoke(settings=self.scratch.settings(good))
        self.assertAllowed(result, "claude")
        full = {"service": {"socket": service.path, "path": "/access/v1/evaluation",
                            "timeout_ms": 3000},
                "person": "p", "instruction_source": {"kind": "k", "ref": "r"},
                "claude": {"on_yes": "allow"}, "notes": {"owner": "example"}}
        result = self.invoke(settings=self.scratch.settings(full))
        self.assertAllowed(result, "claude")
        self.assertEqual(service.connections, 2)

    # Contract as amended (Validator review 4): `service.socket` must be an
    # absolute path; a relative one is settings-unreadable, also when a service
    # that would say yes listens at that path relative to the folder the
    # command runs in.  Falsifier: the working folder deciding which service
    # is asked.
    def test_relative_socket_path_is_refused(self):
        service = self.scratch.service(answer(YES))
        folder, name = os.path.split(service.path)
        self.assertEqual(folder, self.scratch.root)  # the command's working folder
        for relative in (name, "./" + name, "home/../" + name):
            for host in ("claude", "codex"):
                with self.subTest(socket=relative, host=host):
                    settings = self.scratch.settings({"service": {"socket": relative}})
                    self.assertBlocked(self.invoke(host=host, settings=settings),
                                       "settings-unreadable")
        self.assertEqual(service.connections, 0, "a relative socket path reached the service")
        # Positive control: the same service by its absolute path.
        result = self.invoke(settings=self.settings_for(service))
        self.assertAllowed(result, "claude")
        self.assertOneRequest(service)

    # Contract additions: "A settings file larger than 1 MiB is
    # settings-unreadable."  The file is valid and names a service that says
    # yes; the padding sits in a member the contract does not know.
    # Falsifier: a size limit that is missing, or set so low that an
    # ordinary large file is refused.
    def test_settings_size_limit(self):
        service = self.scratch.service(answer(YES))

        def settings_of_size(size):
            base = {"service": {"socket": service.path}, "notes": ""}
            data = json.dumps(dict(base, notes="n" * (size - len(json.dumps(base))))).encode()
            self.assertEqual(len(data), size)
            return self.scratch.settings(data)

        for host in ("claude", "codex"):
            with self.subTest("just over 1 MiB", host=host):
                result = self.invoke(host=host, settings=settings_of_size(MIB + 1))
                self.assertBlocked(result, "settings-unreadable")
        self.assertEqual(service.connections, 0, "an oversized settings file reached the service")
        # Positive control: the same file two bytes shorter is read.
        result = self.invoke(settings=settings_of_size(MIB - 1))
        self.assertAllowed(result, "claude")
        self.assertOneRequest(service)

    # Block codes: no-service-address.  "service.socket: required ... No default."
    def test_settings_without_a_socket_block(self):
        for content in ({}, {"service": {}},
                        {"service": {"path": "/access/v1/evaluation", "timeout_ms": 500}},
                        {"person": "person-ada-example", "claude": {"on_yes": "allow"}}):
            for host in ("claude", "codex"):
                with self.subTest(content=content, host=host):
                    result = self.invoke(host=host, settings=self.scratch.settings(content))
                    self.assertBlocked(result, "no-service-address")
        self.yes_control()


# ==========================================================================
# Hook input and arguments
# ==========================================================================


class InputAndArguments(HookCase):

    # Block codes: input-unreadable.  The service would say yes to all of it.
    # Falsifier: a malformed or foreign event treated as an allowed tool call.
    def test_unreadable_input_blocks(self):
        good = hook_input()
        bad = (
            ("empty", b""),
            ("whitespace", b"  \n"),
            ("not JSON", b"tool_name=Bash"),
            ("cut off", json.dumps(good).encode()[:-9]),
            ("an array", json.dumps([good]).encode()),
            ("a string", b'"PreToolUse"'),
            ("two objects", json.dumps(good).encode() + b"\n" + json.dumps(good).encode()),
            ("another event", hook_input(hook_event_name="PostToolUse")),
            ("event in the wrong case", hook_input(hook_event_name="pretooluse")),
            ("no event", hook_input(hook_event_name=DROP)),
            ("event is a number", hook_input(hook_event_name=1)),
            ("no tool name", hook_input(drop="tool_name")),
            ("empty tool name", hook_input(tool_name="")),
            ("tool name is a number", hook_input(tool_name=7)),
            ("tool name is null", hook_input(tool_name=None)),
            ("tool name is a list", hook_input(tool_name=["Bash"])),
            ("no tool input", hook_input(drop="tool_input")),
            ("tool input is a string", hook_input(tool_input="true")),
            ("tool input is a list", hook_input(tool_input=["true"])),
            ("tool input is null", hook_input(tool_input=None)),
            ("tool input is a number", hook_input(tool_input=0)),
        )
        service = self.scratch.service(answer(YES))
        settings = self.settings_for(service)
        for host in ("claude", "codex"):
            for name, stdin in bad:
                with self.subTest(name, host=host):
                    result = self.invoke(host=host, settings=settings, stdin=stdin)
                    self.assertBlocked(result, "input-unreadable")
        # Positive control in the same fixture.
        for host in ("claude", "codex"):
            result = self.invoke(host=host, settings=settings,
                                 stdin=json.dumps(good).encode() + b"\n")
            self.assertAllowed(result, host)

    # Contract additions: "The hook input ... must ... be valid UTF-8 as a
    # whole; otherwise input-unreadable."  The bad bytes sit in a member the
    # request never uses, so a hook that only decodes what it needs would
    # let the call through.  The service would say yes.
    INVALID_UTF8 = (("a byte that is never valid", b"\xff"),
                    ("a sequence cut short", b"\xc3"),
                    ("an overlong form", b"\xc0\xaf"),
                    ("an encoded surrogate", b"\xed\xa0\x80"))

    def test_input_that_is_not_utf8_anywhere_blocks(self):
        service = self.scratch.service(answer(YES))
        settings = self.settings_for(service)
        templates = (
            ("transcript_path", json.dumps(hook_input(transcript_path="/scratch/t-MARK.jsonl"))),
            ("a member the contract does not know", json.dumps(hook_input(notes="note MARK"))),
        )
        for member, template in templates:
            self.assertEqual(template.count("MARK"), 1)
            for name, bad in self.INVALID_UTF8:
                with self.subTest(name, member=member):
                    stdin = template.encode("utf-8").replace(b"MARK", bad)
                    self.assertRaises(UnicodeDecodeError, stdin.decode, "utf-8")
                    result = self.invoke(settings=settings, stdin=stdin)
                    self.assertBlocked(result, "input-unreadable")
            # Positive control: valid non-ASCII UTF-8 in the same place.
            with self.subTest("control", member=member):
                stdin = template.encode("utf-8").replace(b"MARK", "\u00e9\u2603".encode("utf-8"))
                result = self.invoke(settings=settings, stdin=stdin)
                self.assertAllowed(result, "claude")

    # "or it is larger than 2 MiB".  Derived edge: exactly 2 MiB is not larger
    # and is asked about, whole; one byte more is refused.
    def test_input_size_limit(self):
        def input_of_size(size):
            base = len(json.dumps(hook_input("Write", {"content": ""})).encode())
            data = json.dumps(hook_input("Write", {"content": "w" * (size - base)})).encode()
            self.assertEqual(len(data), size)
            return data

        result, service = self.ask(answer(YES), stdin=input_of_size(2 * MIB))
        self.assertAllowed(result, "claude")
        self.assertOneRequest(service)
        sent = service.requests[0].json()["resource"]["properties"]["input"]["content"]
        self.assertEqual(len(sent), 2 * MIB - len(json.dumps(hook_input("Write", {"content": ""}))))
        self.assertEqual(set(sent), {"w"})

        result, service = self.ask(answer(YES), stdin=input_of_size(2 * MIB + 1))
        self.assertBlocked(result, "input-unreadable")

    # Block codes: usage.  Settings come from the environment and name a
    # service that says yes, so only the arguments are at fault.
    def test_bad_arguments_block(self):
        service = self.scratch.service(answer(YES))
        settings = self.settings_for(service)
        env = {"SIGNET_DECISION_SETTINGS": settings}
        for argv in ([],
                     ["--settings", settings],
                     ["--deadline", "2"],
                     ["--host"],
                     ["--host", "gemini"],
                     ["--host", ""],
                     ["--host", "claude,codex"],
                     ["--host", "claude", "--deadline", "soon"],
                     ["--host", "claude", "--deadline"],
                     ["--host", "claude", "--settings"],
                     ["--host", "claude", "--no-such-option"],
                     ["--host", "claude", "stray-argument"]):
            with self.subTest(argv=argv):
                self.assertBlocked(self.invoke(argv=argv, env=env), "usage")
        self.assertEqual(service.connections, 0)
        for host in ("claude", "codex"):
            result = self.invoke(argv=["--host", host], env=env)
            self.assertAllowed(result, host)


# ==========================================================================
# Service failures
# ==========================================================================


class ServiceFailures(HookCase):

    # Block codes: service-unreachable ("The socket cannot be connected to").
    def test_service_not_listening_blocks(self):
        stale = self.scratch.service(answer(YES), accept=False)
        stale._listener.close()  # the socket file stays, nobody listens
        plain_file = self.scratch.write("plain-file.sock", b"not a socket")
        for name, socket_path in (("no such path", self.scratch.path("absent.sock")),
                                  ("stale socket file", stale.path),
                                  ("a plain file", plain_file),
                                  ("a folder", self.scratch.home)):
            for host in ("claude", "codex"):
                with self.subTest(name, host=host):
                    settings = self.scratch.settings({"service": {"socket": socket_path}})
                    result = self.invoke(host=host, settings=settings)
                    self.assertBlocked(result, "service-unreachable")
        self.yes_control("claude")
        self.yes_control("codex")

    # Block codes: service-bad-answer.  Every row differs from a real yes in
    # one respect.  Falsifier: an answer accepted because it "looks like" yes
    # (truthy decision, yes text in a failed status, a prefix of a yes).
    def test_bad_answers_block(self):
        yes = json.dumps(YES).encode()
        big = json.dumps({"decision": True, "pad": "p" * MIB}).encode()
        head_only = http_response(YES)[:-len(yes)]
        rows = (
            ("status 500 with a yes body", answer(YES, status=500, reason="Internal Server Error")),
            ("status 201 with a yes body", answer(YES, status=201, reason="Created")),
            ("status 403 with a yes body", answer(YES, status=403, reason="Forbidden")),
            ("status 404", answer({"error": "no route"}, status=404, reason="Not Found")),
            ("not JSON", answer(b"yes")),
            ("empty body", answer(b"")),
            ("a JSON array", answer([True])),
            ("a bare true", answer(b"true")),
            ("a JSON string", answer(b'"{\\"decision\\": true}"')),
            ("decision is the string true", answer({"decision": "true"})),
            ("decision is the string yes", answer({"decision": "yes"})),
            ("decision is the number 1", answer({"decision": 1})),
            ("decision is the number 0", answer({"decision": 0})),
            ("decision is null", answer({"decision": None})),
            ("decision is an object", answer({"decision": {"decision": True}})),
            ("decision is missing", answer({"allowed": True, "context": {"decision": True}})),
            ("wrong letter case", answer({"Decision": True})),
            ("decision twice, both true", answer(b'{"decision": true, "decision": true}')),
            ("decision twice, false then true", answer(b'{"decision": false, "decision": true}')),
            ("decision twice, true then false", answer(b'{"decision": true, "x": 1, "decision": false}')),
            ("JSON cut off", answer(b'{"decision": tr')),
            ("yes followed by rubbish", answer(b'{"decision": true} trailing')),
            ("shorter than declared, then closed", answer(YES, declared_length=len(yes) + 40)),
            ("body over 1 MiB", answer(big)),
            ("closed before any byte", send_then_close(b"")),
            ("closed inside the status line", send_then_close(b"HTTP/1.1 2")),
            ("closed after the headers", send_then_close(head_only)),
            ("closed inside the body", send_then_close(head_only + yes[:9])),
            ("not HTTP at all", send_then_close(yes + b"\n")),
        )
        self.assertGreater(len(big), MIB)
        for host in ("claude", "codex"):
            for name, behaviour in rows:
                with self.subTest(name, host=host):
                    result, service = self.ask(behaviour, host=host)
                    self.assertBlocked(result, "service-bad-answer")
                    # "No retries: one request per tool call."
                    self.assertOneRequest(service)
            self.yes_control(host)

    # Contract additions: "the answer body must ... be valid UTF-8 as a
    # whole; otherwise ... service-bad-answer."  The answer says yes and the
    # bad bytes sit in a member that is otherwise ignored.
    # Falsifier: a hook that reads `decision` out of bytes it cannot decode.
    def test_answer_that_is_not_utf8_anywhere_blocks(self):
        template = json.dumps({"decision": True, "note": "MARK"}).encode("utf-8")
        for name, bad in InputAndArguments.INVALID_UTF8:
            with self.subTest(name):
                body = template.replace(b"MARK", bad)
                self.assertRaises(UnicodeDecodeError, body.decode, "utf-8")
                result, service = self.ask(answer(body))
                self.assertBlocked(result, "service-bad-answer")
                self.assertOneRequest(service)
        # Positive control: valid non-ASCII UTF-8 in the same member.
        result, service = self.ask(answer(template.replace(b"MARK", "\u00e9\u2603".encode("utf-8"))))
        self.assertAllowed(result, "claude")
        self.assertOneRequest(service)

    # Contract as amended (Validator review 4): the body may be framed by
    # Content-Length, by `Transfer-Encoding: chunked`, or by the connection
    # closing, and a well-formed yes in each is a yes.  Framing that cannot be
    # fully parsed is service-bad-answer even when the bytes contain a yes.
    # Contract additions: a valid chunk extension after a chunk size (;name or
    # ;name=value) is accepted and ignored; Transfer-Encoding on an HTTP/1.0
    # answer is service-bad-answer (its control is the same bytes as HTTP/1.1,
    # the "chunked" row).
    # Falsifier: a hook that finds a yes by looking for it in the bytes, or
    # that refuses a service which frames its answer another valid way.
    def test_answer_framing(self):
        yes = json.dumps(YES).encode()
        status = b"HTTP/1.1 200 OK\r\n"
        kind = b"Content-Type: application/json\r\n"
        close = b"Connection: close\r\n"
        length = b"Content-Length: %d\r\n" % len(yes)
        chunked = b"Transfer-Encoding: chunked\r\n"
        first, second = yes[:7], yes[7:]
        chunks = (b"%x\r\n" % len(first) + first + b"\r\n"
                  + b"%x\r\n" % len(second) + second + b"\r\n")
        good = (
            ("Content-Length", status + kind + length + close + b"\r\n" + yes),
            ("chunked", status + kind + chunked + close + b"\r\n" + chunks + b"0\r\n\r\n"),
            ("chunked with a trailer",
             status + kind + chunked + close + b"\r\n" + chunks + b"0\r\nX-Checked: yes\r\n\r\n"),
            ("ended by the connection closing", status + kind + close + b"\r\n" + yes),
            ("chunked with a chunk extension, ;name",
             status + kind + chunked + close + b"\r\n"
             + b"%x;checked\r\n" % len(yes) + yes + b"\r\n0\r\n\r\n"),
            ("chunked with a chunk extension, ;name=value",
             status + kind + chunked + close + b"\r\n"
             + b"%x;part=1\r\n" % len(first) + first + b"\r\n"
             + b"%x;part=2\r\n" % len(second) + second + b"\r\n0;last=yes\r\n\r\n"),
        )
        bad = (
            ("status line without a numeric status", b"HTTP/1.1 OK 200\r\n" + kind + length + close + b"\r\n" + yes),
            ("status line without a version", b"200 OK\r\n" + kind + length + close + b"\r\n" + yes),
            ("header line without a colon",
             status + b"Content-Type application/json\r\n" + length + close + b"\r\n" + yes),
            ("Content-Length and chunked together",
             status + kind + length + chunked + close + b"\r\n" + chunks + b"0\r\n\r\n"),
            ("Content-Length repeated", status + kind + length + length + close + b"\r\n" + yes),
            ("Content-Length repeated with another value",
             status + kind + length + b"Content-Length: 5\r\n" + close + b"\r\n" + yes),
            ("Content-Length not a number",
             status + kind + b"Content-Length: seventeen\r\n" + close + b"\r\n" + yes),
            ("Content-Length with trailing letters",
             status + kind + b"Content-Length: %dx\r\n" % len(yes) + close + b"\r\n" + yes),
            ("chunk size not hexadecimal",
             status + kind + chunked + close + b"\r\n" + b"zz\r\n" + yes + b"\r\n0\r\n\r\n"),
            ("chunk not followed by its line end",
             status + kind + chunked + close + b"\r\n"
             + b"%x\r\n" % len(yes) + yes + b"XX0\r\n\r\n"),
            ("Transfer-Encoding: chunked on an HTTP/1.0 answer",
             b"HTTP/1.0 200 OK\r\n" + kind + chunked + close + b"\r\n" + chunks + b"0\r\n\r\n"),
            ("trailer line without a colon",
             status + kind + chunked + close + b"\r\n" + chunks + b"0\r\nnot a trailer\r\n\r\n"),
        )
        for host in ("claude", "codex"):
            for name, data in good:
                with self.subTest("yes: " + name, host=host):
                    result, service = self.ask(send_raw(data), host=host)
                    self.assertAllowed(result, host)
                    self.assertOneRequest(service)
            for name, data in bad:
                with self.subTest("bad: " + name, host=host):
                    result, service = self.ask(send_raw(data), host=host)
                    self.assertBlocked(result, "service-bad-answer")
                    self.assertOneRequest(service)

    # Derived edge of "a body over 1 MiB": a body of exactly 1 MiB is not over.
    def test_answer_of_exactly_one_mebibyte_is_read(self):
        frame = len(json.dumps({"decision": True, "pad": ""}).encode())
        body = json.dumps({"decision": True, "pad": "p" * (MIB - frame)}).encode()
        self.assertEqual(len(body), MIB)
        result, service = self.ask(answer(body))
        self.assertAllowed(result, "claude")
        self.assertOneRequest(service)
        result, service = self.ask(answer(body[:-2] + b'p"}'))
        self.assertBlocked(result, "service-bad-answer")

    # Block codes: service-timeout ("did not give a complete answer within
    # service.timeout_ms"), for a hang before the answer and inside it.
    # Derived: the block cannot come before timeout_ms has passed, and since
    # it is not hook-timeout it comes inside the deadline.
    # Falsifier: a hung service that stalls the tool call or lets it through;
    # a limit that only restarts on every byte (the trickle).
    def test_hanging_service_blocks_in_time(self):
        yes = json.dumps(YES).encode()
        head_only = http_response(YES)[:-len(yes)]
        rows = (
            ("silent after the request", send_then_hang()),
            ("hangs inside the status line", send_then_hang(b"HTTP/1.1 200")),
            ("hangs after the headers", send_then_hang(head_only)),
            ("hangs inside the body", send_then_hang(head_only + yes[:12])),
            ("whole yes body, declared longer", send_then_hang(http_response(YES, declared_length=len(yes) + 5))),
            ("trickles forever", drip()),
        )
        timeout_ms, deadline = 400, 4.0
        for host in ("claude", "codex"):
            for name, behaviour in rows:
                with self.subTest(name, host=host):
                    result, service = self.ask(behaviour, host=host, deadline=deadline,
                                               service_extra={"timeout_ms": timeout_ms})
                    self.assertBlocked(result, "service-timeout")
                    self.assertGreaterEqual(result.elapsed, timeout_ms / 1000.0, result.describe())
                    self.assertLessEqual(result.elapsed, deadline + LATE, result.describe())
                    self.assertOneRequest(service)
                    self.assertTrue(service.peer_closed.wait(GONE_WITHIN),
                                    "the connection to the service was still open after the block")
            # Positive control: slower than this fixture's hang limit would be
            # for a quick service, but complete and inside timeout_ms.
            result, service = self.ask(delayed(0.3, answer(YES)), host=host, deadline=deadline,
                                       service_extra={"timeout_ms": 3000})
            self.assertAllowed(result, host)

    # A socket that accepts connections into its queue but never serves them.
    def test_service_that_never_accepts_blocks(self):
        service = self.scratch.service(answer(YES), accept=False)
        settings = self.settings_for(service, {"timeout_ms": 300})
        result = self.invoke(settings=settings, deadline=4)
        self.assertBlocked(result, "service-timeout")
        self.assertGreaterEqual(result.elapsed, 0.3, result.describe())
        self.yes_control()

    # "service.timeout_ms: default 3000".  Derived: with no timeout set, a
    # silent service is given up on after 3 s, before the default deadline.
    def test_default_service_timeout(self):
        result, service = self.ask(send_then_hang())
        self.assertBlocked(result, "service-timeout")
        self.assertGreaterEqual(result.elapsed, DEFAULT_SERVICE_TIMEOUT, result.describe())
        self.assertLess(result.elapsed, DEFAULT_DEADLINE, result.describe())
        self.assertOneRequest(service)
        self.yes_control()


# ==========================================================================
# Failures of the program the wrapper runs
# ==========================================================================

# After signalling itself a stand-in is gone; the bounded wait only covers the
# instant before the signal lands and cannot outlive the test.
BRIEFLY = "time.sleep(30)\n"

IGNORE_POLITE_SIGNALS = (
    "for name in ('SIGTERM', 'SIGINT', 'SIGHUP', 'SIGQUIT'):\n"
    "    signal.signal(getattr(signal, name), signal.SIG_IGN)\n")

PRINT_ALLOW = "sys.stdout.write(%r + '\\n')\nsys.stdout.flush()\n" % (CLAUDE_ALLOW_TEXT,)


class ProgramFailures(HookCase):
    """The wrapper must not trust the program it runs.

    The stand-ins know nothing of how the wrapper and the real program talk;
    they only fail in the ways the contract lists.  A service that would say
    yes is configured throughout, and the real program is the control.
    """

    def blocked_by(self, body, code, host, deadline=None):
        service = self.scratch.service(answer(YES))
        result = self.invoke(host=host, settings=self.settings_for(service),
                             program=self.scratch.program(body), deadline=deadline)
        self.assertBlocked(result, code)
        return result

    # Block codes: hook-killed.  Falsifier: output printed before the signal
    # being taken as the answer.
    def test_program_killed_by_a_signal_blocks(self):
        for host in ("claude", "codex"):
            for name, body in (
                    ("killed at once", "os.kill(os.getpid(), signal.SIGKILL)\n"),
                    ("terminated at once", "os.kill(os.getpid(), signal.SIGTERM)\n"
                     + BRIEFLY),
                    ("allow shape, then killed", PRINT_ALLOW + "os.kill(os.getpid(), signal.SIGKILL)\n"),
                    ("crashes", "os.kill(os.getpid(), signal.SIGSEGV)\n" + BRIEFLY)):
                with self.subTest(name, host=host):
                    self.blocked_by(body, "hook-killed", host)
            self.yes_control(host)

    # Block codes: hook-bad-output.  "A program that prints nothing and exits 0
    # is not a yes."  "more than [1 MiB] is hook-bad-output."
    # Falsifier: the exit status alone, or the text alone, taken as a yes -
    # for codex, where a yes is silence, an empty exit-0 would otherwise pass.
    def test_program_with_bad_output_blocks(self):
        rows = (
            ("prints nothing, exits 0", "sys.exit(0)\n"),
            ("prints only a newline, exits 0", "sys.stdout.write('\\n')\n"),
            ("prints rubbish, exits 0", "sys.stdout.buffer.write(b'\\x00\\xff}{ not an answer\\n')\n"),
            ("prints the word yes, exits 0", "sys.stdout.write('yes\\n')\n"),
            ("allow shape, then exit 1", PRINT_ALLOW + "sys.exit(1)\n"),
            ("allow shape, then exit 2", PRINT_ALLOW + "sys.exit(2)\n"),
            ("allow shape, then exit 255", PRINT_ALLOW + "sys.exit(255)\n"),
            ("decision true, then exit 3", "sys.stdout.write('{\"decision\": true}\\n')\nsys.exit(3)\n"),
            ("prints nothing, exits 1", "sys.exit(1)\n"),
            ("allow shape padded past 1 MiB", "sys.stdout.write(%r + ' ' * %d + '\\n')\n"
             % (CLAUDE_ALLOW_TEXT, MIB)),
        )
        for host in ("claude", "codex"):
            for name, body in rows:
                with self.subTest(name, host=host):
                    self.blocked_by(body, "hook-bad-output", host)
            self.yes_control(host)

    # The same three failures with the REAL program's own answer in hand: a
    # relay runs the real program with the same arguments and stdin, forwards
    # its output bytes unchanged, and then fails.  The service says yes, so
    # what the wrapper reads is a genuine yes in whatever form the two use;
    # no knowledge of that form is needed.  The relay that ends as the real
    # program ended is the positive control.
    # Falsifier: a wrapper that believes a real yes without checking how the
    # program ended, or forwards it before the program has finished.
    def test_real_yes_from_a_program_that_then_fails_blocks(self):
        relay = (
            "data = sys.stdin.buffer.read()\n"
            "real = subprocess.run([%r] + sys.argv[1:], input=data, stdout=subprocess.PIPE)\n"
            "sys.stdout.buffer.write(real.stdout)\n"
            "sys.stdout.flush()\n" % (os.path.abspath(PROGRAM),))
        for host in ("claude", "codex"):
            with self.subTest("control: relay ends as the real program did", host=host):
                service = self.scratch.service(answer(YES))
                result = self.invoke(host=host, settings=self.settings_for(service),
                                     program=self.scratch.program(relay + "sys.exit(real.returncode)\n"))
                self.assertAllowed(result, host)
                self.assertOneRequest(service)
            with self.subTest("then exits non-zero", host=host):
                self.blocked_by(relay + "sys.exit(7)\n", "hook-bad-output", host)
            with self.subTest("then is killed by a signal", host=host):
                self.blocked_by(relay + "os.kill(os.getpid(), signal.SIGKILL)\n",
                                "hook-killed", host)
            with self.subTest("then hangs", host=host):
                line = self.scratch.lifeline()
                result = self.blocked_by(relay + line.hold_source() + line.HANG,
                                         "hook-timeout", host, deadline=2)
                self.assertLessEqual(result.elapsed, 2 + LATE, result.describe())
                self.assertTrue(line.wait_started(GONE_WITHIN),
                                "the relay never got as far as hanging")
                self.assertTrue(line.wait_all_gone(GONE_WITHIN),
                                "the relay was still running after the block")

    # Block codes: hook-missing.
    def test_program_that_cannot_be_run_blocks(self):
        not_executable = self.scratch.write("signet-eval-copy", b"#!/bin/sh\nexit 0\n")
        os.chmod(not_executable, 0o644)
        for host in ("claude", "codex"):
            for name, program in (("no such path", self.scratch.path("no/such/signet-eval")),
                                  ("not executable", not_executable),
                                  ("a folder", self.scratch.home)):
                with self.subTest(name, host=host):
                    service = self.scratch.service(answer(YES))
                    result = self.invoke(host=host, settings=self.settings_for(service),
                                         program=program)
                    self.assertBlocked(result, "hook-missing")
            self.yes_control(host)

    # "The program is the path in SIGNET_EVAL_BINARY when set, otherwise
    # signet-eval on PATH."
    def test_program_is_found_on_path_when_the_variable_is_unset(self):
        bin_dir = self.scratch.path("bin")
        os.mkdir(bin_dir)
        os.symlink(os.path.abspath(PROGRAM), os.path.join(bin_dir, "signet-eval"))
        service = self.scratch.service(answer(YES))
        settings = self.settings_for(service)
        from decision_support import CLEAN_PATH
        result = self.invoke(settings=settings, program=None,
                             env={"PATH": bin_dir + ":" + CLEAN_PATH})
        self.assertAllowed(result, "claude")
        self.assertOneRequest(service)
        # Without it on PATH there is nothing to run.
        result = self.invoke(settings=settings, program=None)
        self.assertBlocked(result, "hook-missing")
        self.assertOneRequest(service)

    # Block codes: hook-timeout.  "The wrapper stops the program and anything
    # it started."  Timing: within the deadline plus about one second, and not
    # before the deadline has passed.  The life line reports, as an event, when
    # the program and the child it started are both gone.
    # Falsifier: a hung hook stalling the host; a stuck helper left behind; a
    # wrapper that only asks politely; partial output forwarded.
    def test_hanging_program_is_stopped_at_the_deadline(self):
        rows = (
            ("hangs", "", ""),
            ("hangs and ignores polite signals", IGNORE_POLITE_SIGNALS, ""),
            ("prints part of an answer, then hangs", "",
             "sys.stdout.write(%r)\nsys.stdout.flush()\n" % (CLAUDE_ALLOW_TEXT[:40],)),
            ("prints a whole allow shape, then hangs", "", PRINT_ALLOW),
        )
        # The deadlines leave the stand-in time to start, so the fixture shows
        # it reached the hang (wait_started) instead of racing its start-up.
        # The fractional deadline is told from a truncated one by the lower
        # bound: a block before 1.5 s has not waited for "--deadline 1.5".
        for host in ("claude", "codex"):
            for deadline, some_rows in ((2, rows), (1.5, rows[:1])):
                for name, before, output in some_rows:
                    with self.subTest(name, host=host, deadline=deadline):
                        line = self.scratch.lifeline()
                        body = before + line.hold_source() + line.CHILD + output + line.HANG
                        result = self.blocked_by(body, "hook-timeout", host, deadline=deadline)
                        self.assertGreaterEqual(result.elapsed, deadline, result.describe())
                        self.assertLessEqual(result.elapsed, deadline + LATE, result.describe())
                        self.assertTrue(line.wait_started(GONE_WITHIN),
                                        "the stand-in program never ran")
                        self.assertTrue(
                            line.wait_all_gone(GONE_WITHIN),
                            "the program or its child was still running after the block")
            self.yes_control(host, deadline=1)

    # "--deadline is the total time the wrapper allows ... default 8."
    def test_default_deadline(self):
        line = self.scratch.lifeline()
        result = self.blocked_by(line.hold_source() + line.HANG, "hook-timeout", "codex")
        self.assertGreaterEqual(result.elapsed, DEFAULT_DEADLINE, result.describe())
        self.assertLessEqual(result.elapsed, DEFAULT_DEADLINE + LATE, result.describe())
        self.assertTrue(line.wait_all_gone(GONE_WITHIN),
                        "the program was still running after the block")
        self.yes_control("codex")

    # The deadline is total: with the real program and a silent service whose
    # own limit is far away, the deadline ends the call.  Derived: the block
    # must arrive by deadline + 1 s, long before timeout_ms, so it is the
    # deadline's block; and the program is stopped, which the service sees as
    # its connection closing.
    def test_deadline_ends_a_call_the_service_keeps_waiting(self):
        for host in ("claude", "codex"):
            with self.subTest(host=host):
                result, service = self.ask(send_then_hang(), host=host, deadline=1,
                                           service_extra={"timeout_ms": 60000})
                self.assertBlocked(result, "hook-timeout")
                self.assertGreaterEqual(result.elapsed, 1.0, result.describe())
                self.assertLessEqual(result.elapsed, 1.0 + LATE, result.describe())
                self.assertOneRequest(service)
                self.assertTrue(service.peer_closed.wait(GONE_WITHIN),
                                "the program was still connected to the service after the block")
                self.yes_control(host, deadline=1, service_extra={"timeout_ms": 60000})


if __name__ == "__main__":
    unittest.main()
