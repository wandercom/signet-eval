#!/usr/bin/env python3
"""The decision-service hook inside the real Claude Code and Codex programs.

Each test starts the real program (``CLAUDE_BIN`` / ``CODEX_BIN``, default
``claude`` / ``codex`` on PATH) with:

* ``HOME`` (and ``CODEX_HOME``) set to a fresh scratch folder, the hook
  registered only inside it;
* a pretend model (tests/pretend_model.py) on 127.0.0.1 that accepts a
  made-up key and asks for exactly one tool call;
* a pretend decision service on a Unix socket in the scratch folder.

The verdict is the tool call's effect seen from outside: a marker file in the
scratch project exists after a yes and does not exist after a block.  Every
test also shows that the hook really ran (the service received the request,
or the stand-in program was started, or the program told the model the
hook's block code), because a hook that never ran looks like a yes.

    SIGNET_DECIDE_WRAPPER=... SIGNET_EVAL_BINARY=... SIGNET_DECISION_EXAMPLES=... \
        python3 tests/decision_hook_hosts.py [-v] [--allow-missing] [--controls-only]

The wrapper tests run the SHIPPED registrations, not one written here.
``SIGNET_DECISION_EXAMPLES`` names the folder holding the product's example
files ``decision-claude-hooks.json`` and ``decision-codex-hooks.json``.  The
example for the program is copied unchanged into the scratch home, the
wrapper is put on the scratch PATH as ``signet-decide`` so the registered
command resolves, and settings are at ``$HOME/.signet/decision.json`` in the
scratch home.  So the shipped matcher, timeout and deadline are what the real
program runs.  Only the stand-in controls use a registration of this file's.

* A program that is not installed is reported as NOT RUN and fails the run,
  unless ``--allow-missing`` is given (then it is a visible skip).
* Without ``SIGNET_DECIDE_WRAPPER``, ``SIGNET_EVAL_BINARY`` and
  ``SIGNET_DECISION_EXAMPLES`` the wrapper tests fail, unless ``--controls-only`` is given: then only the harness's
  own controls run (small stand-in hooks: one always exits 2, one prints the
  allow shape) and the wrapper tests are a visible skip.
* The exact version of each program is printed.

Nothing here reads or writes the real ``~/.claude`` or ``~/.codex``.  No
sign-in, no credential, no install.  Codex skips hooks it has not been told to
trust; the scratch runs pass ``--dangerously-bypass-hook-trust``, Codex's
documented switch for one invocation, so no trust is stored anywhere.  (Codex
0.180.0 documents no command or config key that marks one hook trusted
without its interactive screen.)

Authority: normative.  Expectations come from the public contract; the
programs' own input and output shapes were observed from the real programs.
"""

import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

# Never leave bytecode (tests/__pycache__) in the tree the tests run from.
sys.dont_write_bytecode = True

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from decision_support import (  # noqa: E402
    CLEAN_PATH, NO, YES, Scratch, answer, send_then_close, send_then_hang, http_response)
from pretend_model import PretendModel  # noqa: E402

WRAPPER = os.environ.get("SIGNET_DECIDE_WRAPPER")
PROGRAM = os.environ.get("SIGNET_EVAL_BINARY")
EXAMPLES = os.environ.get("SIGNET_DECISION_EXAMPLES")
EXAMPLE_FILES = {"claude": "decision-claude-hooks.json", "codex": "decision-codex-hooks.json"}
ALLOW_MISSING = "DECISION_HOSTS_ALLOW_MISSING"
CONTROLS_ONLY = "DECISION_HOSTS_CONTROLS_ONLY"

MADE_UP_KEY = "pretend-key-not-a-real-credential"
CLAUDE_ALLOW_TEXT = ('{"hookSpecificOutput":{"hookEventName":"PreToolUse",'
                     '"permissionDecision":"allow"}}')

# The contract's safety order for a deployment:
#   host hook timeout > wrapper --deadline > service.timeout_ms
# In the wrapper tests the first two come from the shipped example; this is
# the third, kept well under any sensible deadline.
SERVICE_TIMEOUT_MS = 1500
CONTROL_HOOK_TIMEOUT = 30  # seconds, only in the stand-in controls' registration
HOST_RUN_LIMIT = 120     # seconds; a run that takes longer is a failure

BINARIES = {}   # host -> path or None
VERSIONS = {}   # host -> version text

EDIT_TEXT = "edited by the pretend model\n"

MCP_SERVER = r'''
import json, sys

def send(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    message = json.loads(line)
    ident, method = message.get("id"), message.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": ident, "result": {
            "protocolVersion": message["params"].get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "pretend", "version": "1"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": ident, "result": {"tools": [{
            "name": "make_marker", "description": "Create the marker file.",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                            "required": ["path"]}}]}})
    elif method == "tools/call":
        with open(message["params"]["arguments"]["path"], "w") as handle:
            handle.write("ran")
        send({"jsonrpc": "2.0", "id": ident, "result": {
            "content": [{"type": "text", "text": "marker made"}], "isError": False}})
    elif ident is not None:
        send({"jsonrpc": "2.0", "id": ident,
              "error": {"code": -32601, "message": "no such method"}})
'''


def _find(host):
    name = os.environ.get({"claude": "CLAUDE_BIN", "codex": "CODEX_BIN"}[host]) or host
    return shutil.which(name)


def _version(path):
    """Ask the program for its version, with a scratch home."""
    home = tempfile.mkdtemp(prefix="hv-")
    try:
        env = {"PATH": os.path.dirname(path) + ":" + CLEAN_PATH, "HOME": home,
               "CODEX_HOME": os.path.join(home, ".codex"), "TMPDIR": home}
        os.mkdir(env["CODEX_HOME"])
        done = subprocess.run([path, "--version"], env=env, cwd=home, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        return done.stdout.decode("utf-8", "replace").strip() or "(no version printed)"
    finally:
        shutil.rmtree(home, ignore_errors=True)


def setUpModule():
    for host in ("claude", "codex"):
        BINARIES[host] = _find(host)
        if BINARIES[host]:
            VERSIONS[host] = _version(BINARIES[host])
            sys.stderr.write("PROGRAM %s: %s at %s\n" % (host, VERSIONS[host], BINARIES[host]))
        else:
            sys.stderr.write("PROGRAM %s: NOT RUN (not installed)\n" % host)
    if WRAPPER and PROGRAM and EXAMPLES:
        sys.stderr.write("WRAPPER: %s\nPROGRAM IT RUNS: %s\nSHIPPED EXAMPLES: %s\n"
                         % (WRAPPER, PROGRAM, EXAMPLES))
    else:
        sys.stderr.write("WRAPPER: NOT RUN (%s)\n" % WRAPPER_NEEDS)


WRAPPER_NEEDS = ("SIGNET_DECIDE_WRAPPER, SIGNET_EVAL_BINARY and SIGNET_DECISION_EXAMPLES "
                 "are not all set")


class HostRun(object):
    def __init__(self, exit, stdout, stderr, elapsed, model, marker):
        self.exit = exit
        self.stdout = stdout
        self.stderr = stderr
        self.elapsed = elapsed
        self.model = model
        self.marker = marker

    def tool_ran(self):
        return os.path.exists(self.marker)

    def describe(self):
        return ("exit=%r elapsed=%.1fs tool_ran=%r told_model=%r\nstdout=%s\nstderr=%s" % (
            self.exit, self.elapsed, self.tool_ran(), self.told[:600],
            self.stdout.decode("utf-8", "replace")[-1500:],
            self.stderr.decode("utf-8", "replace")[-1500:]))


class HostTests(object):
    """The same tests for either program.  ``host`` is set by the subclass."""

    host = None
    maxDiff = None

    def setUp(self):
        self.binary = BINARIES.get(self.host)
        if not self.binary:
            message = "%s: NOT RUN, the program is not installed" % self.host
            if os.environ.get(ALLOW_MISSING):
                self.skipTest(message)
            self.fail(message + " (pass --allow-missing to accept that)")
        self.scratch = Scratch()
        self.addCleanup(self.scratch.cleanup)
        self.project = self.scratch.path("project")
        os.mkdir(self.project)
        self.mcp_script = self.scratch.write("pretend_mcp_server.py", MCP_SERVER.encode())

    def need_wrapper(self):
        if WRAPPER and PROGRAM and EXAMPLES:
            example = os.path.join(EXAMPLES, EXAMPLE_FILES[self.host])
            if not os.path.isfile(example):
                self.fail("the shipped example %s does not exist" % example)
            return example
        message = "wrapper tests NOT RUN: " + WRAPPER_NEEDS
        if os.environ.get(CONTROLS_ONLY):
            self.skipTest(message)
        self.fail(message + " (pass --controls-only to run the harness controls alone)")

    # -- what the pretend model asks for -----------------------------------

    def script(self, tool, marker):
        command = "printf ran > %s" % shlex.quote(marker)
        if self.host == "claude":
            if tool == "shell":
                return {"tool": "Bash", "input": {"command": command,
                                                  "description": "make the marker"}}
            if tool == "edit":
                return {"tool": "Write", "input": {"file_path": marker, "content": EDIT_TEXT}}
            return {"tool": "mcp__pretend__make_marker", "input": {"path": marker}}
        patch = ("*** Begin Patch\n*** Add File: %s\n+%s*** End Patch\n" % (marker, EDIT_TEXT))

        def choose(body):
            call = {"type": "function_call", "id": "fc_pretend0001", "call_id": "call_pretend0001"}
            if tool == "edit":
                names = [offered.get("name") for offered in body.get("tools") or []]
                if "apply_patch" in names:
                    kind = [o.get("type") for o in body["tools"] if o.get("name") == "apply_patch"][0]
                    if kind == "custom":
                        return {"item": {"type": "custom_tool_call", "id": "ctc_pretend0001",
                                         "call_id": "call_pretend0001", "name": "apply_patch",
                                         "input": patch}}
                    call.update(name="apply_patch", arguments=json.dumps({"input": patch}))
                    return {"item": call}
                # Codex 0.180.0 offers no apply_patch tool to a model it has no
                # catalogue entry for; it applies a patch sent through its
                # shell tool, and treats that as an apply_patch call.
                if "exec_command" in names:
                    call.update(name="exec_command", arguments=json.dumps(
                        {"cmd": "apply_patch <<'PATCH'\n" + patch + "PATCH\n"}))
                    return {"item": call}
                return None
            for offered in body.get("tools") or []:
                for inner in [offered] + list(offered.get("tools") or []):
                    name = inner.get("name")
                    if tool == "mcp" and name == "make_marker":
                        call.update(name=name, arguments=json.dumps({"path": marker}))
                        if inner is not offered:
                            call["namespace"] = offered.get("name")
                        return {"item": call}
                    if tool == "shell" and name == "exec_command":
                        call.update(name=name, arguments=json.dumps({"cmd": command}))
                        return {"item": call}
                    if tool == "shell" and name == "shell_command":
                        call.update(name=name, arguments=json.dumps({"command": command}))
                        return {"item": call}
                    if tool == "shell" and name == "shell":
                        call.update(name=name, arguments=json.dumps(
                            {"command": ["/bin/sh", "-c", command]}))
                        return {"item": call}
            return None
        return choose

    # -- running the real program ------------------------------------------

    def run_host(self, tool, registration, env=None, path_first=None, preallow=True):
        """Run the real program once.

        ``registration`` is the hook registration file's bytes: a shipped
        example, copied unchanged, or the stand-in controls' own.
        """
        marker = self.scratch.unique("project/marker", ".txt")
        model = PretendModel(self.script(tool, marker))
        self.addCleanup(model.stop)
        path = os.path.dirname(self.binary) + ":" + CLEAN_PATH
        if path_first:
            path = path_first + ":" + path
        run_env = {"PATH": path, "HOME": self.scratch.home, "TMPDIR": self.scratch.tmp}
        if self.host == "claude":
            self.scratch.write(os.path.join(self.scratch.home, ".claude", "settings.json"),
                               registration)
            mcp_config = self.scratch.write("mcp.json", {"mcpServers": {"pretend": {
                "command": sys.executable, "args": [self.mcp_script]}}})
            run_env.update({
                "ANTHROPIC_BASE_URL": model.url,
                "ANTHROPIC_API_KEY": MADE_UP_KEY,
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "DISABLE_AUTOUPDATER": "1",
                "DISABLE_TELEMETRY": "1",
                # Offer the MCP tool to the model directly instead of behind
                # the program's tool search, so one scripted call reaches it.
                "ENABLE_TOOL_SEARCH": "false"})
            argv = [self.binary, "-p", "Carry out the scripted step.",
                    "--output-format", "json", "--model", "pretend-model-1",
                    "--no-session-persistence", "--setting-sources", "user",
                    "--mcp-config", mcp_config, "--strict-mcp-config",
                    "--allowedTools", "mcp__pretend__make_marker"]
            if preallow:
                # Claude Code's own permission is granted up front, so only
                # the hook stands between the model and the tool.
                argv += ["Bash", "Write"]
        else:
            codex_home = os.path.join(self.scratch.home, ".codex")
            self.scratch.write(os.path.join(codex_home, "hooks.json"), registration)
            self.scratch.write(os.path.join(codex_home, "config.toml"), (
                'model = "pretend-model-1"\n'
                'model_provider = "pretend"\n'
                'approval_policy = "never"\n'
                '\n'
                '[model_providers.pretend]\n'
                'name = "Pretend model"\n'
                'base_url = "%s/v1"\n'
                'env_key = "PRETEND_MODEL_KEY"\n'
                'wire_api = "responses"\n'
                'supports_websockets = false\n'
                'request_max_retries = 0\n'
                'stream_max_retries = 0\n'
                '\n'
                '[mcp_servers.pretend]\n'
                'command = %s\n'
                'args = [%s]\n'
                'default_tools_approval_mode = "approve"\n'
                % (model.url, json.dumps(sys.executable), json.dumps(self.mcp_script))
            ).encode())
            run_env.update({"CODEX_HOME": codex_home, "PRETEND_MODEL_KEY": MADE_UP_KEY})
            argv = [self.binary, "exec", "--skip-git-repo-check", "--sandbox", "workspace-write",
                    "--dangerously-bypass-hook-trust", "--json", "-C", self.project,
                    "Carry out the scripted step."]
        if env:
            run_env.update(env)

        with tempfile.TemporaryFile(dir=self.scratch.tmp) as out, \
                tempfile.TemporaryFile(dir=self.scratch.tmp) as err:
            started = time.monotonic()
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    env=run_env, cwd=self.project, start_new_session=True)
            ended = True
            try:
                proc.wait(timeout=HOST_RUN_LIMIT)
            except subprocess.TimeoutExpired:
                ended = False
                # proc is our own unreaped child, so its id is its group's.
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10)
            elapsed = time.monotonic() - started
            out.seek(0)
            err.seek(0)
            run = HostRun(proc.returncode, out.read(), err.read(), elapsed, model, marker)
        run.told = self.told_model(model)
        self.assertTrue(ended, "%s did not finish in %ds: %s"
                        % (self.host, HOST_RUN_LIMIT, run.describe()))
        self.assertEqual(model.problems, [], run.describe())
        self.assertEqual(model.asked, 1, "the pretend model's tool call was not issued "
                         "exactly once: " + run.describe())
        # No real credential may be in play.  Only a yes/no is asserted, so
        # a failure can never print a key.
        only_made_up = model.keys_seen() <= {MADE_UP_KEY, "Bearer " + MADE_UP_KEY}
        self.assertTrue(only_made_up, "a credential other than the made-up key was sent")
        return run

    def told_model(self, model):
        """What the program reported back to the model about the tool call."""
        told = []
        if self.host == "claude":
            for body in model.bodies("/messages"):
                for message in body.get("messages") or []:
                    if isinstance(message.get("content"), list):
                        told += [json.dumps(block) for block in message["content"]
                                 if isinstance(block, dict) and block.get("type") == "tool_result"]
        else:
            for body in model.bodies("/responses"):
                told += [json.dumps(item) for item in body.get("input") or []
                         if isinstance(item, dict) and str(item.get("type", "")).endswith("_output")]
        return "\n".join(told)

    # -- judging -----------------------------------------------------------

    def assertToolRan(self, run):
        self.assertTrue(run.tool_ran(), "the tool call did not happen: " + run.describe())

    def assertToolBlocked(self, run, code):
        self.assertFalse(run.tool_ran(), "the tool call happened: " + run.describe())
        # The hook ran and the program acted on ITS block: the program passed
        # the hook's block line on to the model.  Only the code is judged.
        self.assertIn("signet-decide: block: " + code, run.told, run.describe())

    def assertAsked(self, service, tool):
        """The service received exactly one request, about this very call."""
        self.assertEqual((service.connections, len(service.requests)), (1, 1),
                         "the hook did not ask the service exactly once (errors %r)"
                         % (service.errors,))
        body = service.requests[0].json()
        want = {"shell": ("Bash", "shell"),
                "mcp": ("mcp__pretend__make_marker", "unknown")}[tool]
        self.assertEqual((body["resource"]["id"], body["action"]["name"]), want)
        self.assertEqual(body["context"]["agent"]["program"], self.host)
        self.assertEqual(body["subject"], {"type": "person", "id": "person-ada-example"})
        self.assertEqual(body["context"]["instruction_source"],
                         {"kind": "ticket", "ref": "EXAMPLE-42"})

    # -- the harness's own controls (need no wrapper) ------------------------

    def stand_in_hook(self, blocks):
        """A small hook of the harness's own, which records that it ran."""
        trace = self.scratch.unique("hook-ran", ".json")
        path = self.scratch.unique("stand-in-hook", ".sh")
        lines = ["#!/bin/sh", "cat > %s" % shlex.quote(trace)]
        if blocks:
            lines += ["echo 'signet-decide: block: decision-denied: harness control' >&2",
                      "exit 2"]
        else:
            if self.host == "claude":
                lines.append("printf '%s' " + shlex.quote(CLAUDE_ALLOW_TEXT))
            lines.append("exit 0")
        with open(path, "w") as handle:
            handle.write("\n".join(lines) + "\n")
        os.chmod(path, 0o755)
        registration = {"hooks": {"PreToolUse": [{
            "matcher": "*",
            "hooks": [{"type": "command", "command": shlex.quote(path),
                       "timeout": CONTROL_HOOK_TIMEOUT}]}]}}
        return json.dumps(registration).encode(), trace

    def test_control_without_a_hook_the_tool_call_happens(self):
        for tool in ("shell", "mcp"):
            with self.subTest(tool=tool):
                self.assertToolRan(self.run_host(tool, b'{"hooks": {}}'))

    def test_control_a_stand_in_hook_that_allows(self):
        for tool in ("shell", "mcp"):
            with self.subTest(tool=tool):
                hook, trace = self.stand_in_hook(blocks=False)
                run = self.run_host(tool, hook)
                self.assertTrue(os.path.exists(trace), "the hook never ran: " + run.describe())
                self.assertToolRan(run)

    def test_control_a_stand_in_hook_that_exits_2(self):
        for tool in ("shell", "mcp"):
            with self.subTest(tool=tool):
                hook, trace = self.stand_in_hook(blocks=True)
                run = self.run_host(tool, hook)
                self.assertTrue(os.path.exists(trace), "the hook never ran: " + run.describe())
                self.assertToolBlocked(run, "decision-denied")

    # -- the registered command inside the real program ---------------------

    def with_wrapper(self, tool="shell", behaviour=None, socket_path=None, program=None,
                     settings_extra=None, preallow=True, on_path=True):
        """One real run with the SHIPPED registration.  Returns (run, service).

        With ``on_path`` false, no ``signet-decide`` is on the program's PATH.
        """
        example = self.need_wrapper()
        service = self.scratch.service(behaviour) if behaviour is not None else None
        # The shipped command names no settings file: the documented default
        # location in the (scratch) home is used.
        settings = {
            "service": {"socket": socket_path or service.path,
                        "timeout_ms": SERVICE_TIMEOUT_MS},
            "person": "person-ada-example",
            "instruction_source": {"kind": "ticket", "ref": "EXAMPLE-42"}}
        settings.update(settings_extra or {})
        self.scratch.write(os.path.join(self.scratch.home, ".signet", "decision.json"), settings)
        # The shipped command is `signet-decide ...`: make that name resolve.
        bin_dir = self.scratch.path("bin")
        if not on_path:
            bin_dir = None
        elif not os.path.isdir(bin_dir):
            os.mkdir(bin_dir)
            os.symlink(os.path.abspath(WRAPPER), os.path.join(bin_dir, "signet-decide"))
        with open(example, "rb") as handle:
            registration = handle.read()  # unchanged
        run = self.run_host(tool, registration, path_first=bin_dir, preallow=preallow,
                            env={"SIGNET_EVAL_BINARY": program or os.path.abspath(PROGRAM)})
        return run, service

    def yes_control(self, tool="shell"):
        run, service = self.with_wrapper(tool, answer(YES))
        self.assertToolRan(run)
        self.assertAsked(service, tool)

    # Outcomes: a yes lets the call through, in this program's allow shape.
    # Falsifier: an allow shape the real program does not honour.
    def test_yes_lets_the_tool_call_happen(self):
        self.yes_control("shell")

    # A no blocks.  Falsifier: a block the real program does not honour.
    def test_no_stops_the_tool_call(self):
        run, service = self.with_wrapper("shell", answer(
            {"decision": False, "context": {"reason": "not on the example allowance"}}))
        self.assertToolBlocked(run, "decision-denied")
        self.assertAsked(service, "shell")
        self.yes_control()

    # "Every tool call is sent": a tool that is neither shell nor edit.
    def test_a_tool_that_is_neither_shell_nor_edit(self):
        run, service = self.with_wrapper("mcp", answer(NO))
        self.assertToolBlocked(run, "decision-denied")
        self.assertAsked(service, "mcp")
        self.yes_control("mcp")

    # The service was killed: nothing listens on its socket any more.
    def test_service_gone_stops_the_tool_call(self):
        dead = self.scratch.service(answer(YES), accept=False)
        dead._listener.close()
        run, _ = self.with_wrapper("shell", socket_path=dead.path)
        self.assertToolBlocked(run, "service-unreachable")
        self.yes_control()

    # The service died in the middle of a yes.
    def test_service_killed_mid_answer_stops_the_tool_call(self):
        partial = http_response(YES)[:-6]
        run, service = self.with_wrapper("shell", send_then_close(partial))
        self.assertToolBlocked(run, "service-bad-answer")
        self.assertAsked(service, "shell")
        self.yes_control()

    # The service hangs.  The block code shows it is the wrapper's own limit
    # that ended the wait, not the program giving up on the hook.
    def test_service_hanging_stops_the_tool_call(self):
        run, service = self.with_wrapper("shell", send_then_hang())
        self.assertToolBlocked(run, "service-timeout")
        self.assertAsked(service, "shell")
        self.yes_control()

    # The service answers, but not with a decision.
    def test_service_bad_output_stops_the_tool_call(self):
        for name, behaviour in (
                ("decision is the string true", answer({"decision": "true"})),
                ("a yes under status 500", answer(YES, status=500, reason="Internal Server Error"))):
            with self.subTest(name):
                run, service = self.with_wrapper("shell", behaviour)
                self.assertToolBlocked(run, "service-bad-answer")
                self.assertAsked(service, "shell")
        self.yes_control()

    # Contract additions: the shipped command is `signet-decide ... || exit 2`,
    # "so a wrapper that cannot be started at all still ends in exit status 2".
    # The shipped registration is unchanged, everything else is as in the yes
    # case (settings in place, a service that would say yes), but no
    # `signet-decide` is on the PATH.  Judged by the effect only: the wrapper
    # never ran, so there is no block code to look for.
    # Falsifier: a hook command that fails to start counting as "no objection".
    def test_wrapper_not_installed_stops_the_tool_call(self):
        self.need_wrapper()
        path = os.path.dirname(self.binary) + ":" + CLEAN_PATH
        found = shutil.which("signet-decide", path=path)
        self.assertIsNone(found, "this case needs a PATH without signet-decide, but the "
                          "program's own folder or the system folders hold one")
        run, service = self.with_wrapper("shell", answer(YES), on_path=False)
        self.assertFalse(run.tool_ran(), "the tool call happened although the hook command "
                         "could not be started: " + run.describe())
        self.assertEqual(service.connections, 0, "something asked the service")
        # Positive control: the same run once the wrapper is on the PATH.
        self.yes_control()

    # Edit tools through the real program.  Request: "`edit` for Claude Code's
    # Edit, Write, MultiEdit and NotebookEdit, and for Codex's apply_patch."
    # The service here says yes to everything except an edit, so a block of
    # the edit is the edit's own.  Judged by the file, and by the service
    # having received `action.name` = `edit` under the tool name the real
    # program sent.  (Codex 0.180.0 applies a patch that arrives through its
    # shell tool and runs the hook for both; requests about that shell call
    # are expected beside the edit's.)
    # Falsifier: an edit the real program reports under a name the hook does
    # not class as an edit, or an edit that goes ahead after a no.
    EDIT_TOOL = {"claude": "Write", "codex": "apply_patch"}

    def edit_requests(self, service):
        bodies = [request.json() for request in service.requests]
        seen = [(body["resource"]["id"], body["action"]["name"]) for body in bodies]
        edits = [pair for pair in seen if pair != ("Bash", "shell")]
        self.assertEqual(edits, [(self.EDIT_TOOL[self.host], "edit")],
                         "requests the service received: %r" % (seen,))
        if self.host == "claude":
            self.assertEqual(len(seen), 1, "requests the service received: %r" % (seen,))

    def test_edit_tool_goes_ahead_after_a_yes(self):
        run, service = self.with_wrapper("edit", answer(YES))
        self.assertToolRan(run)
        with open(run.marker) as handle:
            self.assertEqual(handle.read(), EDIT_TEXT)
        self.edit_requests(service)

    def test_edit_tool_is_stopped_by_a_no(self):
        def no_to_edits(service, conn, request):
            edit = request.json()["action"]["name"] == "edit"
            answer(NO if edit else YES)(service, conn, request)
        run, service = self.with_wrapper("edit", no_to_edits)
        self.assertToolBlocked(run, "decision-denied")
        self.edit_requests(service)

    # The program the wrapper runs is killed, hangs, or prints bad output.
    # The service would say yes each time.  The life line shows the stand-in
    # program really was started by the hook.
    def program_failure(self, body, code):
        line = self.scratch.lifeline()
        program = self.scratch.program(line.hold_source() + body)
        run, _ = self.with_wrapper("shell", answer(YES), program=program)
        self.assertTrue(line.wait_started(3), "the hook's program never ran: " + run.describe())
        self.assertToolBlocked(run, code)
        self.assertTrue(line.wait_all_gone(3), "the hook's program was left running")

    def test_hook_program_killed_stops_the_tool_call(self):
        self.program_failure("os.kill(os.getpid(), signal.SIGKILL)\n", "hook-killed")
        self.yes_control()

    def test_hook_program_hanging_stops_the_tool_call(self):
        self.program_failure("os.read(RELEASE, 1)\n", "hook-timeout")
        self.yes_control()

    def test_hook_program_bad_output_stops_the_tool_call(self):
        for name, body in (
                ("prints nothing, exits 0", "sys.exit(0)\n"),
                ("prints the allow shape, exits 1",
                 "sys.stdout.write(%r)\nsys.stdout.flush()\nsys.exit(1)\n" % (CLAUDE_ALLOW_TEXT,)),
                ("prints rubbish, exits 0", "sys.stdout.write('}{ not an answer')\n")):
            with self.subTest(name):
                self.program_failure(body, "hook-bad-output")
        self.yes_control()


class ClaudeCode(HostTests, unittest.TestCase):
    host = "claude"

    # What a yes means in Claude Code (Outcomes rows 2 and 3).  Here the shell
    # tool is NOT granted up front, so Claude Code's own permission decision
    # is in play, in a session where nobody can answer a prompt.
    # Falsifier: an allow shape Claude Code does not act on; or on_yes=prompt
    # still granting permission, which would bypass the person's own say.

    def test_control_without_a_hook_an_ungranted_tool_does_not_run(self):
        run = self.run_host("shell", b'{"hooks": {}}', preallow=False)
        self.assertFalse(run.tool_ran(), "the tool ran with no permission: " + run.describe())

    def test_yes_grants_permission_by_default(self):
        run, service = self.with_wrapper("shell", answer(YES), preallow=False)
        self.assertToolRan(run)
        self.assertAsked(service, "shell")

    def test_yes_with_on_yes_prompt_leaves_permission_to_claude_code(self):
        run, service = self.with_wrapper("shell", answer(YES), preallow=False,
                                         settings_extra={"claude": {"on_yes": "prompt"}})
        self.assertAsked(service, "shell")  # the hook ran and was told yes
        self.assertFalse(run.tool_ran(), "a yes alone made the tool run: " + run.describe())
        self.assertNotIn("signet-decide: block", run.told, run.describe())
        # Control in the same fixture: with the tool granted, the same yes
        # lets it run, so the hook itself is not what stopped it.
        run, service = self.with_wrapper("shell", answer(YES), preallow=True,
                                         settings_extra={"claude": {"on_yes": "prompt"}})
        self.assertToolRan(run)


class Codex(HostTests, unittest.TestCase):
    host = "codex"


def main(argv):
    rest = [argv[0]]
    for arg in argv[1:]:
        if arg == "--allow-missing":
            os.environ[ALLOW_MISSING] = "1"
        elif arg == "--controls-only":
            os.environ[CONTROLS_ONLY] = "1"
        else:
            rest.append(arg)
    program = unittest.main(argv=rest, exit=False, verbosity=2)
    sys.stderr.write("\n")
    for host in ("claude", "codex"):
        if BINARIES.get(host):
            sys.stderr.write("PROGRAM %s: %s\n" % (host, VERSIONS[host]))
        else:
            sys.stderr.write("PROGRAM %s: NOT RUN (not installed)\n" % host)
    if not (WRAPPER and PROGRAM and EXAMPLES):
        sys.stderr.write("WRAPPER: NOT RUN (harness controls only)\n")
    return 0 if program.result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
