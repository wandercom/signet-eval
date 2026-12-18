#!/usr/bin/env python3
"""Independent acceptance tests for fail-closed policy HMAC integrity.

Oracle: Factory tester brief fail-closed-integrity items H1-H5 and M1-M4,
Validator addition M6, maintainer amendments R1/R2a/R2b/R2d/R3 and H7, public
adapter deny shapes from tests/integration_hook.rs, and the MCP stdio contract
in tests/test_mcp_behavior.py.

Each test uses a disposable HOME and SIGNET_DIR. The suite never reads the
contributor's home policy directory, live credentials, or an installed binary.
"""
import fcntl
import json
import os
import pty
import queue
import select
import shutil
import signal
import subprocess
import tempfile
import termios
import threading
import time
import unittest

BIN = os.environ.get('_'.join(('SIGNET', 'EVAL', 'BINARY')), '')
BIN_NAME = os.path.basename(BIN) if BIN else 'eval-bin'
SIGN_CMD = '%s sign' % BIN_NAME
UNLOCK_CMD = '%s unlock' % BIN_NAME
PASSPHRASE = 'vault-secret-99'
HOOK_TIMEOUT = 20
SETUP_TIMEOUT = 60
MCP_TIMEOUT = 30
POLICY = 'version: 1\ndefault_action: ALLOW\nrules: []\n'
USER_DENY_REASON = 'user-rule-deny-marker'
USER_DENY_TOKEN = 'integrity-probe-deny'
USER_RULES = (
    '- name: integrity_user_deny\n'
    '  tool_pattern: "^Bash$"\n'
    '  conditions: ["contains(parameters, \'%s\')"]\n'
    '  action: DENY\n'
    '  reason: "%s"\n' % (USER_DENY_TOKEN, USER_DENY_REASON)
)
LIMIT_RULE = 'limit_books_12'
BENIGN_CMD = 'ls -la /tmp'
DENY_CMD = 'echo %s' % USER_DENY_TOKEN
DEFAULT_DENY_CMD = 'mkfs.ext4 /dev/disk-integrity-probe'

# Adapter deny shapes from tests/integration_hook.rs.
ADAPTERS = (
    ('claude', (), 'claude'),
    ('codex', ('--adapter', 'codex'), 'codex'),
    ('codex-permission', ('--adapter', 'codex-permission'), 'codex-permission'),
    ('antigravity', ('--adapter', 'antigravity'), 'antigravity'),
)


def claude_payload(command):
    return {
        'hook_event_name': 'PreToolUse',
        'tool_name': 'Bash',
        'tool_input': {'command': command},
        'session_id': 'integrity-session',
        'cwd': '/tmp',
    }


def adapter_payload(kind, command):
    if kind == 'claude':
        return claude_payload(command)
    if kind == 'codex':
        body = claude_payload(command)
        body['hook_event_name'] = 'PreToolUse'
        return body
    if kind == 'codex-permission':
        body = claude_payload(command)
        body['hook_event_name'] = 'PermissionRequest'
        return body
    if kind == 'antigravity':
        return {
            'toolCall': {
                'name': 'run_command',
                'args': {'CommandLine': command, 'Cwd': '/tmp'},
            },
            'stepIdx': 1,
            'conversationId': 'integrity-conversation',
            'workspacePaths': ['/tmp'],
            'transcriptPath': '/tmp/transcript.jsonl',
            'artifactDirectoryPath': '/tmp/artifacts',
        }
    raise AssertionError('unknown adapter %s' % kind)


def purchase_payload(amount):
    return {
        'hook_event_name': 'PreToolUse',
        'tool_name': 'purchase',
        'tool_input': {'category': 'books', 'amount': amount},
        'session_id': 'integrity-session',
        'cwd': '/tmp',
    }


def stop_process(proc):
    if proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
        return
    except Exception:
        proc.send_signal(signal.SIGKILL)
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


class MCPClient:
    """JSON-RPC stdio client in the style of tests/test_mcp_behavior.py."""

    def __init__(self, env, cwd):
        self.p = subprocess.Popen(
            [BIN, 'serve'],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
        )
        self.q, self.err, self.n = queue.Queue(), [], 0
        threading.Thread(target=self._rd, daemon=True).start()
        threading.Thread(target=lambda: self.err.extend(self.p.stderr), daemon=True).start()

    def _rd(self):
        for line in self.p.stdout:
            self.q.put(line)
        self.q.put(None)

    def send(self, msg):
        self.p.stdin.write((json.dumps(msg) + '\n').encode())
        self.p.stdin.flush()

    def req(self, method, params):
        self.n += 1
        i = self.n
        self.send({'jsonrpc': '2.0', 'id': i, 'method': method, 'params': params})
        end = time.monotonic() + MCP_TIMEOUT
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise AssertionError('timeout waiting for response to %s' % method)
            try:
                line = self.q.get(timeout=left)
            except queue.Empty:
                continue
            if line is None:
                raise AssertionError('server exited early: %r' % b''.join(self.err)[-2000:])
            line = line.strip()
            if not line:
                continue
            m = json.loads(line)
            if 'method' in m or m.get('id') != i:
                continue
            if m.get('jsonrpc') != '2.0':
                raise AssertionError(m)
            if 'error' in m:
                raise AssertionError('%s error: %r' % (method, m['error']))
            if not isinstance(m.get('result'), dict):
                raise AssertionError(m)
            return m['result']

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.wait(timeout=5)
        except Exception:
            stop_process(self.p)
        for f in (self.p.stdout, self.p.stderr):
            try:
                f.close()
            except Exception:
                pass


class PolicyIntegrity(unittest.TestCase):
    def setUp(self):
        self.assertTrue(
            os.path.isabs(BIN) and os.access(BIN, os.X_OK),
            'binary path env var must be an absolute executable path',
        )
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix='policy-integrity-'))
        self.addCleanup(self._cleanup_tmp)
        self.home = os.path.join(self.tmp, 'home')
        self.sdir = os.path.join(self.tmp, 'policy')
        self.cwd = os.path.join(self.tmp, 'work')
        for d in (self.home, self.sdir, self.cwd):
            os.makedirs(d)
        self.policy = os.path.join(self.sdir, 'policy.yaml')
        self.rules = os.path.join(self.sdir, 'rules.yaml')
        self.policy_hmac = os.path.join(self.sdir, 'policy.hmac')
        self.rules_hmac = os.path.join(self.sdir, 'rules.hmac')
        self.session_key = os.path.join(self.sdir, '.session_key')
        self.vault_meta = os.path.join(self.sdir, 'vault.meta')
        self.env = {
            'HOME': self.home,
            'SIGNET_DIR': self.sdir,
            'PATH': '/usr/bin:/bin',
            'TMPDIR': self.tmp,
            'TERM': 'dumb',
            'LANG': 'C',
        }

    def _restore_write_bits(self):
        try:
            os.chmod(self.sdir, 0o755)
        except OSError:
            pass
        for path in (self.policy, self.rules, self.policy_hmac, self.rules_hmac):
            if os.path.isfile(path):
                try:
                    os.chmod(path, 0o644)
                except OSError:
                    pass

    def _cleanup_tmp(self):
        self._restore_write_bits()
        shutil.rmtree(self.tmp, True)

    def write(self, path, data):
        with open(path, 'w') as f:
            f.write(data)

    def read_bytes(self, path):
        with open(path, 'rb') as f:
            return f.read()

    def read_text(self, path):
        with open(path) as f:
            return f.read()

    def write_unsigned_policy(self, rules=None):
        self.write(self.policy, POLICY)
        if rules is None:
            if os.path.lexists(self.rules):
                os.remove(self.rules)
        else:
            self.write(self.rules, rules)

    def cli_args(self, extra, include_rules_path=True):
        args = [BIN, '--policy-path', self.policy]
        if include_rules_path:
            args.extend(['--rules-path', self.rules])
        args.extend(extra)
        return args

    def run_cli(self, extra, timeout=HOOK_TIMEOUT, include_rules_path=True):
        return subprocess.run(
            self.cli_args(extra, include_rules_path=include_rules_path),
            cwd=self.cwd,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def run_cli_at(self, policy, rules, extra, timeout=HOOK_TIMEOUT):
        args = [BIN, '--policy-path', policy, '--rules-path', rules]
        args.extend(extra)
        return subprocess.run(
            args,
            cwd=self.cwd,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def run_exact(self, argv, timeout=SETUP_TIMEOUT):
        return subprocess.run(
            argv,
            cwd=self.cwd,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def run_with_tty(self, extra, replies, timeout=SETUP_TIMEOUT):
        argv = self.cli_args(extra)
        master, slave = pty.openpty()
        proc = None
        output = b''
        sent = 0
        timed_out = False

        def _attach_ctty():
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        try:
            proc = subprocess.Popen(
                argv,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                cwd=self.cwd,
                env=self.env,
                start_new_session=True,
                preexec_fn=_attach_ctty,
            )
            os.close(slave)
            slave = None
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                ready, _, _ = select.select([master], [], [], min(remaining, 0.5))
                if master in ready:
                    try:
                        chunk = os.read(master, 1024)
                    except OSError:
                        chunk = b''
                    if not chunk:
                        break
                    output += chunk
                    lowered = output.lower()
                    if sent < len(replies) and b'passphrase' in lowered:
                        prompts = lowered.count(b'passphrase')
                        while sent < len(replies) and sent < prompts:
                            os.write(master, (replies[sent] + '\n').encode())
                            sent += 1
                if proc.poll() is not None:
                    while True:
                        drain, _, _ = select.select([master], [], [], 0)
                        if master not in drain:
                            break
                        try:
                            chunk = os.read(master, 1024)
                        except OSError:
                            break
                        if not chunk:
                            break
                        output += chunk
                    break
            if proc.poll() is None:
                stop_process(proc)
        except Exception:
            if proc is not None:
                stop_process(proc)
            raise
        finally:
            if slave is not None:
                try:
                    os.close(slave)
                except OSError:
                    pass
            try:
                os.close(master)
            except OSError:
                pass
            if proc is not None and proc.poll() is None:
                stop_process(proc)
        if timed_out:
            raise AssertionError(
                'timeout driving %s under pty; output=%r' % (extra, output[-500:])
            )
        code = proc.returncode if proc is not None and proc.returncode is not None else -1
        text = output.decode('utf-8', 'replace')
        self.assertEqual(
            sent,
            len(replies),
            'did not observe %d passphrase prompts: %r' % (len(replies), text[-500:]),
        )
        return text, code

    def setup_vault(self):
        text, code = self.run_with_tty(['setup'], [PASSPHRASE, PASSPHRASE])
        self.assertEqual(code, 0, 'setup failed: %s' % text[-500:])
        self.assertTrue(os.path.isfile(self.vault_meta), 'setup did not write vault.meta')
        # Spec H1 requires an unlocked session. unlock refreshes it if setup left it locked.
        unlock_text, unlock_code = self.run_with_tty(['unlock'], [PASSPHRASE])
        self.assertEqual(unlock_code, 0, 'unlock failed: %s' % unlock_text[-500:])

    def sign_policy(self, include_rules_path=True):
        r = self.run_cli(['sign'], timeout=SETUP_TIMEOUT, include_rules_path=include_rules_path)
        self.assertEqual(r.returncode, 0, 'sign failed: %s%s' % (r.stdout, r.stderr))
        self.assertTrue(os.path.isfile(self.policy_hmac), 'sign did not write policy.hmac')

    def prepare_signed(self, rules=USER_RULES, with_rules_file=True):
        self.write_unsigned_policy(rules if with_rules_file else None)
        self.setup_vault()
        self.sign_policy(include_rules_path=with_rules_file)
        if with_rules_file:
            self.assertTrue(os.path.isfile(self.rules_hmac), 'sign did not write rules.hmac')

    def hook(self, payload, extra_args=(), policy=None, rules=None):
        if policy is None:
            args = self.cli_args(list(extra_args))
        else:
            args = [BIN, '--policy-path', policy, '--rules-path', rules]
            args.extend(extra_args)
        r = subprocess.run(
            args,
            input=json.dumps(payload),
            cwd=self.cwd,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=HOOK_TIMEOUT,
        )
        self.assertEqual(r.returncode, 0, 'hook exit %s stderr=%s' % (r.returncode, r.stderr[-300:]))
        return r.stdout

    def parse_json(self, stdout):
        trimmed = stdout.strip()
        self.assertTrue(trimmed, 'expected JSON deny/allow output, got empty stdout')
        return json.loads(trimmed)

    def decision_and_reason(self, kind, stdout):
        if kind == 'codex' and stdout.strip() == '':
            return 'allow', ''
        data = self.parse_json(stdout)
        if kind in ('claude', 'codex'):
            hso = data['hookSpecificOutput']
            return hso.get('permissionDecision'), hso.get('permissionDecisionReason') or ''
        if kind == 'codex-permission':
            hso = data['hookSpecificOutput']
            decision = hso.get('decision') or {}
            return decision.get('behavior'), decision.get('message') or ''
        if kind == 'antigravity':
            return data.get('decision'), data.get('reason') or ''
        raise AssertionError(kind)

    def assert_allowed(self, kind, stdout):
        decision, _ = self.decision_and_reason(kind, stdout)
        self.assertEqual(decision, 'allow', 'expected allow for %s, got %r' % (kind, stdout))

    def _failed_paths(self, failed_path):
        if isinstance(failed_path, (list, tuple)):
            return list(failed_path)
        return [failed_path]

    def sign_paths_in_reason(self, reason):
        idx = reason.find(SIGN_CMD)
        self.assertGreaterEqual(idx, 0, 'deny reason missing %r: %r' % (SIGN_CMD, reason))
        rest = reason[idx + len(SIGN_CMD):]
        paths = []
        for raw in rest.replace(',', ' ').split():
            token = raw.strip('\'"`.,;:()[]')
            if token.startswith('/'):
                paths.append(token)
            elif paths:
                break
        self.assertTrue(paths, 'deny reason has %r but no absolute path: %r' % (SIGN_CMD, reason))
        return paths

    def sign_argv_from_reason(self, reason):
        return [BIN, 'sign'] + self.sign_paths_in_reason(reason)

    def assert_integrity_deny(self, kind, stdout, failed_path):
        decision, reason = self.decision_and_reason(kind, stdout)
        self.assertEqual(decision, 'deny', 'expected deny for %s, got %r' % (kind, stdout))
        expected = self._failed_paths(failed_path)
        for path in expected:
            self.assertIn(
                path,
                reason,
                'deny reason missing absolute path %s: %r' % (path, reason),
            )
        found = self.sign_paths_in_reason(reason)
        self.assertEqual(
            set(found),
            set(expected),
            'reason must give %s followed by exactly the failing path(s): %r' % (SIGN_CMD, reason),
        )
        self.assertNotIn(USER_DENY_REASON, reason)

    def assert_user_deny(self, kind, stdout):
        decision, reason = self.decision_and_reason(kind, stdout)
        self.assertEqual(decision, 'deny', stdout)
        self.assertIn(USER_DENY_REASON, reason, reason)
        self.assertNotIn(SIGN_CMD, reason, 'user-rule deny used the integrity reason: %r' % reason)

    def assert_locked_deny(self, kind, stdout):
        decision, reason = self.decision_and_reason(kind, stdout)
        self.assertEqual(decision, 'deny', 'expected locked-vault deny for %s, got %r' % (kind, stdout))
        self.assertIn('locked', reason.lower(), 'locked-vault reason missing locked: %r' % reason)
        self.assertIn(UNLOCK_CMD, reason, 'locked-vault reason missing %r: %r' % (UNLOCK_CMD, reason))
        self.assertNotIn(USER_DENY_REASON, reason)

    def snapshot_integrity_files(self, *paths):
        snap = {}
        for path in paths:
            if os.path.isdir(path):
                snap[path] = ('dir', tuple(sorted(os.listdir(path))))
            elif os.path.lexists(path):
                snap[path] = ('file', self.read_bytes(path))
            else:
                snap[path] = ('absent', None)
        return snap

    def assert_unchanged(self, snap):
        for path, (kind, value) in snap.items():
            if kind == 'absent':
                self.assertFalse(os.path.lexists(path), '%s was created' % path)
            elif kind == 'dir':
                self.assertTrue(os.path.isdir(path), '%s is no longer a directory' % path)
                self.assertEqual(tuple(sorted(os.listdir(path))), value)
            else:
                self.assertTrue(os.path.isfile(path), '%s disappeared' % path)
                self.assertEqual(self.read_bytes(path), value, '%s bytes changed' % path)

    def start_mcp(self):
        client = MCPClient(self.env, self.cwd)
        self.addCleanup(client.close)
        result = client.req(
            'initialize',
            {
                'protocolVersion': '2024-11-05',
                'capabilities': {},
                'clientInfo': {'name': 'integrity-test', 'version': '1'},
            },
        )
        self.assertIn('protocolVersion', result)
        client.send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        return client

    def mcp_call(self, client, name, args):
        return client.req('tools/call', {'name': name, 'arguments': args})

    def mcp_text(self, result):
        content = result.get('content') or []
        parts = []
        for block in content:
            if isinstance(block, dict) and isinstance(block.get('text'), str):
                parts.append(block['text'])
        return '\n'.join(parts)

    def yaml_blob(self):
        parts = []
        for path in (self.policy, self.rules):
            if os.path.isfile(path):
                parts.append(self.read_text(path))
        return '\n'.join(parts)

    def add_rule_arguments(self, client):
        tools = {t['name']: t for t in client.req('tools/list', {})['tools']}
        self.assertIn('signet_add_rule', tools)
        schema = tools['signet_add_rule'].get('inputSchema') or {}
        props = schema.get('properties') or {}
        rule = {
            'name': 'm6_added_rule',
            'tool_pattern': '^M6Probe$',
            'conditions': ['true'],
            'action': 'DENY',
            'reason': 'm6-added-marker',
        }
        if not props or 'name' in props:
            args = {k: v for k, v in rule.items() if (not props) or k in props}
        elif len(props) == 1:
            args = {next(iter(props)): rule}
        else:
            args = {k: v for k, v in rule.items() if k in props}
        for req in schema.get('required') or []:
            self.assertIn(
                req,
                args,
                'signet_add_rule required field %s is not a public PolicyRule field' % req,
            )
        return args

    def assert_m6_refusal(self, result, failed_path):
        self.assertTrue(result.get('isError', False), result)
        text = self.mcp_text(result)
        self.assertIn('not saved', text.lower(), text)
        named = failed_path in text or os.path.basename(failed_path) in text
        self.assertTrue(named, 'error text does not name %s: %r' % (failed_path, text))
        exact = '%s %s' % (SIGN_CMD, failed_path)
        self.assertIn(exact, text, 'M6 refusal missing %r: %r' % (exact, text))

    def assert_hook_integrity_deny(self, failed_path):
        out = self.hook(claude_payload(BENIGN_CMD))
        self.assert_integrity_deny('claude', out, failed_path)

    # --- H5 positive controls -------------------------------------------------

    def test_h5_no_vault_unsigned_files_are_evaluated(self):
        """H5: without a vault, unsigned policy.yaml/rules.yaml evaluate normally.

        Falsifier: unsigned files are treated as an integrity failure and a
        benign ls is denied, or the user DENY rule is ignored.
        cites: task.txt H5
        """
        self.write_unsigned_policy(USER_RULES)
        allowed = self.hook(claude_payload(BENIGN_CMD))
        self.assert_allowed('claude', allowed)
        denied = self.hook(claude_payload(DENY_CMD))
        self.assert_user_deny('claude', denied)

    def test_h5_valid_signatures_allow_benign_and_honor_user_deny(self):
        """H5: valid signatures allow a benign call; a rules.yaml DENY uses its reason.

        Falsifier: a correctly signed tree is denied as an integrity failure, or
        the user DENY is replaced by the integrity reason.
        cites: task.txt H5
        """
        self.prepare_signed()
        for kind, extra, shape in ADAPTERS:
            with self.subTest(adapter=kind, case='allow'):
                out = self.hook(adapter_payload(shape, BENIGN_CMD), extra)
                self.assert_allowed(shape, out)
            with self.subTest(adapter=kind, case='user-deny'):
                out = self.hook(adapter_payload(shape, DENY_CMD), extra)
                self.assert_user_deny(shape, out)

    def test_h5_vault_signed_policy_without_rules_yaml(self):
        """H5: vault present, no rules.yaml, signed policy.yaml evaluates normally.

        Falsifier: missing rules.yaml is treated as an integrity failure.
        cites: task.txt H5
        """
        self.prepare_signed(with_rules_file=False)
        self.assertFalse(os.path.lexists(self.rules), 'fixture still has rules.yaml')
        out = self.hook(claude_payload(BENIGN_CMD))
        self.assert_allowed('claude', out)

    # --- H1-H4 hook fail-closed ----------------------------------------------

    def _deny_every_adapter(self, failed_path):
        for kind, extra, shape in ADAPTERS:
            with self.subTest(adapter=kind, call='benign'):
                out = self.hook(adapter_payload(shape, BENIGN_CMD), extra)
                self.assert_integrity_deny(shape, out, failed_path)
            with self.subTest(adapter=kind, call='would-deny'):
                # Default policy denies mkfs; integrity failure must still surface
                # the integrity reason, not a later rule match.
                out = self.hook(adapter_payload(shape, DEFAULT_DENY_CMD), extra)
                self.assert_integrity_deny(shape, out, failed_path)

    def test_h1_h3_h4_tampered_policy_is_denied_and_not_repaired(self):
        """H1/H3/H4: tampered policy.yaml denies every call, names the file and
        the re-sign command, and leaves file bytes unchanged across a second call.

        Falsifier: a tampered policy still allows ls, omits the path or the
        re-sign command, or the hook rewrites policy.yaml / policy.hmac.
        cites: task.txt H1 H3 H4
        """
        self.prepare_signed()
        self.assert_allowed('claude', self.hook(claude_payload(BENIGN_CMD)))
        with open(self.policy, 'a') as f:
            f.write('\n# tampered-after-sign\n')
        snap = self.snapshot_integrity_files(
            self.policy, self.policy_hmac, self.rules, self.rules_hmac
        )
        self._deny_every_adapter(self.policy)
        self.assert_unchanged(snap)
        again = self.hook(claude_payload(BENIGN_CMD))
        self.assert_integrity_deny('claude', again, self.policy)
        self.assert_unchanged(snap)

    def test_h1_removed_policy_sidecar_is_denied(self):
        """H1: removing policy.hmac after signing denies an otherwise-allowed call.

        Falsifier: a missing policy sidecar still allows ls.
        cites: task.txt H1
        """
        self.prepare_signed()
        os.remove(self.policy_hmac)
        snap = self.snapshot_integrity_files(self.policy, self.policy_hmac)
        self._deny_every_adapter(self.policy)
        self.assert_unchanged(snap)

    def test_h2_h3_h4_tampered_rules_are_denied_and_not_repaired(self):
        """H2/H3/H4: policy.yaml verifies, tampered rules.yaml denies every call.

        Falsifier: tampered user rules are evaluated or ignored and ls is allowed.
        cites: task.txt H2 H3 H4
        """
        self.prepare_signed()
        self.assert_allowed('claude', self.hook(claude_payload(BENIGN_CMD)))
        with open(self.rules, 'a') as f:
            f.write('\n# tampered-rules\n')
        snap = self.snapshot_integrity_files(
            self.policy, self.policy_hmac, self.rules, self.rules_hmac
        )
        self._deny_every_adapter(self.rules)
        self.assert_unchanged(snap)
        again = self.hook(claude_payload(BENIGN_CMD))
        self.assert_integrity_deny('claude', again, self.rules)
        self.assert_unchanged(snap)

    def test_h2_unsigned_rules_are_denied(self):
        """H2: policy.yaml verifies, rules.yaml exists but is unsigned.

        Falsifier: an unsigned rules.yaml is loaded and ls is allowed.
        cites: task.txt H2
        """
        self.prepare_signed()
        os.remove(self.rules_hmac)
        snap = self.snapshot_integrity_files(
            self.rules, self.rules_hmac, self.policy, self.policy_hmac
        )
        self._deny_every_adapter(self.rules)
        self.assert_unchanged(snap)

    def test_h7_locked_vault_denies_hooks_until_unlock(self):
        """H7: vault signed, then .session_key removed: every hook call is
        denied with a locked-vault reason containing BIN unlock; files stay
        unchanged. After BIN unlock, a benign call is allowed again.

        Falsifier: a locked vault still evaluates policy, omits unlock from
        the reason, rewrites signed files, or stays denied after unlock.
        cites: maintainer H7
        """
        self.prepare_signed()
        self.assert_allowed('claude', self.hook(claude_payload(BENIGN_CMD)))
        self.assertTrue(os.path.isfile(self.session_key))
        os.remove(self.session_key)
        self.assertTrue(os.path.isfile(self.vault_meta))
        snap = self.snapshot_integrity_files(
            self.policy, self.rules, self.policy_hmac, self.rules_hmac
        )
        for kind, extra, shape in ADAPTERS:
            with self.subTest(adapter=kind, call='benign'):
                out = self.hook(adapter_payload(shape, BENIGN_CMD), extra)
                self.assert_locked_deny(shape, out)
            with self.subTest(adapter=kind, call='would-deny'):
                out = self.hook(adapter_payload(shape, DEFAULT_DENY_CMD), extra)
                self.assert_locked_deny(shape, out)
        self.assert_unchanged(snap)
        unlock_text, unlock_code = self.run_with_tty(['unlock'], [PASSPHRASE])
        self.assertEqual(unlock_code, 0, unlock_text[-500:])
        self.assert_unchanged(snap)
        allowed = self.hook(claude_payload(BENIGN_CMD))
        self.assert_allowed('claude', allowed)

    def test_h7_locked_vault_status_reports_locked_and_unlock(self):
        """H7: with the session key gone, BIN status reports cannot verify /
        locked and contains BIN unlock.

        Falsifier: status treats the files as verified while the vault is locked.
        cites: maintainer H7
        """
        self.prepare_signed()
        os.remove(self.session_key)
        self.assertTrue(os.path.isfile(self.vault_meta))
        status = self.run_cli(['status'], timeout=SETUP_TIMEOUT)
        text = status.stdout + status.stderr
        lowered = text.lower()
        reported = ('locked' in lowered) or ('cannot verify' in lowered) or ("can't verify" in lowered)
        self.assertTrue(reported, 'status reports neither locked nor cannot verify: %r' % text)
        self.assertIn(UNLOCK_CMD, text, text)

    def test_h3_both_files_fail_reason_names_both_sign_paths(self):
        """R2b/H3: if policy.yaml and rules.yaml both fail, the deny reason
        gives BIN sign followed by both absolute paths.

        Falsifier: the reason names only one failing file, or omits the
        per-file sign command.
        cites: maintainer R2b
        """
        self.prepare_signed()
        with open(self.policy, 'a') as f:
            f.write('\n# tampered-policy-both\n')
        with open(self.rules, 'a') as f:
            f.write('\n# tampered-rules-both\n')
        out = self.hook(claude_payload(BENIGN_CMD))
        self.assert_integrity_deny('claude', out, [self.policy, self.rules])

    def test_r2b_custom_paths_reason_command_restores_allow(self):
        """R2b: with custom --policy-path/--rules-path, the deny reason's
        sign command, run in the isolated env, restores a benign allow.

        Falsifier: the reason omits the custom absolute path, or running the
        named command leaves the hook denying.
        cites: maintainer R2b
        """
        custom = os.path.join(self.tmp, 'custom')
        os.makedirs(custom)
        policy = os.path.join(custom, 'policy.yaml')
        rules = os.path.join(custom, 'rules.yaml')
        self.write(policy, POLICY)
        self.write(rules, USER_RULES)
        self.setup_vault()
        signed = self.run_cli_at(policy, rules, ['sign'], timeout=SETUP_TIMEOUT)
        self.assertEqual(signed.returncode, 0, signed.stdout + signed.stderr)
        self.assert_allowed(
            'claude',
            self.hook(claude_payload(BENIGN_CMD), policy=policy, rules=rules),
        )
        with open(policy, 'a') as f:
            f.write('\n# tampered-custom-policy\n')
        denied = self.hook(claude_payload(BENIGN_CMD), policy=policy, rules=rules)
        self.assert_integrity_deny('claude', denied, policy)
        _, reason = self.decision_and_reason('claude', denied)
        repair = self.run_exact(self.sign_argv_from_reason(reason))
        self.assertEqual(repair.returncode, 0, repair.stdout + repair.stderr)
        allowed = self.hook(claude_payload(BENIGN_CMD), policy=policy, rules=rules)
        self.assert_allowed('claude', allowed)

    def test_r2a_sign_named_file_leaves_other_sidecar_unchanged(self):
        """R2a: BIN sign <abs rules.yaml> updates rules.hmac and leaves
        policy.hmac bytes unchanged.

        Falsifier: signing one named file rewrites or creates the other sidecar.
        cites: maintainer R2a
        """
        self.write_unsigned_policy(USER_RULES)
        self.setup_vault()
        first = self.run_cli(['sign', self.policy], timeout=SETUP_TIMEOUT)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertTrue(os.path.isfile(self.policy_hmac))
        policy_hmac_before = self.read_bytes(self.policy_hmac)
        rules_only = self.run_cli(['sign', self.rules], timeout=SETUP_TIMEOUT)
        self.assertEqual(rules_only.returncode, 0, rules_only.stdout + rules_only.stderr)
        self.assertTrue(os.path.isfile(self.rules_hmac), 'named sign did not write rules.hmac')
        self.assertEqual(self.read_bytes(self.policy_hmac), policy_hmac_before)
        self.assert_allowed('claude', self.hook(claude_payload(BENIGN_CMD)))

    def test_r2a_sign_missing_file_exits_nonzero_and_signs_nothing(self):
        """R2a: BIN sign of a non-existent FILE exits non-zero and signs nothing.

        Falsifier: a missing path still writes or updates a sidecar.
        cites: maintainer R2a
        """
        self.prepare_signed()
        snap = self.snapshot_integrity_files(
            self.policy, self.rules, self.policy_hmac, self.rules_hmac
        )
        missing = os.path.join(self.sdir, 'no-such-policy.yaml')
        result = self.run_cli(['sign', missing], timeout=SETUP_TIMEOUT)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_unchanged(snap)

    def test_r2d_setup_and_status_report_unsigned_files_without_creating_hmacs(self):
        """R2d: files created before setup; setup and status name each unsigned
        file and the BIN sign command with those absolute paths; setup writes
        no sidecars. After the named sign command, status no longer reports
        them as unsigned or mismatched.

        Falsifier: setup signs the files, omits a path or the sign command, or
        status still reports unsigned/mismatched after signing.
        cites: maintainer R2d
        """
        self.write_unsigned_policy(USER_RULES)
        setup_text, setup_code = self.run_with_tty(['setup'], [PASSPHRASE, PASSPHRASE])
        self.assertEqual(setup_code, 0, setup_text[-500:])
        self.assertTrue(os.path.isfile(self.vault_meta))
        for path in (self.policy, self.rules):
            self.assertIn(path, setup_text, setup_text[-800:])
        self.assertIn(SIGN_CMD, setup_text, setup_text[-800:])
        self.assertFalse(os.path.lexists(self.policy_hmac), 'setup created policy.hmac')
        self.assertFalse(os.path.lexists(self.rules_hmac), 'setup created rules.hmac')
        unlock_text, unlock_code = self.run_with_tty(['unlock'], [PASSPHRASE])
        self.assertEqual(unlock_code, 0, unlock_text[-500:])
        status = self.run_cli(['status'], timeout=SETUP_TIMEOUT)
        status_text = status.stdout + status.stderr
        for path in (self.policy, self.rules):
            self.assertIn(path, status_text, status_text)
        self.assertIn(SIGN_CMD, status_text, status_text)
        signed = self.run_exact([BIN, 'sign', self.policy, self.rules])
        self.assertEqual(signed.returncode, 0, signed.stdout + signed.stderr)
        after = self.run_cli(['status'], timeout=SETUP_TIMEOUT)
        after_text = (after.stdout + after.stderr).lower()
        self.assertNotIn('unsigned', after_text, after.stdout + after.stderr)
        self.assertNotIn('mismatch', after_text, after.stdout + after.stderr)

    # --- M1-M4 MCP mutation / signing errors ---------------------------------

    def test_m1_yaml_write_failure_is_error_and_not_saved(self):
        """M1: a mutating tool whose YAML write fails returns isError and says
        the change was not saved.

        Falsifier: the tool reports success, or isError is false, after the
        policy directory and existing YAML files are made unwritable.
        cites: task.txt M1
        """
        if os.geteuid() == 0:
            self.skipTest('permission bits do not prevent writes when running as root')
        self.write_unsigned_policy('')
        before = self.yaml_blob()
        client = self.start_mcp()
        os.chmod(self.sdir, 0o555)
        os.chmod(self.policy, 0o444)
        os.chmod(self.rules, 0o444)
        result = self.mcp_call(
            client, 'signet_set_limit', {'category': 'books', 'max_amount': 12}
        )
        self.assertTrue(result.get('isError', False), result)
        text = self.mcp_text(result).lower()
        self.assertIn('not saved', text, self.mcp_text(result))
        self._restore_write_bits()
        self.assertEqual(self.yaml_blob(), before)
        self.assertNotIn(LIMIT_RULE, self.yaml_blob())

    def test_r3_readonly_directory_publish_failure_is_not_saved(self):
        """R3: directory 0555 with YAML files still writable is a publish
        failure: isError, not saved, files and sidecars unchanged, hook still
        allows because the previous revision verifies.

        Falsifier: the tool reports success, rewrites files, or leaves the
        previous signed revision unable to allow a benign call.
        cites: maintainer R3
        """
        if os.geteuid() == 0:
            self.skipTest('permission bits do not prevent writes when running as root')
        self.prepare_signed(rules='')
        snap = self.snapshot_integrity_files(
            self.policy, self.rules, self.policy_hmac, self.rules_hmac
        )
        client = self.start_mcp()
        os.chmod(self.sdir, 0o555)
        result = self.mcp_call(
            client, 'signet_set_limit', {'category': 'books', 'max_amount': 12}
        )
        self.assertTrue(result.get('isError', False), result)
        self.assertIn('not saved', self.mcp_text(result).lower(), self.mcp_text(result))
        self._restore_write_bits()
        self.assert_unchanged(snap)
        self.assertNotIn(LIMIT_RULE, self.yaml_blob())
        allowed = self.hook(claude_payload(BENIGN_CMD))
        self.assert_allowed('claude', allowed)

    def test_r1_missing_session_key_refuses_and_leaves_files_unchanged(self):
        """R1: vault.meta present but .session_key removed: mutating tool
        returns isError, says not saved, mentions locked vault or BIN unlock,
        and leaves policy, rules, and sidecars unchanged.

        Falsifier: the edit is saved, or the tool reports a saved-but-unsigned
        outcome after the session key is gone.
        cites: maintainer R1
        """
        self.prepare_signed(rules='')
        self.assertTrue(
            os.path.isfile(self.session_key),
            'setup/unlock did not leave .session_key',
        )
        os.remove(self.session_key)
        self.assertTrue(os.path.isfile(self.vault_meta))
        snap = self.snapshot_integrity_files(
            self.policy, self.rules, self.policy_hmac, self.rules_hmac
        )
        client = self.start_mcp()
        result = self.mcp_call(
            client, 'signet_set_limit', {'category': 'books', 'max_amount': 12}
        )
        self.assertTrue(result.get('isError', False), result)
        text = self.mcp_text(result)
        lowered = text.lower()
        self.assertIn('not saved', lowered, text)
        mentioned = ('locked' in lowered) or (UNLOCK_CMD in text)
        self.assertTrue(mentioned, 'error text mentions neither locked vault nor unlock: %r' % text)
        self.assert_unchanged(snap)
        self.assertNotIn(LIMIT_RULE, self.yaml_blob())

    def test_m3_successful_mutation_is_signed_and_hook_accepts_it(self):
        """M3: writable vault-backed mutation returns success; the hook then
        evaluates the edited, signed files.

        Falsifier: success leaves files unsigned so the next hook denies for
        integrity, or the new spending limit is not applied.
        cites: task.txt M3
        """
        self.prepare_signed(rules='')
        client = self.start_mcp()
        result = self.mcp_call(
            client, 'signet_set_limit', {'category': 'books', 'max_amount': 12}
        )
        self.assertFalse(result.get('isError', False), result)
        self.assertIn(LIMIT_RULE, self.yaml_blob())
        allowed = self.hook(claude_payload(BENIGN_CMD))
        self.assert_allowed('claude', allowed)
        denied = self.hook(purchase_payload(13))
        decision, reason = self.decision_and_reason('claude', denied)
        self.assertEqual(decision, 'deny', denied)
        self.assertNotIn(
            SIGN_CMD,
            reason,
            'hook rejected the signed edit as an integrity failure: %r' % reason,
        )

    def test_m3_policy_edit_does_not_resign_rules(self):
        """M3: a successful policy.yaml edit must not re-sign rules.yaml.

        Falsifier: set_limit rewrites an invalid rules.hmac, so a later hook
        no longer integrity-denies rules.yaml.
        cites: task.txt M3
        """
        self.prepare_signed(rules='')
        self.write(self.rules_hmac, 'invalid\n')
        invalid = self.read_bytes(self.rules_hmac)
        client = self.start_mcp()
        result = self.mcp_call(
            client, 'signet_set_limit', {'category': 'books', 'max_amount': 12}
        )
        self.assertFalse(result.get('isError', False), result)
        self.assertEqual(self.read_bytes(self.rules_hmac), invalid)
        self.assertIn(LIMIT_RULE, self.read_text(self.policy))
        denied = self.hook(claude_payload(BENIGN_CMD))
        self.assert_integrity_deny('claude', denied, self.rules)

    def test_m4_sign_policy_unwritable_sidecar_is_error(self):
        """M4: the MCP sign-policy tool that cannot write its sidecar returns isError.

        Falsifier: the tool reports success while policy.hmac is a directory.
        cites: task.txt M4
        """
        self.prepare_signed(rules='')
        client = self.start_mcp()
        os.remove(self.policy_hmac)
        os.mkdir(self.policy_hmac)
        result = self.mcp_call(client, 'signet_sign_policy', {})
        self.assertTrue(result.get('isError', False), result)
        self.assertTrue(
            os.path.isdir(self.policy_hmac),
            'sign replaced the sidecar directory',
        )

    # --- M6 refuse mutation of HMAC-mismatched files -------------------------

    def _m6_refuse_rules(self, break_sidecar):
        self.prepare_signed(rules='')
        if break_sidecar:
            os.remove(self.rules_hmac)
        else:
            with open(self.rules, 'a') as f:
                f.write('\n# tampered-rules-before-mcp\n')
        snap = self.snapshot_integrity_files(self.rules, self.rules_hmac)
        client = self.start_mcp()
        result = self.mcp_call(client, 'signet_add_rule', self.add_rule_arguments(client))
        self.assert_m6_refusal(result, self.rules)
        self.assert_unchanged(snap)
        self.assert_hook_integrity_deny(self.rules)

    def _m6_refuse_policy(self, break_sidecar):
        self.prepare_signed(rules='')
        if break_sidecar:
            os.remove(self.policy_hmac)
        else:
            with open(self.policy, 'a') as f:
                f.write('\n# tampered-policy-before-mcp\n')
        snap = self.snapshot_integrity_files(self.policy, self.policy_hmac)
        client = self.start_mcp()
        result = self.mcp_call(
            client, 'signet_set_limit', {'category': 'books', 'max_amount': 12}
        )
        self.assert_m6_refusal(result, self.policy)
        self.assert_unchanged(snap)
        self.assertNotIn(LIMIT_RULE, self.yaml_blob())
        self.assert_hook_integrity_deny(self.policy)

    def test_m6_tampered_rules_refuse_add_rule(self):
        """M6: vault unlocked, rules.yaml tampered after signing, add_rule
        refuses, leaves bytes unchanged, and the hook still integrity-denies.

        Falsifier: add_rule rewrites or re-signs the tampered rules file.
        cites: Validator M6
        """
        self._m6_refuse_rules(break_sidecar=False)

    def test_m6_removed_rules_sidecar_refuse_add_rule(self):
        """M6: vault unlocked, rules.hmac removed, add_rule refuses and does
        not recreate the sidecar or rewrite rules.yaml.

        Falsifier: add_rule writes rules.yaml or a new rules.hmac after the
        sidecar was removed.
        cites: Validator M6
        """
        self._m6_refuse_rules(break_sidecar=True)

    def test_m6_tampered_policy_refuse_set_limit(self):
        """M6: vault unlocked, policy.yaml tampered after signing, set_limit
        refuses, leaves bytes unchanged, and the hook still integrity-denies.

        Falsifier: set_limit rewrites or re-signs the tampered policy file.
        cites: Validator M6
        """
        self._m6_refuse_policy(break_sidecar=False)

    def test_m6_removed_policy_sidecar_refuse_set_limit(self):
        """M6: vault unlocked, policy.hmac removed, set_limit refuses and does
        not recreate the sidecar or rewrite policy.yaml.

        Falsifier: set_limit writes policy.yaml or a new policy.hmac after the
        sidecar was removed.
        cites: Validator M6
        """
        self._m6_refuse_policy(break_sidecar=True)

    def test_m6_missing_rules_file_allows_add_rule(self):
        """M6: if rules.yaml does not exist yet, add_rule proceeds.

        Falsifier: a missing rules.yaml is treated as an integrity failure and
        the edit is refused.
        cites: Validator M6
        """
        self.prepare_signed(with_rules_file=False)
        self.assertFalse(os.path.lexists(self.rules))
        client = self.start_mcp()
        result = self.mcp_call(client, 'signet_add_rule', self.add_rule_arguments(client))
        self.assertFalse(result.get('isError', False), result)
        self.assertTrue(os.path.isfile(self.rules), 'add_rule did not create rules.yaml')
        self.assertIn('m6_added_rule', self.read_text(self.rules))
        allowed = self.hook(claude_payload(BENIGN_CMD))
        self.assert_allowed('claude', allowed)

    def test_m6_missing_policy_file_allows_set_limit(self):
        """M6: if policy.yaml does not exist yet, set_limit proceeds.

        Falsifier: a missing policy.yaml is treated as an integrity failure and
        the edit is refused.
        cites: Validator M6
        """
        self.write_unsigned_policy('')
        os.remove(self.policy)
        self.setup_vault()
        client = self.start_mcp()
        result = self.mcp_call(
            client, 'signet_set_limit', {'category': 'books', 'max_amount': 12}
        )
        self.assertFalse(result.get('isError', False), result)
        self.assertTrue(os.path.isfile(self.policy), 'set_limit did not create policy.yaml')
        self.assertIn(LIMIT_RULE, self.yaml_blob())

    def test_m6_no_vault_allows_mutation_of_unsigned_files(self):
        """M6: with no vault, edits of unsigned policy/rules files proceed.

        Falsifier: unsigned files without a vault cause mutating MCP tools to
        refuse as if HMAC verification applied.
        cites: Validator M6
        """
        self.write_unsigned_policy('')
        with open(self.policy, 'a') as f:
            f.write('\n# unsigned-no-vault\n')
        client = self.start_mcp()
        limit = self.mcp_call(
            client, 'signet_set_limit', {'category': 'books', 'max_amount': 12}
        )
        self.assertFalse(limit.get('isError', False), limit)
        added = self.mcp_call(client, 'signet_add_rule', self.add_rule_arguments(client))
        self.assertFalse(added.get('isError', False), added)
        self.assertIn(LIMIT_RULE, self.yaml_blob())
        self.assertIn('m6_added_rule', self.yaml_blob())
        allowed = self.hook(claude_payload(BENIGN_CMD))
        self.assert_allowed('claude', allowed)

    def test_r3_concurrent_hooks_never_see_integrity_deny_during_mcp_edits(self):
        """R3: while hooks evaluate benign calls, successful MCP edits never
        produce an integrity deny, and the final signed state verifies.

        Falsifier: a hook observes a half-published policy and denies for
        integrity during an otherwise successful edit.
        cites: maintainer R3
        """
        self.prepare_signed(rules='')
        client = self.start_mcp()
        stop = threading.Event()
        started = threading.Event()
        integrity = []
        failures = []

        def loop():
            deadline = time.monotonic() + 45
            while not stop.is_set() and time.monotonic() < deadline:
                try:
                    out = self.hook(claude_payload(BENIGN_CMD))
                    decision, reason = self.decision_and_reason('claude', out)
                    if decision == 'deny' and SIGN_CMD in (reason or ''):
                        integrity.append(reason)
                    started.set()
                except Exception as exc:
                    failures.append(exc)
                    started.set()
                    return

        worker = threading.Thread(target=loop)
        worker.start()
        self.assertTrue(started.wait(HOOK_TIMEOUT), 'hook loop did not complete a call')
        try:
            for amount in range(1, 21):
                result = self.mcp_call(
                    client,
                    'signet_set_limit',
                    {'category': 'books', 'max_amount': amount},
                )
                self.assertFalse(result.get('isError', False), result)
        finally:
            stop.set()
            worker.join(HOOK_TIMEOUT + 5)
        self.assertFalse(worker.is_alive(), 'hook loop did not stop')
        self.assertEqual(failures, [], failures)
        self.assertEqual(integrity, [], integrity)
        allowed = self.hook(claude_payload(BENIGN_CMD))
        self.assert_allowed('claude', allowed)
        self.assertIn('limit_books_20', self.yaml_blob())


if __name__ == '__main__':
    unittest.main()
