import os, json, shutil, subprocess, tempfile, unittest

BIN = os.environ.get('SIGNET_EVAL_BINARY', '')
REV = 'claude-functions-2.1.280-v1'
ERR = 'unqualified_claude_version_use_legacy'
SETTINGS = {'theme': 'dark', 'hooks': {'PreToolUse': [{'matcher': 'Foreign', 'hooks': [{'type': 'command', 'command': '/foreign/hook'}]}]}}


def last_json(out):
    try:
        return json.loads(out)
    except ValueError:
        pass
    for line in reversed(out.strip().splitlines()):
        line = line.strip()
        if line.startswith('{'):
            try:
                return json.loads(line)
            except ValueError:
                pass
    return {}


class InstallModern(unittest.TestCase):
    def setUp(self):
        self.assertTrue(os.path.isabs(BIN) and os.access(BIN, os.X_OK), 'SIGNET_EVAL_BINARY must be an absolute executable path')
        self.tmp = tempfile.mkdtemp(prefix='pr15-')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def install(self, script):
        root = tempfile.mkdtemp(dir=self.tmp)
        d = {k: os.path.join(root, k) for k in ('home', 'signet', 'claude', 'bin', 'cwd')}
        for p in d.values():
            os.makedirs(p)
        mock = os.path.join(d['bin'], 'claude')
        with open(mock, 'w') as f:
            f.write('#!/bin/sh\n' + script + '\n')
        os.chmod(mock, 0o755)
        open(os.path.join(d['signet'], 'disabled'), 'w').close()
        sp = os.path.join(d['claude'], 'settings.json')
        with open(sp, 'w') as f:
            json.dump(SETTINGS, f)
        with open(sp, 'rb') as f:
            before = f.read()
        env = {'PATH': d['bin'] + os.pathsep + os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': d['home'],
               'SIGNET_DIR': d['signet'], 'CLAUDE_CONFIG_DIR': d['claude'], 'TMPDIR': self.tmp}
        r = subprocess.run([BIN, 'integration', 'install-modern'], cwd=d['cwd'], env=env,
                           capture_output=True, text=True, timeout=15)
        return d, sp, before, r, last_json(r.stdout)

    def test_accepts_exact_qualified_builds(self):
        for v in ('2.1.274', '2.1.280', '2.1.352'):
            with self.subTest(version=v):
                d, sp, _, r, out = self.install('echo "%s (Claude Code)"' % v)
                self.assertEqual(out.get('status'), 'installed', r.stdout[-300:] + r.stderr[-300:])
                dest = os.path.join(d['claude'], 'skills', 'signet-eval-functions')
                self.assertTrue(os.path.isdir(dest), 'skill destination missing')
                with open(sp) as f:
                    s = json.load(f)
                self.assertEqual(s.get('theme'), 'dark')
                self.assertIn('/foreign/hook', json.dumps(s))
                self.assertTrue(os.path.exists(os.path.join(d['signet'], 'disabled')), 'disabled marker removed')
                found = {}
                for rt, _, files in os.walk(dest):
                    for n in files:
                        p = os.path.join(rt, n)
                        found[os.path.relpath(p, dest)] = p
                pj = [p for k, p in found.items() if k.endswith(os.path.join('.claude-plugin', 'plugin.json'))]
                ts = [p for k, p in found.items() if k.endswith(os.path.join('hooks', 'signet.ts'))]
                self.assertTrue(pj and ts, 'plugin.json or hooks/signet.ts not installed')
                with open(pj[0]) as f:
                    desc = json.load(f).get('description', '')
                self.assertIn('2.1.274', desc)
                self.assertIn('2.1.280', desc)
                self.assertIn('2.1.352', desc)
                for bad in ('2.1.274-2.1.280', '2.1.274 - 2.1.280', '2.1.274 through', '2.1.274 to 2.1.280', '>=', '2.1.27x'):
                    self.assertNotIn(bad, desc)
                with open(ts[0]) as f:
                    self.assertIn(REV, f.read())

    def test_rejects_unqualified_versions_without_writes(self):
        vers = ('2.1.273', '2.1.275', '2.1.277', '2.1.279', '2.1.281', '2.1.351', '2.1.353', '2.1.352-beta', '2.2.0', '2.1.280-beta', '2.1')
        cases = ['echo "%s (Claude Code)"' % v for v in vers]
        cases += ['echo garbage', 'echo "2.1.280 (Claude Code)"; exit 3']
        for c in cases:
            with self.subTest(mock=c):
                d, sp, before, r, out = self.install(c)
                self.assertNotEqual(out.get('status'), 'installed')
                self.assertIn(ERR, r.stdout, r.stdout[-300:])
                self.assertFalse(os.path.exists(os.path.join(d['claude'], 'skills', 'signet-eval-functions')))
                with open(sp, 'rb') as f:
                    self.assertEqual(f.read(), before, 'settings.json modified on rejection')
                self.assertTrue(os.path.exists(os.path.join(d['signet'], 'disabled')))


class CodexKindexEngagement(unittest.TestCase):
    """The real hook logs a Codex session's Kindex call and lets only that session edit."""
    KINDEX_DENY = 'No Kindex session engagement'
    PATCH = {'command': '*** Begin Patch\n*** Update File: src/lib.rs\n-a\n+b\n*** End Patch\n'}

    def setUp(self):
        self.assertTrue(os.path.isabs(BIN) and os.access(BIN, os.X_OK), 'SIGNET_EVAL_BINARY must be an absolute executable path')
        self.tmp = tempfile.mkdtemp(prefix='pr34-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        d = {k: os.path.join(self.tmp, k) for k in ('home', 'signet', 'cwd')}
        for p in d.values():
            os.makedirs(p)
        self.cwd = d['cwd']
        # Built from essentials only, so no inherited SIGNET*, CODEX*, CLAUDE* or other session ids.
        self.env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': d['home'],
                    'SIGNET_DIR': d['signet'], 'TMPDIR': self.tmp}
        self.setup_vault('pr34-passphrase')

    def setup_vault(self, passphrase):
        import pty, select, time
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(self.cwd)
                os.execve(BIN, [BIN, 'setup'], self.env)
            finally:
                os._exit(127)
        out, status, deadline = b'', None, time.monotonic() + 15

        def read(wait):
            try:
                return os.read(fd, 1024) if select.select([fd], [], [], wait)[0] else None
            except OSError:
                return b''
        try:
            for prompt in (b'Create vault passphrase:', b'Confirm passphrase:'):
                while prompt not in out:
                    left = deadline - time.monotonic()
                    self.assertGreater(left, 0, 'timed out waiting for %r: %r' % (prompt, out[-300:]))
                    chunk = read(left)
                    self.assertNotEqual(chunk, b'', 'setup closed its terminal early: %r' % out[-300:])
                    out += chunk or b''
                os.write(fd, passphrase.encode() + b'\n')
                out = out.replace(prompt, b'', 1)
            while status is None:
                self.assertGreater(deadline - time.monotonic(), 0, 'setup did not exit: %r' % out[-300:])
                out += read(0.1) or b''
                done, st = os.waitpid(pid, os.WNOHANG)
                status = st if done else None
            self.assertEqual(os.waitstatus_to_exitcode(status), 0, out[-300:])
        finally:
            os.close(fd)  # hangs up the child's terminal if it is still running
            reap = time.monotonic() + 5
            while status is None and time.monotonic() < reap:
                done, st = os.waitpid(pid, os.WNOHANG)
                status = st if done else time.sleep(0.05)

    def hook(self, session, tool, tool_input):
        payload = {'hook_event_name': 'PreToolUse', 'session_id': session, 'cwd': self.cwd,
                   'tool_name': tool, 'tool_input': tool_input}
        r = subprocess.run([BIN, '--adapter', 'codex'], input=json.dumps(payload), cwd=self.cwd,
                           env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(r.returncode, 0, r.stderr[-300:])
        return r.stdout

    def assert_kindex_denied(self, out):
        h = last_json(out).get('hookSpecificOutput', {})
        self.assertEqual(h.get('permissionDecision'), 'deny', out[-300:])
        self.assertIn(self.KINDEX_DENY, h.get('permissionDecisionReason', ''), out[-300:])

    def test_lane_kindex_search_lets_only_its_own_session_apply_patch(self):
        self.assert_kindex_denied(self.hook('session-a', 'apply_patch', self.PATCH))
        self.assertEqual(self.hook('session-a', 'mcp__lane_kindex__search', {'query': 'x'}).strip(), '')
        self.assertEqual(self.hook('session-a', 'apply_patch', self.PATCH).strip(), '', 'Codex prints nothing for allow')
        self.assert_kindex_denied(self.hook('session-b', 'apply_patch', self.PATCH))


if __name__ == '__main__':
    unittest.main()
