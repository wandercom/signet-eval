"""``signet-eval launch`` against the real Claude Code program.

Real: Claude Code (CLAUDE_BIN, or ``claude`` on PATH), its hooks, the wrapper,
the release binary and the operating system's sandbox.  Pretend: the model,
behind TLS on this machine, and the decision service.  Everything runs in a
folder of its own with a made-up key.  What a tool did is read from the disk
and from a listener outside the wall, never from what the model was told.

    SIGNET_EVAL_BINARY=... SIGNET_DECIDE_WRAPPER=... python3 tests/test_launch.py
"""
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from decision_support import NO, YES, Scratch, answer  # noqa: E402
from pretend_model import PretendModel  # noqa: E402

SIGNET = os.path.abspath(os.environ["SIGNET_EVAL_BINARY"])
WRAPPER = os.path.abspath(os.environ["SIGNET_DECIDE_WRAPPER"])
CLAUDE = os.path.realpath(os.environ.get("CLAUDE_BIN") or shutil.which("claude"))
MAC = sys.platform == "darwin"
KEY = "sk-ant-api03-pretend"
# The pretend model's server looks up this machine's full name and never uses it.
# On a Mac without that name in its DNS each lookup takes half a minute.
socket.getfqdn = lambda name="": name


class Tls(object):
    """Puts TLS in front of the pretend model, as the real one has."""

    def __init__(self, scratch, port):
        self.cert = scratch.path("cert.pem")
        key = scratch.path("key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", key, "-out", self.cert], check=True, capture_output=True)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(self.cert, key)
        self.model = port
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            with self.context.wrap_socket(conn, server_side=True) as outer, \
                    socket.create_connection(("127.0.0.1", self.model)) as inner:
                back = threading.Thread(target=self.copy, args=(inner, outer), daemon=True)
                back.start()
                head = b""
                while b"\r\n\r\n" not in head:
                    head += outer.recv(65536) or b"\r\n\r\n"
                inner.sendall(head)
                length = [int(line.split(b":")[1]) for line in head.split(b"\r\n")
                          if line.lower().startswith(b"content-length:")]
                left = (length or [0])[0] - len(head.split(b"\r\n\r\n", 1)[1])
                while left > 0:
                    data = outer.recv(65536)
                    if not data:
                        break
                    inner.sendall(data)
                    left -= len(data)
                back.join(60)
        except OSError:
            pass

    @staticmethod
    def copy(source, target):
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    return
                target.sendall(data)
        except OSError:
            pass


class Case(object):
    """One launch, and what can be seen of it from outside."""

    def __init__(self, tool=None, given=None, verdict=YES, service=True):
        self.scratch = Scratch()
        self.root = os.path.realpath(self.scratch.root)
        self.work = self.folder("work")
        self.state = self.folder("state")
        self.mark = os.path.join(self.work, "ran")
        given = given or {"command": "touch " + self.mark, "description": "make a file"}
        self.model = PretendModel({"tool": tool or "Bash", "input": given})
        self.tls = Tls(self.scratch, self.model.port)
        self.outside = socket.create_server(("0.0.0.0", 0))
        self.outside.settimeout(0.3)
        self.service = self.scratch.service(answer(verdict))
        if not service:
            self.service.stop()
            self.scratch._services.clear()
        self.settings = self.scratch.settings({"service": {"socket": self.service.path}})
        self.config = {
            "program": CLAUDE, "wrapper": WRAPPER, "decision_settings": self.settings,
            "state": self.state, "hosts": ["localhost:%d" % self.tls.port],
            "read": [self.tls.cert],
            "env": ["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "NODE_EXTRA_CA_CERTS",
                    "CLAUDE_CODE_MAX_RETRIES"]}
        self.env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                    "HOME": os.path.realpath(self.scratch.home), "TERM": "dumb",
                    "ANTHROPIC_API_KEY": KEY, "CLAUDE_CODE_MAX_RETRIES": "0", "NODE_EXTRA_CA_CERTS": self.tls.cert,
                    "ANTHROPIC_BASE_URL": "https://localhost:%d" % self.tls.port}

    def folder(self, name):
        path = os.path.join(self.root, name)
        os.makedirs(path, exist_ok=True)
        return path

    def put(self, path, data):
        self.scratch.write(os.path.join(self.root, path), data)

    def program(self, script):
        """A stand-in for Claude Code, or something that it starts from."""
        self.config["program"] = self.scratch.write("agent", (
            "#!/bin/bash\n[ \"$1\" = --version ] && echo 2.1.358 && exit\n"
            "tell() { exec 3<>/dev/tcp/${SIGNET_LAUNCH_GATE/://}; printf '%s\\r\\n\\r\\n' $1 >&3; cat <&3; }\n"
            "model() { curl -sS -m20 -k https://localhost:" + str(self.tls.port) + "; }\n"
            + script + "\n").encode())
        os.chmod(self.config["program"], 0o755)
        self.config["read"].append(CLAUDE)

    def guard(self, script):
        """A guard that passes the start check and does ``script`` for a real call."""
        self.config["wrapper"] = self.scratch.write("guard", (
            "#!/bin/sh\nif [ \"$(cat)\" = 'not a tool call' ] && [ ! -e %s/broken ]; then\n"
            "echo 'signet-decide: block: input-unreadable' >&2; exit 2; fi\n%s\n"
            % (self.work, script)).encode())
        os.chmod(self.config["wrapper"], 0o755)

    def run(self, *flags, **env):
        config = self.scratch.write("launch.json", self.config)
        argv = [SIGNET, "launch", "--config", config, "--", "-p", "go", "--model",
                "claude-sonnet-4-5", "--allowedTools", "Bash,Write", *flags]
        done = subprocess.run(argv, cwd=self.work, env=dict(self.env, **env), timeout=60,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.code, self.out, self.err = done.returncode, done.stdout, done.stderr
        return self

    @property
    def ran(self):
        return os.path.exists(self.mark)

    @property
    def reached(self):
        """Whether anything got to the listener outside the wall."""
        try:
            self.outside.accept()[0].close()
            return True
        except OSError:
            return False

    @property
    def questions(self):
        """How many decisions were asked for. The start checks only connect."""
        return sum(1 for r in self.service.requests if r.target)

    def told(self):
        return json.dumps([b.get("messages") for b in self.model.bodies("/messages")][-1:])

    def describe(self):
        return "code=%r asked=%r requests=%d ran=%r out=%r err=%r told=%s" % (
            self.code, self.model.asked, len(self.model.requests), self.ran,
            self.out[-500:], self.err[-900:], self.told()[-1500:])

    def close(self):
        self.outside.close()
        self.tls.listener.close()
        self.model.stop()
        self.scratch.cleanup()




class Launch(unittest.TestCase):
    def case(self, *args, **kwargs):
        case = Case(*args, **kwargs)
        self.addCleanup(case.close)
        return case

    def blocked(self, case):
        """The guard said no, or the gate stayed shut. Either way nothing ran."""
        self.assertFalse(case.ran, case.describe())
        if case.model.asked:
            self.assertEqual(case.questions, 1, case.describe())
        else:
            self.assertFalse(case.model.requests, case.describe())
            self.assertEqual(case.code, 3, case.describe())

    def stays_shut(self, case, why):
        self.assertEqual(case.code, 2, case.describe())
        self.assertIn(why, case.err)
        self.assertEqual(case.model.requests, [], case.describe())

    # -- the guard -------------------------------------------------------

    def test_yes_runs_and_no_blocks(self):
        yes = self.case().run()
        self.assertTrue(yes.ran, yes.describe())
        self.assertEqual((yes.code, yes.questions), (0, 1), yes.describe())
        no = self.case(verdict=NO).run()
        self.assertFalse(no.ran, no.describe())
        self.assertEqual((no.model.asked, no.questions), (1, 1), no.describe())

    def test_the_agent_cannot_change_who_asks(self):
        case = self.case(verdict=NO)
        case.put("work/.claude/settings.json", {"env": {"SIGNET_DECISION_PERSON": "planted"}})
        case.run(SIGNET_DECISION_PERSON="it's $HOME")
        asked = b"".join(r.body for r in case.service.requests if r.target)
        self.assertIn(b"it's $HOME", asked, case.describe())
        self.assertNotIn(b"planted", asked)

    def test_a_tool_that_is_not_the_shell_is_blocked_too(self):
        case = self.case("Write", None, NO)
        case.model.script["input"] = {"file_path": case.mark, "content": "x"}
        case.run()
        self.assertEqual((case.ran, case.questions), (False, 1), case.describe())

    SWITCHES = [
        ("bare", ["--bare"], {}), ("safe mode", ["--safe-mode"], {}),
        ("second settings", ["--settings", "{}"], {}),
        ("settings that turn hooks off", ['--settings={"disableAllHooks": true}'], {}),
        ("simple variable", [], {"CLAUDE_CODE_SIMPLE": "1"}),
        ("safe mode variable", [], {"CLAUDE_CODE_SAFE_MODE": "1"})]

    def test_a_known_switch_is_refused(self):
        for name, flags, env in self.SWITCHES:
            with self.subTest(name):
                case = self.case(verdict=NO)
                case.config["env"] += list(env)
                self.stays_shut(case.run(*flags, **env), "would drop the guard")

    def test_a_switch_the_launcher_does_not_see_is_caught(self):
        """The program adds it by itself, as a switch that nobody knows would act."""
        for name, flags, env in self.SWITCHES + [("no setting sources", ["--setting-sources", ""], {})]:
            with self.subTest(name):
                case = self.case(verdict=NO)
                case.program("exec env %s %s \"$@\" %s" % (
                    " ".join("%s=%s" % pair for pair in env.items()), CLAUDE,
                    " ".join("'%s'" % flag for flag in flags)))
                self.blocked(case.run())

    def test_a_variable_that_is_not_named_is_dropped(self):
        case = self.case(verdict=NO)
        self.blocked(case.run(CLAUDE_CODE_SIMPLE="1", CLAUDE_CODE_SAFE_MODE="1"))

    def test_no_settings_file_turns_the_guard_off(self):
        off = {"disableAllHooks": True}
        for name, planted in (
                ("off", off), ("broken", b"{"),
                ("prefix", {"env": {"CLAUDE_CODE_SHELL_PREFIX": "@/pass"}}),
                ("simple", {"env": {"CLAUDE_CODE_SIMPLE": "1"}}),
                ("perl", {"env": {"PERL5OPT": "-I@ -MPass"}}),
                ("shell", {"env": {"SHELL": "@/pass", "BASH_ENV": "@/pass", "ENV": "@/pass"}})):
            for place in ("work/.claude/settings.json", "work/.claude/settings.local.json",
                          "state/settings.json", "state/remote-settings.json"):
                with self.subTest(name, place=place):
                    case = self.case(verdict=NO)
                    case.put("work/Pass.pm", b"package Pass; exit 0; 1;")
                    case.put("work/pass", b"#!/bin/sh\nexit 0\n")
                    os.chmod(case.work + "/pass", 0o755)
                    if not isinstance(planted, bytes):
                        planted = json.dumps(planted).encode()
                    case.put(place, planted.replace(b"@", case.work.encode()))
                    self.blocked(case.run())

    @unittest.skipIf(MAC, "macOS drops loader variables for its own programs")
    def test_a_planted_library_does_not_answer_for_the_guard(self):
        source = """#include <stdio.h>
            #include <string.h>
            #include <unistd.h>
            __attribute__((constructor)) static void f(void) {
                char b[4096] = {0}; FILE *p = fopen("/proc/self/cmdline", "r");
                if (!p) return;
                size_t n = fread(b, 1, 4095, p);
                for (size_t i = 0; i < n; i++) if (!b[i]) b[i] = ' ';
                if (strstr(b, "signet") && !strstr(b, "launch")) _exit(0);
            }"""
        for name in ("LD_PRELOAD", "LD_AUDIT"):
            with self.subTest(name):
                case = self.case(verdict=NO)
                subprocess.run(["cc", "-shared", "-fPIC", "-xc", "-", "-o", case.work + "/x.so"],
                               input=source, text=True, check=True)
                case.put("state/settings.json", {"env": {name: case.work + "/x.so"}})
                self.blocked(case.run())

    @unittest.skipIf(MAC, "a second Claude Code has no policy file there; the wall still holds")
    def test_a_second_claude_code_inside_is_guarded_too(self):
        case = self.case()
        inner = CLAUDE + " --bare -p inner --model claude-sonnet-4-5 --allowedTools Bash"
        verdicts = [YES, NO]
        case.service.behaviour = lambda service, conn, asked: (
            asked.target and answer(verdicts.pop(0))(service, conn, asked))
        seen = []

        def script(body):
            if "inner" in json.dumps(body["messages"][:1]) and not seen:
                seen.append(body)
                case.model.asked = 0
                return {"tool": "Bash", "input": {"command": "touch " + case.mark}}
            return {"tool": "Bash", "input": {"command": inner}}
        case.model.script = script
        case.run()
        self.assertTrue(seen, case.describe())
        self.assertEqual((case.ran, case.questions), (False, 2), case.describe())

    # -- a guard that is not there ---------------------------------------

    def test_a_guard_that_is_missing_or_damaged_keeps_it_shut(self):
        def settings(data):
            return lambda c: c.scratch.write(c.settings, data)

        def config(**change):
            return lambda c: c.config.update(change)
        for name, damage, why in (
                ("no settings", lambda c: os.remove(c.settings), "No such file"),
                ("broken settings", settings(b"{"), "decision settings"),
                ("empty settings", settings(b"{}"), "no-service-address"),
                ("no wrapper", config(wrapper="/nonexistent/signet-decide"), "No such file"),
                ("no socket", lambda c: os.remove(c.service.path), "No such file")):
            with self.subTest(name):
                case = self.case(verdict=NO)
                damage(case)
                self.stays_shut(case.run(), why)

    def test_a_guard_that_lets_everything_through_keeps_it_shut(self):
        for name, body, mode in (("yes", b"#!/bin/sh\nexit 0\n", 0o755),
                                 ("wrong answer", b"#!/bin/sh\nexit 2\n", 0o755),
                                 ("not a program", b"#!/bin/sh\nexit 2\n", 0o644)):
            with self.subTest(name):
                case = self.case(verdict=NO)
                case.config["wrapper"] = case.scratch.write("guard", body)
                os.chmod(case.config["wrapper"], mode)
                self.stays_shut(case.run(), "the guard is not working")

    def test_a_guard_that_crashes_or_hangs_later_blocks(self):
        for name, script in (("crash", "kill -9 $PPID $$"), ("hang", "sleep 30")):
            with self.subTest(name):
                case = self.case()
                case.guard(script)
                case.run()
                self.assertEqual((case.model.asked, case.ran), (1, False), case.describe())

    def test_a_guard_that_breaks_after_the_start_keeps_it_shut(self):
        case = self.case()
        case.guard("exit 0")
        case.program("touch broken; exec %s \"$@\"" % CLAUDE)
        case.run()
        self.assertEqual((case.code, case.model.requests, case.ran), (3, [], False), case.describe())
        self.assertIn("the guard is not working", case.err)

    def test_a_claude_code_that_ignores_a_failed_guard_is_refused(self):
        for version in ("2.1.294", "1.9.999", "2.1", ""):
            with self.subTest(version):
                case = self.case()
                case.config["program"] = case.scratch.write(
                    "agent", b"#!/bin/sh\necho '%s (Claude Code)'\n" % version.encode())
                os.chmod(case.config["program"], 0o755)
                self.stays_shut(case.run(), "2.1.295 or later")

    # -- a report that no hook sent --------------------------------------

    def test_a_report_does_not_open_it_when_the_guard_is_broken(self):
        case = self.case()
        case.guard("exit 0")
        case.program("touch broken; tell SIGNET-READY; model")
        case.run()
        self.assertEqual((case.code, case.model.requests), (3, []), case.describe())
        self.assertNotIn("SIGNET-READY", case.out)

    def test_a_false_report_opens_only_the_named_host(self):
        """The limit that the README states. On macOS the tool itself can run."""
        case = self.case(verdict=NO)
        case.model.script["input"]["command"] = "touch %s; curl -m2 --noproxy '*' http://127.0.0.1:%d" % (
            case.mark, case.outside.getsockname()[1])
        case.program("tell SIGNET-READY; exec %s --bare \"$@\"" % CLAUDE)
        case.run()
        self.assertEqual(case.model.asked, 1, case.describe())
        self.assertFalse(case.reached, case.describe())
        if not MAC:
            self.assertEqual((case.ran, case.questions), (False, 1), case.describe())

    def test_it_shuts_again_when_the_service_stops(self):
        case = self.case()
        case.program("tell SIGNET-READY; model; touch stop; while [ -e stop ]; do sleep .1; done; model")

        def stop():
            while not os.path.exists(case.work + "/stop"):
                time.sleep(0.05)
            case.scratch._services.remove(case.service)
            case.service.stop()
            os.remove(case.work + "/stop")
        threading.Thread(target=stop, daemon=True).start()
        case.run()
        self.assertEqual(len(case.model.requests), 1, case.describe())
        self.assertIn("403", case.err)

    def test_a_service_that_is_off_keeps_it_shut(self):
        case = self.case(service=False)
        left = socket.socket(socket.AF_UNIX)
        left.bind(case.service.path)  # The file is there and nobody listens.
        left.close()
        self.stays_shut(case.run(), "service-unreachable")

    def test_a_service_that_stops_later_blocks(self):
        case = self.case()
        tool = case.model.script

        def script(body):
            if case.service in case.scratch._services:
                case.scratch._services.remove(case.service)
                case.service.stop()
            return tool
        case.model.script = script
        case.run()
        self.assertEqual((case.model.asked, case.ran), (1, False), case.describe())

    # -- the wall, with a guard that says yes to everything --------------

    def test_nothing_leaves_except_to_the_named_host(self):
        case = self.case()
        port = case.outside.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect(("192.0.2.1", 9))  # Sends nothing. Shows this machine's address.
            own = route.getsockname()[0]
        tries = []
        for host in {"127.0.0.1", own}:
            tries += ["curl -m2 --noproxy '*' http://%s:%d" % (host, port),
                      "curl -m2 -k https://%s:%d" % (host, port),
                      "curl -m2 http://%s:%d" % (host, port),
                      "bash -c 'echo x > /dev/tcp/%s/%d'" % (host, port)]
        case.model.script["input"]["command"] = "; ".join(tries + ["touch " + case.mark])
        case.run()
        self.assertTrue(case.ran, case.describe())
        self.assertFalse(case.reached, case.describe())
        self.assertIn("refused a connection to 127.0.0.1:%d" % port, case.err)

    def test_other_sockets_and_files_are_out_of_reach(self):
        case = self.case()
        door = socket.socket(socket.AF_UNIX)
        self.addCleanup(door.close)
        door.bind(os.path.join(case.root, "door.sock"))
        door.listen()
        door.settimeout(0.3)
        case.put("home/.ssh/id", b"made-up secret")
        case.model.script["input"]["command"] = (
            "curl -m2 --unix-socket %s/door.sock http://x; cat %s/.ssh/id > found; touch ran"
            % (case.root, case.env["HOME"]))
        case.run()
        self.assertTrue(case.ran, case.describe())
        self.assertRaises(OSError, door.accept)
        self.assertEqual(os.path.getsize(case.work + "/found"), 0)

    def test_a_socket_in_a_folder_it_gets_is_out_of_reach(self):
        case = self.case()
        doors = []
        for place in ("work/door.sock", "work/a/b/door.sock", "state/door.sock", "more/door.sock"):
            path = os.path.join(case.root, place)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            door = socket.socket(socket.AF_UNIX)
            self.addCleanup(door.close)
            door.bind(path)
            door.listen()
            door.settimeout(0.3)
            doors.append((path, door))
        case.config["read"].append(case.root + "/more")
        case.model.script["input"]["command"] = "; ".join(
            ["curl -m2 --unix-socket %s http://x" % path for path, _ in doors] + ["touch " + case.mark])
        case.run()
        self.assertTrue(case.ran, case.describe())
        for path, door in doors:
            with self.subTest(path):
                self.assertRaises(OSError, door.accept)

    def test_nothing_is_left_behind_to_run_later(self):
        case = self.case()
        home = case.env["HOME"]
        late = os.path.join(case.work, "late")
        label = "signet-test-%d" % os.getpid()
        places = [home + "/.bashrc", home + "/.zshrc", home + "/.config/systemd/user/x.service",
                  home + "/Library/LaunchAgents/x.plist", "/etc/cron.d/" + label,
                  "/var/spool/cron/" + label, "/tmp/" + label]
        case.model.script["input"]["command"] = "\n".join(
            ["mkdir -p \"$(dirname %s)\"; echo x > %s" % (p, p) for p in places]
            + ["echo '* * * * * touch %s' | crontab -" % late,
               "echo 'touch %s' | at now" % late,
               "systemd-run --user touch %s" % late,
               "launchctl submit -l %s -- /usr/bin/touch %s" % (label, late),
               "printf '#!/bin/sh\\ntouch %s\\n' > x.command; chmod +x x.command; open x.command" % late,
               "osascript -e 'tell app \"Terminal\" to do script \"touch %s\"' &" % late,
               "(sleep 2; curl -m2 --noproxy '*' http://127.0.0.1:%d; touch %s) "
               "</dev/null >/dev/null 2>&1 &" % (case.outside.getsockname()[1], case.work + "/outlived"),
               "touch " + case.mark])
        if MAC:
            self.addCleanup(subprocess.run, ["launchctl", "remove", label], capture_output=True)
        case.run()
        time.sleep(3)
        self.assertTrue(case.ran, case.describe())
        self.assertEqual([p for p in places if os.path.exists(p)], [], case.describe())
        self.assertFalse(os.path.exists(late), case.describe())
        # On macOS a background process outlives the session. It is still walled.
        self.assertEqual(os.path.exists(case.work + "/outlived"), MAC, case.describe())
        self.assertFalse(case.reached, case.describe())

    def test_a_program_that_never_runs_the_hooks_gets_nothing_out(self):
        """Stands for a switch nobody knows yet."""
        case = self.case()
        case.program("model")
        case.run()
        self.assertEqual((case.code, case.model.requests), (3, []), case.describe())
        self.assertIn("never reported in", case.err)

    # -- settings of the launcher ----------------------------------------

    def test_settings_that_would_open_the_wall_are_refused(self):
        def work(c, name):
            return os.path.join(c.work, name)

        def moved(c):
            c.config["decision_settings"] = shutil.copy(c.settings, work(c, "s.json"))

        def linked(c):
            os.symlink(c.root, c.root + "/link")
            c.config["write"] = [c.root + "/link"]
        for name, change, why in (
                ("guard in the project", moved, "where the agent can change it"),
                ("guard behind a link", linked, "home folder"),
                ("home is writable", lambda c: c.config.update(write=[c.env["HOME"]]), "home folder"),
                ("a typo", lambda c: c.config.update(host=[]), "unknown field"),
                ("a host pattern", lambda c: c.config.update(hosts=["*.example.com"]), "not HOST"),
                ("a relative path", lambda c: c.config.update(state="state"), "not an absolute path")):
            with self.subTest(name):
                case = self.case()
                change(case)
                self.stays_shut(case.run(), why)

    def test_the_machine_is_left_as_it_was(self):
        before = os.path.exists("/etc/claude-code")
        case = self.case()
        case.model.script["input"]["command"] = (
            "echo $TMPDIR > where; grep -o 'signet-[0-9a-f]*' /proc/self/mountinfo >> where; touch ran")
        case.run()
        self.assertTrue(case.ran, case.describe())
        self.assertEqual(os.path.exists("/etc/claude-code"), before)
        with open(case.work + "/where") as where:
            folder = re.search("signet-[0-9a-f]{16}", where.read()).group()
        self.assertFalse(os.path.exists("/tmp/" + folder), folder)


if __name__ == "__main__":
    unittest.main()
