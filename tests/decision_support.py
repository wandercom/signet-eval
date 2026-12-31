"""Fixtures shared by the decision-hook tests.

Nothing here is an oracle.  It provides:

* ``Scratch``: one fresh temporary folder per test (synthetic home, settings
  files, sockets) that is removed again, together with every process and
  service the test started, also when the test fails.
* ``PretendService``: a scripted decision service on a Unix socket.  It records
  what the hook really sent (the evidence) and plays one scripted answer or
  fault (the condition).
* ``run_command``: runs the registered command the way a host does (JSON on a
  stdin pipe, an environment built from declared essentials only) and returns
  exit status, stdout, stderr and elapsed time.
* ``LifeLine``: an event, not a sleep, that tells whether anything a stand-in
  program started is still running.

Python 3 standard library only.
"""

import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

MIB = 1 << 20

# The environment a hook gets is built from these essentials, never copied
# from the developer's shell.
CLEAN_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"

_BLOCK_LINE = re.compile(r"signet-decide: block: ([a-z][a-z0-9-]*)(?:: (.*))?", re.S)


def short_tempdir(prefix="sd-"):
    """A fresh folder whose path is short enough to hold a Unix socket."""
    path = os.path.realpath(tempfile.mkdtemp(prefix=prefix))
    if len(path) > 60:  # sockaddr_un holds about 104 bytes on macOS
        shutil.rmtree(path, ignore_errors=True)
        path = os.path.realpath(tempfile.mkdtemp(prefix=prefix, dir="/tmp"))
    return path


def parse_block_line(stderr_bytes):
    """Return (code, detail) from a block's stderr, or raise ValueError.

    The contract: stderr is ONE line ``signet-decide: block: CODE`` optionally
    followed by ``: DETAIL``.  Only that structure is parsed; no wording.
    """
    text = stderr_bytes.decode("utf-8")  # strict: a torn character is an error
    if text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text:
        raise ValueError("stderr is not one line: %r" % (stderr_bytes[:400],))
    match = _BLOCK_LINE.fullmatch(text)
    if not match:
        raise ValueError("stderr is not a block line: %r" % (stderr_bytes[:400],))
    return match.group(1), match.group(2)


# --------------------------------------------------------------------------
# Pretend decision service
# --------------------------------------------------------------------------


class Request(object):
    """One HTTP request as the pretend service received it."""

    def __init__(self, raw, complete, method, target, version, headers, body):
        self.raw = raw
        self.complete = complete
        self.method = method
        self.target = target
        self.version = version
        self.headers = headers  # list of (name, value), as sent
        self.body = body

    def header(self, name):
        values = [v for (k, v) in self.headers if k.lower() == name.lower()]
        return values

    def json(self):
        return json.loads(self.body.decode("utf-8"))

    def __repr__(self):
        return "Request(complete=%r, %r %r, %d body bytes)" % (
            self.complete, self.method, self.target, len(self.body))


def _read_request(conn):
    conn.settimeout(15)
    raw = b""
    try:
        while b"\r\n\r\n" not in raw:
            chunk = conn.recv(65536)
            if not chunk:
                return Request(raw, False, None, None, None, [], b"")
            raw += chunk
        head, _, rest = raw.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0] if len(parts) > 0 else None
        target = parts[1] if len(parts) > 1 else None
        version = parts[2] if len(parts) > 2 else None
        headers = []
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers.append((name.strip(), value.strip()))
        length = None
        for name, value in headers:
            if name.lower() == "content-length":
                try:
                    length = int(value)
                except ValueError:
                    length = None
        body = rest
        complete = True
        if length is not None:
            while len(body) < length:
                chunk = conn.recv(min(1 << 20, length - len(body)))
                if not chunk:
                    complete = False
                    break
                body += chunk
        return Request(head + b"\r\n\r\n" + body, complete, method, target,
                       version, headers, body)
    except (socket.timeout, OSError):
        return Request(raw, False, None, None, None, [], b"")


class PretendService(object):
    """A scripted decision service on a Unix socket.

    ``behaviour(service, conn, request)`` plays the scripted answer.  The
    service counts connections and keeps every request, so a test can show
    that exactly one request was made and what it contained.
    """

    def __init__(self, path, behaviour, accept=True):
        self.path = path
        self.behaviour = behaviour
        self.requests = []
        self.connections = 0
        self.errors = []
        self.request_seen = threading.Event()
        self.peer_closed = threading.Event()
        self.stopping = threading.Event()
        self._lock = threading.Lock()
        self._threads = []
        self._conns = []
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(path)
        self._listener.listen(16)
        if accept:
            thread = threading.Thread(target=self._accept_loop)
            thread.daemon = True
            thread.start()
            self._threads.append(thread)

    def _accept_loop(self):
        self._listener.settimeout(0.05)
        while not self.stopping.is_set():
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                self.connections += 1
                self._conns.append(conn)
            thread = threading.Thread(target=self._handle, args=(conn,))
            thread.daemon = True
            thread.start()
            with self._lock:
                self._threads.append(thread)

    def _handle(self, conn):
        try:
            request = _read_request(conn)
            with self._lock:
                self.requests.append(request)
            self.request_seen.set()
            self.behaviour(self, conn, request)
        except Exception as exc:  # recorded, shown by the test on failure
            self.errors.append(repr(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    # -- helpers for behaviours ------------------------------------------

    def send(self, conn, data):
        """Send; a client that already hung up is not the service's error."""
        try:
            conn.settimeout(15)
            conn.sendall(data)
            return True
        except (OSError, socket.timeout):
            self.peer_closed.set()
            return False

    def finish(self, conn):
        """Half-close, then wait for the client to close its side."""
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        self.hold(conn)

    def hold(self, conn):
        """Keep the connection open until the client closes it (an event)."""
        while not self.stopping.is_set():
            try:
                readable, _, _ = select.select([conn], [], [], 0.05)
                if not readable:
                    continue
                if not conn.recv(65536):
                    self.peer_closed.set()
                    return
            except (OSError, ValueError):
                self.peer_closed.set()
                return

    def stop(self):
        self.stopping.set()
        try:
            self._listener.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
            threads = list(self._threads)
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass
        for thread in threads:
            thread.join(5)
        try:
            os.unlink(self.path)
        except OSError:
            pass
        stuck = [thread.name for thread in threads if thread.is_alive()]
        if stuck:
            raise AssertionError("pretend service threads did not end: %r" % (stuck,))


def http_response(body, status=200, reason="OK", declared_length=None):
    payload = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
    length = len(payload) if declared_length is None else declared_length
    head = ("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
            "Content-Length: %d\r\nConnection: close\r\n\r\n" % (status, reason, length))
    return head.encode("ascii") + payload


def answer(body, status=200, reason="OK", declared_length=None):
    """Send one whole HTTP answer, then close in the ordinary way."""
    data = http_response(body, status, reason, declared_length)

    def behave(service, conn, request):
        if service.send(conn, data):
            service.finish(conn)
    return behave


def send_raw(data):
    """Send exactly these bytes as the answer, then close in the ordinary way."""
    def behave(service, conn, request):
        if service.send(conn, data):
            service.finish(conn)
    return behave


def send_then_close(data):
    """Send these bytes and drop the connection (a service that died)."""
    def behave(service, conn, request):
        service.send(conn, data)
    return behave


def send_then_hang(data=b""):
    """Send these bytes (possibly none) and never finish the answer."""
    def behave(service, conn, request):
        if data:
            service.send(conn, data)
        service.hold(conn)
    return behave


def drip(interval=0.1):
    """Start a valid-looking answer and trickle its body forever.

    Bytes keep arriving, so only a limit on the whole answer can end it.
    """
    head = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Content-Length: 1000000\r\nConnection: close\r\n\r\n").encode("ascii")

    def behave(service, conn, request):
        if not service.send(conn, head + b'{"decision": true, "pad": "'):
            return
        while not service.stopping.wait(interval):
            if not service.send(conn, b"x"):
                return
    return behave


def delayed(seconds, then):
    """Answer late (but completely)."""
    def behave(service, conn, request):
        if not service.stopping.wait(seconds):
            then(service, conn, request)
    return behave


YES = {"decision": True}
NO = {"decision": False}


# --------------------------------------------------------------------------
# Scratch folder
# --------------------------------------------------------------------------


class Scratch(object):
    """Everything one test creates, removed again by ``cleanup``.

    Cleanup never signals a process by number.  Stand-in programs that hang
    do so by waiting on their life line's release, so cleanup lets them go by
    closing it and then proves, through the life line, that they ended.
    """

    def __init__(self):
        self.root = short_tempdir()
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        for folder in (self.home, self.tmp):
            os.mkdir(folder)
        self._services = []
        self._lifelines = []
        self._count = 0

    def path(self, name):
        return os.path.join(self.root, name)

    def unique(self, stem, suffix=""):
        self._count += 1
        return os.path.join(self.root, "%s%d%s" % (stem, self._count, suffix))

    def service(self, behaviour, accept=True):
        service = PretendService(self.unique("s", ".sock"), behaviour, accept)
        self._services.append(service)
        return service

    def write(self, name, data):
        path = name if os.path.isabs(name) else os.path.join(self.root, name)
        folder = os.path.dirname(path)
        if not os.path.isdir(folder):
            os.makedirs(folder)
        if not isinstance(data, bytes):
            data = json.dumps(data).encode("utf-8")
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def settings(self, data):
        return self.write(self.unique("settings", ".json"), data)

    def program(self, body):
        """An executable stand-in for the program the wrapper runs.

        ``body`` is Python source.  A stand-in that must hang takes hold of a
        life line and waits for its release; it never sleeps unbounded.
        """
        script = self.unique("prog", ".py")
        with open(script, "w") as handle:
            handle.write("import os, signal, subprocess, sys, time\n" + body)
        launcher = script[:-3]
        with open(launcher, "w") as handle:
            handle.write("#!/bin/sh\nexec '%s' '%s' \"$@\"\n" % (sys.executable, script))
        os.chmod(launcher, 0o755)
        return launcher

    def lifeline(self):
        line = LifeLine(self.unique("life", ".fifo"), self.unique("release", ".fifo"))
        self._lifelines.append(line)
        return line

    def cleanup(self):
        problems = []
        for line in self._lifelines:
            line.release()
        for line in self._lifelines:
            if line.started_ever() and not line.wait_all_gone(10):
                problems.append("stand-in programs on %s did not end after release" % line.path)
            line.close()
        for service in self._services:
            try:
                service.stop()
            except AssertionError as exc:
                problems.append(str(exc))
        shutil.rmtree(self.root, ignore_errors=True)
        if problems:
            raise AssertionError("; ".join(problems))


# --------------------------------------------------------------------------
# Liveness of stand-in programs, as an event
# --------------------------------------------------------------------------


class LifeLine(object):
    """Tells when every process holding the line has ended, and lets them go.

    A stand-in opens the life FIFO for writing, writes one byte and keeps the
    descriptor; its children inherit it.  The reader sees end-of-file exactly
    when the last holder is gone.  No sleep decides the outcome.

    A stand-in "hangs" by reading the release FIFO, whose only writer is this
    object.  Closing it (``release``) ends every stand-in that is still
    there, so nothing is ever signalled by process id.
    """

    HOLD = (
        "LIFE = os.open(%r, os.O_WRONLY)\n"
        "RELEASE = os.open(%r, os.O_RDONLY | os.O_NONBLOCK)\n"
        "os.set_blocking(RELEASE, True)\n"
        "os.write(LIFE, b'R')\n")
    # Source for "hang until released", usable after HOLD.
    HANG = "os.read(RELEASE, 1)\n"
    # Source that starts a child which holds the line and hangs too.
    CHILD = (
        "subprocess.Popen([sys.executable, '-c',\n"
        "    'import os\\nos.write(%d, b\"R\")\\nos.read(%d, 1)\\n' % (LIFE, RELEASE)],\n"
        "    pass_fds=(LIFE, RELEASE))\n")

    def __init__(self, path, release_path):
        self.path = path
        self.release_path = release_path
        os.mkfifo(path)
        os.mkfifo(release_path)
        self._fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        # Read-write so the open does not wait for a reader; we never write.
        self._release = os.open(release_path, os.O_RDWR | os.O_NONBLOCK)
        self.started = 0

    def hold_source(self):
        return self.HOLD % (self.path, self.release_path)

    def _drain(self):
        """Read what is there.  Returns True at end-of-file."""
        while True:
            try:
                data = os.read(self._fd, 4096)
            except BlockingIOError:
                return False
            if not data:
                return True
            self.started += len(data)

    def started_ever(self):
        self._drain()
        return self.started > 0

    def wait_started(self, timeout):
        """Wait (bounded) until at least one process took hold of the line."""
        end = time.monotonic() + timeout
        while True:
            self._drain()
            if self.started:
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(0.01)

    def wait_all_gone(self, timeout):
        """Wait (bounded) for the observable condition: no holder is left."""
        end = time.monotonic() + timeout
        while True:
            if self._drain() and self.started:
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(0.01)

    def release(self):
        if self._release is not None:
            os.close(self._release)
            self._release = None

    def close(self):
        self.release()
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None


# --------------------------------------------------------------------------
# Running the registered command
# --------------------------------------------------------------------------


class Result(object):
    def __init__(self, exit, stdout, stderr, elapsed, argv):
        self.exit = exit
        self.stdout = stdout
        self.stderr = stderr
        self.elapsed = elapsed
        self.argv = argv

    def describe(self):
        return "argv=%r exit=%r elapsed=%.2fs stdout=%r stderr=%r" % (
            self.argv, self.exit, self.elapsed, self.stdout[:300], self.stderr[:600])


class CommandDidNotEnd(AssertionError):
    pass


def clean_env(scratch, program=None, extra=None):
    env = {"PATH": CLEAN_PATH, "HOME": scratch.home, "TMPDIR": scratch.tmp}
    if program is not None:
        env["SIGNET_EVAL_BINARY"] = program
    if extra:
        env.update(extra)
    return env


def run_command(scratch, argv, stdin_bytes, env, hard_timeout):
    """Run the command as a host would; never let it outlive the test.

    stdout and stderr go to files, so a process the command leaked cannot
    keep this call waiting; the leak is detected separately.  The command
    leads its own process group.  That group is signalled only while this
    function still holds the leader as its own unreaped child, which is the
    one moment the group id is provably ours.
    """
    with tempfile.TemporaryFile(dir=scratch.tmp) as out, \
            tempfile.TemporaryFile(dir=scratch.tmp) as err:
        started = time.monotonic()
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=out, stderr=err,
                                env=env, cwd=scratch.root, start_new_session=True)

        def feed():
            try:
                proc.stdin.write(stdin_bytes)
            except (OSError, ValueError):
                pass
            try:
                proc.stdin.close()
            except (OSError, ValueError):
                pass

        feeder = threading.Thread(target=feed)
        feeder.daemon = True
        feeder.start()
        ended = True
        try:
            proc.wait(timeout=hard_timeout)
        except subprocess.TimeoutExpired:
            ended = False
        elapsed = time.monotonic() - started
        if not ended:
            # proc is our child and has not been reaped: its id is its group's.
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)  # raises if even that did not end it
        feeder.join(10)
        out.seek(0)
        err.seek(0)
        result = Result(proc.returncode, out.read(), err.read(), elapsed, argv)
    if feeder.is_alive():
        raise AssertionError("the stdin feeder did not end: " + result.describe())
    if not ended:
        raise CommandDidNotEnd("the command was still running after %.1fs: %s"
                               % (hard_timeout, result.describe()))
    return result
