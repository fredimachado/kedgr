#!/usr/bin/env python3
"""Scenario 48's gated progress fixtures; raw output stays in memory."""
import errno
import ctypes
import fcntl
import http.client
import http.server
import json
import os
import pty
import queue
import re
import selectors
import secrets
import shlex
import shutil
import signal
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import urllib.parse
from contextlib import contextmanager


# The piped output of the retried deploy, with only the operation ID and start time variable.
DEPLOY = (b'accepted\n  running pre-deploy command 1\n  pre-deploy command 1 failed; retrying (attempt 2 of 2)\n'
          b'succeeded\nterminal\napp: web\ncommit: s8-fixture\nid: <id>\nkind: deploy\nstarted: <started>\nstate: succeeded\n')
# The pre-S3 CLI names a step event instead of printing its text.
LEGACY_DEPLOY = re.sub(rb'(?m)^  .*$', b'step', DEPLOY)


def stable_transcript(data):
    data = re.sub(rb'(?m)^id: [0-9a-f]{32}$', b'id: <id>', data)
    return re.sub(rb'(?m)^started: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$',
                  b'started: <started>', data)


def check_transcript(data, expected=DEPLOY):
    return stable_transcript(data) == expected


def check_operation_id(data, path):
    with open(path, 'rb') as source:
        operation = source.read()
    assert re.fullmatch(rb'[0-9a-f]{32}\n', operation), 'validated operation ID missing'
    plain = re.sub(rb'\x1b\[[0-9;]*m', b'', data)
    assert re.findall(rb'(?m)^id: ([^\r\n]*)$', plain) == [operation[:-1]], 'result operation ID mismatch'


def owned_operation(path, environment, request_id):
    with sqlite3.connect('file:' + path + '?mode=ro', uri=True) as database:
        rows = database.execute(
            'SELECT o.id FROM operations o JOIN locks l ON l.operation_id=o.id AND l.environment=o.environment '
            'WHERE o.environment=? AND o.request_id=? AND o.state=?',
            (environment, request_id, 'running')).fetchall()
    assert len(rows) <= 1, 'ambiguous fixture operation'
    if not rows:
        return ''
    operation = rows[0][0]
    assert re.fullmatch(r'[0-9a-f]{32}', operation), 'invalid fixture operation ID'
    return operation


def supervise_children():
    PR_SET_CHILD_SUBREAPER = 36
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'cannot supervise fixture children')


def stop_fixture_children():
    # Subreaper ownership makes these unreaped PIDs our children, even after the driver kills its wrapper.
    def deadline(signum, frame):
        raise TimeoutError('fixture child cleanup timed out')

    previous = signal.signal(signal.SIGALRM, deadline)
    try:
        for sig, seconds in ((signal.SIGTERM, 3), (signal.SIGKILL, 10)):
            signal.setitimer(signal.ITIMER_REAL, seconds)
            try:
                signalled = set()
                while True:
                    with open('/proc/self/task/%d/children' % os.getpid()) as source:
                        children = [int(pid) for pid in source.read().split()]
                    if not children:
                        return
                    reaped = False
                    for pid in children:
                        try:
                            waited, _ = os.waitpid(pid, os.WNOHANG)
                            if waited:
                                reaped = True
                                signalled.discard(pid)
                            elif pid not in signalled:
                                os.kill(pid, sig)
                                signalled.add(pid)
                        except ChildProcessError:
                            pass
                        except ProcessLookupError:
                            pass
                    if reaped:
                        # Reaping may have exposed adopted children that also need a signal.
                        continue
                    try:
                        os.waitpid(-1, 0)
                    except ChildProcessError:
                        pass
            except TimeoutError:
                if sig == signal.SIGKILL:
                    raise
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        signal.signal(signal.SIGALRM, previous)


def cancel_retry(args, request_id):
    binary, environment, project, config, _, _, _, _, _, state_db = args
    operation = owned_operation(state_db, environment, request_id)
    if operation:
        result = subprocess.run([binary, 'cancel', operation, '-e', environment, '--project', project,
                                 '--config', config], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=60)
        if result.returncode:
            raise RuntimeError('could not cancel owned retry operation')


if len(sys.argv) > 1 and sys.argv[1] == '--owned-operation':
    print(owned_operation(*sys.argv[2:]))
    sys.exit(0)


if len(sys.argv) > 1 and sys.argv[1] == '--transcript-selftest':
    sample = DEPLOY.replace(b'<id>', b'a' * 32).replace(b'<started>', b'2026-01-01T00:00:00Z')
    assert check_transcript(sample), 'pinned fixture rejected'
    step = b'  running pre-deploy command 1\n'
    for original, changed in ((step, b'changed\n'), (step, b''),
                              (step, step + step),
                              (b'kind: deploy\n', b'kind: rollback\n'),
                              (b'kind: deploy\n', b''),
                              (b'kind: deploy\n', b'kind: deploy\nkind: deploy\n')):
        assert not check_transcript(sample.replace(original, changed, 1)), 'transcript drift accepted'
    print('pinned transcript: changed, missing and duplicate events and fields rejected')
    sys.exit(0)


def stop_on_signal(signum, frame):
    raise InterruptedError('fixture stopped')


if len(sys.argv) > 1 and sys.argv[1] == '--interrupt-wrapper':
    signal.signal(signal.SIGINT, lambda signum, frame: None)
    signal.signal(signal.SIGTERM, stop_on_signal)
    def child_interrupt():
        signal.signal(signal.SIGINT, signal.SIG_DFL)
    child = subprocess.Popen(sys.argv[2:], preexec_fn=child_interrupt)
    try:
        code = child.wait()
        print('fixture-watcher-exited', flush=True)
        sys.exit(code if code >= 0 else 128 - code)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def stderr_text(data):
    message = data.decode('utf-8', 'replace')
    for name, value in os.environ.items():
        if name.startswith('KEDGR_') and 'TOKEN' in name and name != 'KEDGR_TOKEN_STORE' and value:
            message = message.replace(value, '[redacted]')
    return message.strip()


def driver_error(result):
    return stderr_text(result.stderr)


def error_tail(data, limit=800):
    text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', stderr_text(data))
    text = ''.join(c for c in text if c == '\n' or c.isprintable())
    return ' | '.join(text.splitlines()[-3:])[-limit:]


def retry_wrapper(args):
    binary, environment, project, config, manifest, digest, docker, socket, docker_config, state_db, id_path, request_id = args
    attrs = termios.tcgetattr(0)
    docker_env = dict(os.environ, DOCKER_CONFIG=docker_config)
    docker_cmd = [docker, '--host', 'unix://' + socket]
    events = subprocess.Popen(docker_cmd + ['events', '--since', str(int(time.time())),
        '--filter', 'type=container', '--filter', 'event=start',
        '--filter', 'label=kedgr.project=' + project,
        '--filter', 'label=kedgr.environment=' + environment,
        '--filter', 'label=kedgr.oneoff=pre_hook', '--format', '{{json .Actor}}'],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=docker_env, start_new_session=True)
    event_queue = queue.Queue()

    def read_events():
        for line in events.stdout:
            try:
                event_queue.put(json.loads(line))
            except ValueError:
                event_queue.put(None)

    threading.Thread(target=read_events, daemon=True).start()
    quiet = termios.tcgetattr(0)
    quiet[3] &= ~termios.ECHO
    try:
        termios.tcsetattr(0, termios.TCSANOW, quiet)
        child = subprocess.Popen([binary, 'deploy', 'web', '-e', environment, '--project', project,
                                  '--config', config, '--manifest-dir', manifest, '--version', digest,
                                  '--commit', 's8-fixture', '--request-id', request_id],
                                 stdin=subprocess.DEVNULL)
    except BaseException:
        termios.tcsetattr(0, termios.TCSANOW, attrs)
        if events.poll() is None:
            events.terminate()
        events.wait(timeout=10)
        raise
    operation = None
    containers = []
    released = set()
    old_handlers = {sig: signal.signal(sig, stop_on_signal) for sig in (signal.SIGTERM, signal.SIGINT)}

    @contextmanager
    def attempt():
        nonlocal operation
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                actor = event_queue.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                break
            assert isinstance(actor, dict), 'invalid Docker event'
            labels = actor.get('Attributes', {})
            candidate = labels.get('kedgr.operation', '')
            container = actor.get('ID', '')
            if not re.fullmatch(r'[0-9a-f]{32}', candidate) or not re.fullmatch(r'[0-9a-f]{64}', container):
                continue
            if operation is None:
                status = subprocess.run([binary, 'lock', 'status', '-e', environment, '--project', project,
                                         '--config', config, '--json'], stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, timeout=30)
                assert status.returncode == 0, 'fixture operation lock unavailable'
                if json.loads(status.stdout).get('operation_id') != candidate:
                    continue
                with sqlite3.connect('file:' + state_db + '?mode=ro', uri=True) as database:
                    row = database.execute('SELECT request_id FROM operations WHERE environment=? AND id=?',
                                           (environment, candidate)).fetchone()
                if row != (request_id,):
                    continue
                operation = candidate
                with open(id_path, 'w', encoding='ascii') as target:
                    target.write(operation + '\n')
            if candidate != operation or container in containers:
                continue
            containers.append(container)
            logs = subprocess.Popen(docker_cmd + ['logs', '--follow', container], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env=docker_env, bufsize=0)
            with logs.stdout, selectors.DefaultSelector() as ready:
                ready.register(logs.stdout, selectors.EVENT_READ)
                try:
                    assert ready.select(90), 'fixture hook readiness timed out'
                    assert logs.stdout.readline().strip() == b'fixture-fifo-ready', 'fixture FIFO not ready'
                    yield container, logs.stdout, ready
                finally:
                    if logs.poll() is None:
                        logs.terminate()
                    logs.wait(timeout=10)
            return
        raise RuntimeError('fixture hook start timed out')

    def release(container, value, logs, ready):
        deadline = time.monotonic() + 30
        try:
            result = subprocess.run(docker_cmd + ['exec', container, 'sh', '-c',
                                    'printf "%s\\n" "$1" > /tmp/kedgr-progress', 'sh', value],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                    env=docker_env, timeout=30)
            status, stderr = f'exit {result.returncode}', result.stderr
        except subprocess.TimeoutExpired as exc:
            status, stderr = 'timed out', exc.stderr or b''
        # The hook can exit and Docker can kill the writer after consuming the code.
        ack = f'fixture-code-accepted:{value}'.encode('ascii')
        fragment = b''
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not ready.select(remaining):
                break
            chunk = os.read(logs.fileno(), 4096)
            if not chunk:
                break
            lines = chunk.split(b'\n')
            for line in lines[:-1]:
                if fragment + line == ack:
                    released.add(container)
                    return
                fragment = b''
            # Keep one extra byte so a longer line cannot match the acknowledgement.
            fragment = (fragment + lines[-1])[:len(ack) + 1]
        detail = error_tail(stderr, limit=400)
        message = (f'fixture hook did not acknowledge code {value} (FIFO writer {status})'
                   + (f': {detail}' if detail else ''))
        with open(id_path + '.error', 'w', encoding='utf-8') as target:
            target.write(message)
        raise RuntimeError(message)

    try:
        with attempt() as (first, logs, ready):
            assert sys.stdin.readline(), 'first release not requested'
            release(first, '1', logs, ready)
        with attempt() as (second, logs, ready):
            assert first != second, 'retry reused hook container'
            assert sys.stdin.readline(), 'second release not requested'
            release(second, '0', logs, ready)
        code = child.wait(timeout=180)
        assert code == 0, 'fixture deploy failed'
        return 0
    finally:
        try:
            termios.tcsetattr(0, termios.TCSANOW, attrs)
        except termios.error:
            pass
        for container in containers:
            if container in released:
                continue
            try:
                subprocess.run(docker_cmd + ['exec', '--detach', container, 'sh', '-c',
                               'printf "1\\n" > /tmp/kedgr-progress'], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, env=docker_env, timeout=10)
            except subprocess.SubprocessError:
                pass
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=10)
        if events.poll() is None:
            events.terminate()
        events.wait(timeout=10)
        if operation and child.returncode != 0:
            try:
                subprocess.run([binary, 'cancel', operation, '-e', environment, '--project', project,
                                '--config', config], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=30)
            except subprocess.SubprocessError:
                pass
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)


if len(sys.argv) > 1 and sys.argv[1] == '--retry-wrapper':
    sys.exit(retry_wrapper(sys.argv[2:]))


if len(sys.argv) > 1 and sys.argv[1] == '--retry-screen':
    driver, run, *args = sys.argv[2:]
    supervise_children()
    request_id = 's8-' + secrets.token_hex(16)
    screen_dir = os.path.join(run, 'progress-retry-screen')
    os.mkdir(screen_dir, 0o700)
    id_fd, id_path = tempfile.mkstemp(prefix='operation-', dir=screen_dir)
    os.close(id_fd)
    steps_path = os.path.join(screen_dir, 'steps.json')
    retry = 'pre-deploy command 1 failed; retrying (attempt 2 of 2)'
    with open(steps_path, 'w') as target:
        json.dump([{'wait_text': 'following deploy (', 'timeout': '100s'},
                   {'snapshot': 'pending'}, {'keys': ['enter']},
                   {'wait_text': retry, 'timeout': '100s'}, {'snapshot': 'retry'},
                   {'keys': ['enter']}, {'wait_text': 'state: succeeded', 'timeout': '180s'},
                   {'snapshot': 'complete'}, {'expect_exit': 0, 'timeout': '100s'}], target)
    wrapper = [sys.executable, os.path.abspath(__file__), '--retry-wrapper'] + args + [id_path, request_id]
    success = False
    try:
        driven = subprocess.run([driver, '--command', ' '.join(shlex.quote(x) for x in wrapper),
                                 '--size', '200x60', '--script', steps_path, '--out', screen_dir,
                                 '--timeout', '360s', '--env', 'TERM=xterm', '--env', 'NO_COLOR=',
                                 '--redact-env', 'KEDGR_ADMIN_TOKEN'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=380)
        if driven.returncode != 0:
            detail = driver_error(driven)
            try:
                with open(id_path + '.error', encoding='utf-8') as source:
                    detail += '\n' + source.read()
            except FileNotFoundError:
                pass
            raise RuntimeError('retry screen driver failed: ' + detail)
        with open(os.path.join(screen_dir, 'pending.txt')) as source:
            pending = source.read()
        with open(os.path.join(screen_dir, 'retry.txt')) as source:
            during = source.read()
        with open(os.path.join(screen_dir, 'complete.txt')) as source:
            complete = source.read()
        with open(os.path.join(screen_dir, 'complete.html')) as source:
            html = source.read()
        assert re.search(r'^[|/\\-] following deploy \(', pending, re.M), 'deploy frame missing'
        assert sum(line.strip() == retry for line in during.splitlines()) == 1, 'retry is not one clean line'
        before_retry = during.split(retry, 1)[0]
        assert not re.search(r'^[|/\\-] following deploy \(', before_retry, re.M), 'frame was not cleared before retry'
        assert sum(line.strip() == retry for line in complete.splitlines()) == 1, 'retry duplicated'
        assert 'state: succeeded' in complete, 'deploy result missing'
        check_operation_id(complete.encode('utf-8'), id_path)
        assert not re.search(r'^[|/\\-] following deploy \(', complete, re.M), 'stale deploy frame'
        assert '<span style="color:#008000">succeeded</span>' in html, 'green deploy result missing'
        print('combined retry: clean live step, distinct attempts and final screen')
        success = True
    finally:
        try:
            if not success:
                try:
                    stop_fixture_children()
                finally:
                    cancel_retry(args, request_id)
        finally:
            shutil.rmtree(screen_dir)
    sys.exit(0)


if len(sys.argv) > 1 and sys.argv[1] == '--retry-captures':
    args = sys.argv[2:]
    supervise_children()
    retry = b'  pre-deploy command 1 failed; retrying (attempt 2 of 2)\n'

    def capture(stdout_tty, stderr_tty, binary=None):
        with tempfile.TemporaryDirectory(prefix='s8-operation-', dir=os.path.dirname(args[-1])) as directory:
            id_fd, id_path = tempfile.mkstemp(dir=directory)
            os.close(id_fd)
            return capture_with_id(stdout_tty, stderr_tty, binary, id_path)

    def capture_with_id(stdout_tty, stderr_tty, binary, id_path):
        request_id = 's8-' + secrets.token_hex(16)
        control, control_slave = pty.openpty()
        selector = selectors.DefaultSelector()
        owned = []
        targets = []
        for tty in (stdout_tty, stderr_tty):
            if tty:
                master, slave = pty.openpty()
                attrs = termios.tcgetattr(slave)
                attrs[1] &= ~termios.ONLCR
                termios.tcsetattr(slave, termios.TCSANOW, attrs)
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 120, 0, 0))
                owned.append((master, slave))
                targets.append(slave)
            else:
                targets.append(subprocess.PIPE)
        env = dict(os.environ, TERM='xterm', NO_COLOR='', KEDGR_TOKEN_STORE='none')
        run_args = ([binary] + args[1:]) if binary else args
        child = subprocess.Popen([sys.executable, os.path.abspath(__file__), '--retry-wrapper'] + run_args + [id_path, request_id],
                                 stdin=control_slave, stdout=targets[0], stderr=targets[1],
                                 env=env, start_new_session=True)
        success = False
        try:
            os.close(control_slave)
            streams = []
            next_tty = iter(owned)
            for index, tty in enumerate((stdout_tty, stderr_tty)):
                if tty:
                    master, slave = next(next_tty)
                    os.close(slave)
                    streams.append(master)
                else:
                    streams.append((child.stdout if index == 0 else child.stderr).fileno())
                selector.register(streams[-1], selectors.EVENT_READ, index)
            captured = [bytearray(), bytearray()]
            first = second = False
            deadline = time.monotonic() + 360
            while selector.get_map():
                if time.monotonic() >= deadline:
                    raise RuntimeError('retry capture timed out')
                for key, _ in selector.select(1):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            raise
                        chunk = b''
                    if chunk:
                        captured[key.data].extend(chunk)
                    else:
                        selector.unregister(key.fd)
                        if (stdout_tty, stderr_tty)[key.data]:
                            os.close(key.fd)
                if child.poll() is not None:
                    continue
                if not first and (b'following deploy (' in captured[1] if stderr_tty else b'accepted\n' in captured[0]):
                    os.write(control, b'\n')
                    first = True
                # The pre-S3 CLI only names a step event, so its second one is the retry notice.
                retried = captured[0].splitlines().count(b'step') >= 2 if binary else retry in captured[0]
                if first and not second and retried:
                    os.write(control, b'\n')
                    second = True
            code = child.wait(timeout=10)
            if code:
                raise RuntimeError(f'retry wrapper exited with {code}\n{error_tail(captured[1])}')
            assert first and second, 'retry capture did not finish'
            check_operation_id(bytes(captured[0]), id_path)
            success = True
            return tuple(bytes(item) for item in captured)
        finally:
            try:
                if not success:
                    try:
                        stop_fixture_children()
                    finally:
                        cancel_retry(run_args, request_id)
            finally:
                for key in list(selector.get_map().values()):
                    selector.unregister(key.fd)
                    if (stdout_tty, stderr_tty)[key.data]:
                        os.close(key.fd)
                os.close(control)

    out, err = capture(True, True)
    assert out.splitlines().count(retry.rstrip(b'\n')) == 1, 'split stdout retry line missing or duplicated'
    assert b'\x1b[2mstate\x1b[0m: \x1b[32msucceeded\x1b[0m\n' in out, 'split stdout styled state line missing'
    assert b'following deploy (' not in out and b'\x1b[2K' not in out, 'progress escaped onto stdout'
    assert b'following deploy (' in err, 'split stderr spinner missing'
    assert err.endswith(b'\r\x1b[2K'), 'split stderr final clear missing'
    assert retry not in err and b'succeeded' not in err, 'retry or result escaped onto stderr'
    piped_out, piped_err = capture(False, False)
    mixed_out, mixed_err = capture(False, True)
    assert b'\x1b' not in piped_out + piped_err + mixed_out, 'escape on a pipe'
    assert b'following deploy (' in mixed_err and mixed_err.endswith(b'\r\x1b[2K'), 'mixed stderr progress wrong'
    assert retry in piped_out and retry in mixed_out, 'piped retry line missing'
    assert b'state: succeeded\n' in piped_out and b'state: succeeded\n' in mixed_out, 'plain deploy result missing'
    assert check_transcript(piped_out), 'both-pipe transcript differs from the pinned one'
    assert check_transcript(mixed_out), 'mixed transcript differs from the pinned one'
    legacy_binary = os.environ.get('S8_LEGACY_CLI')
    if legacy_binary:
        assert os.path.isfile(legacy_binary) and os.access(legacy_binary, os.X_OK), 'S8_LEGACY_CLI is not executable'
        legacy_out, legacy_err = capture(False, False, legacy_binary)
        assert b'\x1b' not in legacy_out + legacy_err, 'escape in legacy pipes'
        assert check_transcript(legacy_out, LEGACY_DEPLOY), 'old CLI transcript differs from pinned legacy'
    print('retry descriptors: split terminals, pipes and mixed streams')
    sys.exit(0)


if len(sys.argv) > 1 and sys.argv[1] == '--wrapper':
    release, *command = sys.argv[2:]
    attributes = termios.tcgetattr(0)
    quiet = termios.tcgetattr(0)
    quiet[3] &= ~termios.ECHO
    termios.tcsetattr(0, termios.TCSANOW, quiet)
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL)
    old_handlers = {sig: signal.signal(sig, stop_on_signal) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        address = urllib.parse.urlsplit(release)
        def request(path):
            connection = http.client.HTTPConnection(address.hostname, address.port, timeout=120)
            try:
                connection.request('GET', path)
                response = connection.getresponse()
                response.read()
                assert response.status == 204, 'fixture gate refused request'
            finally:
                connection.close()
        request('/__parked')
        print('\r\x1b[2Kfixture-response-parked', flush=True)
        sys.stdin.readline()
        request('/__release')
        sys.exit(child.wait(timeout=120))
    finally:
        try:
            termios.tcsetattr(0, termios.TCSANOW, attributes)
        except termios.error:
            pass
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=10)
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)


def check(held, frame, out, err, code):
    assert held, 'successful wait response was not held'
    assert frame, 'waiting for app frame missing while response held'
    assert code == 0, 'wait command failed'
    assert re.search(rb'\x1b\[32mhealthy\x1b\[0m', out), 'green healthy result missing'
    assert re.search(rb'\r\x1b\[2K[|/\\-] waiting for app \(', err), 'raw frame missing'
    assert err.endswith(b'\r\x1b[2K'), 'final clear missing'


binary, run, project, environment, origin, driver = sys.argv[1:]
host, port = origin.rsplit(':', 1)
gate, reached = threading.Event(), threading.Event()
driver_released, gate_timed_out = threading.Event(), threading.Event()
run_ids = []


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.forward()

    def do_GET(self):
        if self.path == '/__parked':
            self.send_response(204 if reached.wait(100) and not gate.is_set() else 409)
            self.end_headers()
            return
        if self.path == '/__release':
            if not reached.is_set() or gate.is_set():
                self.send_response(409)
                self.end_headers()
                return
            driver_released.set()
            gate.set()
            self.send_response(204)
            self.end_headers()
            return
        self.forward()

    def forward(self):
        connection = http.client.HTTPConnection(host, int(port), timeout=120)
        try:
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in ('host', 'connection', 'accept-encoding')}
            length = int(self.headers.get('Content-Length', '0'))
            body_in = self.rfile.read(length) if length else None
            connection.request(self.command, self.path, body=body_in, headers=headers)
            response = connection.getresponse()
            body = response.read()
            path = self.path.split('?')[0]
            if self.command == 'POST' and path.endswith('/jobs/s8/run') and response.status == 202:
                run_ids.append(json.loads(body)['run_id'])
            match = self.command == 'GET' and path.endswith('/wait/web') and response.status == 200
            if self.command == 'GET' and path.endswith('/jobs/s8/runs') and response.status == 200 and run_ids:
                match = any(row.get('id') == run_ids[-1] for row in json.loads(body))
            if match and not reached.is_set():
                reached.set()
                if not gate.wait(120):
                    gate_timed_out.set()
                    return
            self.send_response(response.status)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            connection.close()


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


server = Server(('127.0.0.1', 0), Handler)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
config = os.path.join(run, 'progress-read-proxy.json')
with open(os.path.join(run, 'admin.json')) as source:
    data = json.load(source)
data['projects'][project]['environments'][environment]['url'] = 'http://127.0.0.1:%d' % server.server_port
with open(config, 'w') as target:
    os.chmod(config, 0o600)
    json.dump(data, target)
masters, slaves = [], []
for _ in range(2):
    master, slave = pty.openpty()
    attrs = termios.tcgetattr(slave)
    attrs[1] &= ~termios.ONLCR
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 120, 0, 0))
    masters.append(master)
    slaves.append(slave)
env = dict(os.environ, TERM='xterm', NO_COLOR='', KEDGR_TOKEN_STORE='none')
proc = subprocess.Popen([binary, 'wait', 'web', '--healthy', '-e', environment, '--config', config],
                        stdin=subprocess.DEVNULL, stdout=slaves[0], stderr=slaves[1], env=env,
                        start_new_session=True)
for slave in slaves:
    os.close(slave)
selector = selectors.DefaultSelector()
for index, master in enumerate(masters):
    selector.register(master, selectors.EVENT_READ, index)
capture = [bytearray(), bytearray()]
frame = False
try:
    deadline = time.monotonic() + 30
    while selector.get_map():
        if time.monotonic() >= deadline:
            raise RuntimeError('wait response or PTY EOF timed out')
        for key, _ in selector.select(0.25):
            try:
                chunk = os.read(key.fd, 65536)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                chunk = b''
            if not chunk:
                selector.unregister(key.fd)
                os.close(key.fd)
            else:
                capture[key.data].extend(chunk)
        if reached.is_set() and not gate.is_set():
            frame = bool(re.search(rb'\r\x1b\[2K[|/\\-] waiting for app \(', capture[1]))
            if frame or time.monotonic() >= deadline - 10:
                gate.set()
    code = proc.wait(timeout=10)
    if os.environ.get('S8_BASELINE_MODE') == '1':
        print('baseline read: held=%s frame=%s green=%s' % (
            reached.is_set(), frame, bool(re.search(rb'\x1b\[32mhealthy\x1b\[0m', capture[0]))))
        gate.clear()
        reached.clear()
        poll_masters, poll_slaves = [], []
        for _ in range(2):
            master, slave = pty.openpty()
            attrs = termios.tcgetattr(slave)
            attrs[1] &= ~termios.ONLCR
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 120, 0, 0))
            poll_masters.append(master)
            poll_slaves.append(slave)
        poll_proc = subprocess.Popen([binary, 'job', 'run', 's8', '-e', environment, '--config', config],
                                     stdin=subprocess.DEVNULL, stdout=poll_slaves[0], stderr=poll_slaves[1],
                                     env=env, start_new_session=True)
        for slave in poll_slaves:
            os.close(slave)
        poll_selector = selectors.DefaultSelector()
        for index, master in enumerate(poll_masters):
            poll_selector.register(master, selectors.EVENT_READ, index)
        poll_capture = [bytearray(), bytearray()]
        held_at = None
        try:
            poll_deadline = time.monotonic() + 120
            while poll_selector.get_map():
                if time.monotonic() >= poll_deadline:
                    raise RuntimeError('baseline job PTY EOF timed out')
                for key, _ in poll_selector.select(1):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            raise
                        chunk = b''
                    if chunk:
                        poll_capture[key.data].extend(chunk)
                    else:
                        poll_selector.unregister(key.fd)
                        os.close(key.fd)
                if reached.is_set() and held_at is None:
                    held_at = time.monotonic()
                if held_at is not None and (b'waiting for job (' in poll_capture[1] or time.monotonic() - held_at >= 20):
                    gate.set()
            poll_code = poll_proc.wait(timeout=10)
            assert reached.is_set() and len(run_ids) == 1 and poll_code == 0, 'baseline job fixture failed'
            assert ('run: %s\n' % run_ids[0]).encode() in poll_capture[0], 'baseline job ID mismatch'
            print('baseline job: held=True frame=%s green=%s' % (
                b'waiting for job (' in poll_capture[1],
                bool(re.search(rb'\x1b\[32msucceeded\x1b\[0m', poll_capture[0]))))
        finally:
            gate.set()
            if poll_proc.poll() is None:
                poll_proc.terminate()
                poll_proc.wait(timeout=10)
            for key in list(poll_selector.get_map().values()):
                poll_selector.unregister(key.fd)
                os.close(key.fd)
        sys.exit(1)
    check(reached.is_set(), frame, bytes(capture[0]), bytes(capture[1]), code)
    print('held healthy wait: frame, green result, final clear')

    # The wait response is stable; pin the CLI's pretty JSON including its newline.
    expected = b'{\n  "status": "healthy"\n}\n'
    command = [binary, 'wait', 'web', '--healthy', '-e', environment, '--config', config, '--json']
    piped = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=env, timeout=120)
    assert piped.returncode == 0, 'piped healthy JSON command failed'
    for name, value in os.environ.items():
        if name.startswith('KEDGR_') and 'TOKEN' in name and name != 'KEDGR_TOKEN_STORE' and value:
            assert value.encode() not in piped.stdout + piped.stderr, 'credential in healthy JSON capture'
    with tempfile.TemporaryDirectory(dir=run) as comparison:
        expected_path = os.path.join(comparison, 'expected')
        actual_path = os.path.join(comparison, 'actual')
        with open(expected_path, 'wb') as target:
            target.write(expected)
        with open(actual_path, 'wb') as target:
            target.write(piped.stdout)
        assert subprocess.run(['cmp', '-s', expected_path, actual_path], timeout=30).returncode == 0, 'piped healthy JSON differs'
    assert b'\x1b' not in piped.stdout + piped.stderr, 'escape in piped JSON'
    json_masters, json_slaves = [], []
    for _ in range(2):
        master, slave = pty.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[1] &= ~termios.ONLCR
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 120, 0, 0))
        json_masters.append(master)
        json_slaves.append(slave)
    json_proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=json_slaves[0],
                                 stderr=json_slaves[1], env=env, start_new_session=True)
    for slave in json_slaves:
        os.close(slave)
    json_selector = selectors.DefaultSelector()
    for index, master in enumerate(json_masters):
        json_selector.register(master, selectors.EVENT_READ, index)
    json_capture = [bytearray(), bytearray()]
    try:
        json_deadline = time.monotonic() + 120
        while json_selector.get_map():
            if time.monotonic() >= json_deadline:
                raise RuntimeError('JSON PTY EOF timed out')
            for key, _ in json_selector.select(1):
                try:
                    chunk = os.read(key.fd, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b''
                if chunk:
                    json_capture[key.data].extend(chunk)
                else:
                    json_selector.unregister(key.fd)
                    os.close(key.fd)
        assert json_proc.wait(timeout=10) == 0, 'terminal JSON command failed'
        assert bytes(json_capture[0]) == expected, 'terminal healthy JSON differs'
        assert b'\x1b' not in json_capture[0] + json_capture[1], 'escape in terminal JSON'
        print('healthy JSON: pinned bytes and no escapes on pipes or terminals')
    finally:
        if json_proc.poll() is None:
            json_proc.terminate()
            json_proc.wait(timeout=10)
        for key in list(json_selector.get_map().values()):
            json_selector.unregister(key.fd)
            os.close(key.fd)

    gate.clear()
    reached.clear()
    driver_released.clear()
    gate_timed_out.clear()
    screen_dir = os.path.join(run, 'progress-read-screen')
    os.mkdir(screen_dir, 0o700)
    steps_path = os.path.join(screen_dir, 'steps.json')
    steps = [
        {'wait_text': 'fixture-response-parked', 'timeout': '100s'},
        {'wait_text': 'waiting for app (', 'timeout': '100s'},
        {'snapshot': 'pending'}, {'keys': ['enter']},
        {'wait_text': 'healthy', 'timeout': '100s'},
        {'snapshot': 'complete'}, {'expect_exit': 0, 'timeout': '100s'},
    ]
    with open(steps_path, 'w') as target:
        json.dump(steps, target)
    wrapper = [sys.executable, os.path.abspath(__file__), '--wrapper',
               'http://127.0.0.1:%d/__release' % server.server_port,
               binary, 'wait', 'web', '--healthy', '-e', environment, '--config', config]
    try:
        driven = subprocess.run([driver, '--command', ' '.join(shlex.quote(x) for x in wrapper),
                                 '--size', '120x40', '--script', steps_path, '--out', screen_dir,
                                 '--timeout', '180s', '--env', 'TERM=xterm', '--env', 'NO_COLOR=',
                                 '--redact-env', 'KEDGR_ADMIN_TOKEN'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, timeout=200)
        assert driven.returncode == 0 and reached.is_set() and driver_released.is_set() and not gate_timed_out.is_set(), 'combined wait driver failed: ' + driver_error(driven)
        with open(os.path.join(screen_dir, 'pending.txt')) as source:
            pending = source.read()
        with open(os.path.join(screen_dir, 'complete.txt')) as source:
            complete = source.read()
        with open(os.path.join(screen_dir, 'complete.html')) as source:
            html = source.read()
        assert re.search(r'^[|/\\-] waiting for app \(', pending, re.M), 'combined frame missing'
        assert 'healthy' in complete and 'waiting for app (' not in complete, 'stale wait frame'
        assert '<span style="color:#008000">healthy</span>' in html, 'green healthy result missing'
        print('combined wait: pending frame and final screen')
    finally:
        gate.set()
        shutil.rmtree(screen_dir)

    gate.clear()
    reached.clear()
    plain_masters, plain_slaves = [], []
    for _ in range(2):
        master, slave = pty.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[1] &= ~termios.ONLCR
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 120, 0, 0))
        plain_masters.append(master)
        plain_slaves.append(slave)
    plain_env = dict(env, NO_COLOR='1')
    plain_proc = subprocess.Popen([binary, 'wait', 'web', '--healthy', '-e', environment, '--config', config],
                                  stdin=subprocess.DEVNULL, stdout=plain_slaves[0], stderr=plain_slaves[1],
                                  env=plain_env, start_new_session=True)
    for slave in plain_slaves:
        os.close(slave)
    plain_selector = selectors.DefaultSelector()
    for index, master in enumerate(plain_masters):
        plain_selector.register(master, selectors.EVENT_READ, index)
    plain_capture = [bytearray(), bytearray()]
    try:
        plain_deadline = time.monotonic() + 120
        while plain_selector.get_map():
            if time.monotonic() >= plain_deadline:
                raise RuntimeError('NO_COLOR PTY EOF timed out')
            for key, _ in plain_selector.select(1):
                try:
                    chunk = os.read(key.fd, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b''
                if chunk:
                    plain_capture[key.data].extend(chunk)
                else:
                    plain_selector.unregister(key.fd)
                    os.close(key.fd)
            if reached.is_set() and re.search(rb'\r\x1b\[2K[|/\\-] waiting for app \(', plain_capture[1]):
                gate.set()
        assert plain_proc.wait(timeout=10) == 0, 'NO_COLOR wait failed'
        assert reached.is_set() and gate.is_set(), 'NO_COLOR held frame missing'
        assert b'healthy' in plain_capture[0], 'NO_COLOR healthy result missing'
        assert not re.search(rb'\x1b\[[0-9;]*m', plain_capture[0] + plain_capture[1]), 'NO_COLOR emitted SGR'
        print('NO_COLOR wait: frame and result without SGR')
    finally:
        gate.set()
        if plain_proc.poll() is None:
            plain_proc.terminate()
            plain_proc.wait(timeout=10)
        for key in list(plain_selector.get_map().values()):
            plain_selector.unregister(key.fd)
            os.close(key.fd)

    gate.clear()
    reached.clear()
    driver_released.clear()
    gate_timed_out.clear()
    job_dir = os.path.join(run, 'progress-job-screen')
    os.mkdir(job_dir, 0o700)
    job_steps = os.path.join(job_dir, 'steps.json')
    with open(job_steps, 'w') as target:
        json.dump([{'wait_text': 'fixture-response-parked', 'timeout': '100s'},
                   {'wait_text': 'waiting for job (', 'timeout': '100s'},
                   {'snapshot': 'pending'}, {'keys': ['enter']},
                   {'wait_text': 'status: succeeded', 'timeout': '100s'},
                   {'wait_text': 'exit_code: 0', 'timeout': '100s'},
                   {'snapshot': 'complete'}, {'expect_exit': 0, 'timeout': '100s'}], target)
    wrapper = [sys.executable, os.path.abspath(__file__), '--wrapper',
               'http://127.0.0.1:%d/__release' % server.server_port,
               binary, 'job', 'run', 's8', '-e', environment, '--config', config]
    try:
        driven = subprocess.run([driver, '--command', ' '.join(shlex.quote(x) for x in wrapper),
                                 '--size', '120x40', '--script', job_steps, '--out', job_dir,
                                 '--timeout', '180s', '--env', 'TERM=xterm', '--env', 'NO_COLOR=',
                                 '--redact-env', 'KEDGR_ADMIN_TOKEN'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, timeout=200)
        assert driven.returncode == 0 and reached.is_set() and driver_released.is_set() and not gate_timed_out.is_set(), 'combined job driver failed: ' + driver_error(driven)
        assert len(run_ids) == 1, 'job admission ID missing or duplicated'
        with open(os.path.join(job_dir, 'pending.txt')) as source:
            pending = source.read()
        with open(os.path.join(job_dir, 'complete.txt')) as source:
            complete = source.read()
        with open(os.path.join(job_dir, 'complete.html')) as source:
            html = source.read()
        assert re.search(r'^[|/\\-] waiting for job \(', pending, re.M), 'combined job frame missing'
        assert complete.splitlines().count('run: %s' % run_ids[0]) == 1, 'wrong job run ID'
        assert 'status: succeeded' in complete and 'exit_code: 0' in complete, 'wrong job result'
        assert 'waiting for job (' not in complete, 'stale job frame'
        assert '<span style="color:#008000">succeeded</span>' in html, 'green job result missing'
        print('combined job: admitted ID, pending frame and final screen')
    finally:
        gate.set()
        shutil.rmtree(job_dir)
finally:
    gate.set()
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=10)
    for key in list(selector.get_map().values()):
        selector.unregister(key.fd)
        os.close(key.fd)
    server.shutdown()
    server.server_close()
    thread.join()
    os.unlink(config)
