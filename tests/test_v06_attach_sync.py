"""Test process discovery and synchronization with an attached GDB inferior."""

from __future__ import annotations

import base64
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue
from unittest.mock import Mock

import pytest

from agentic_pwndbg import protocol
from agentic_pwndbg.server import session as session_module
from agentic_pwndbg.server.attach_sync import (
    ManagedDriver,
    find_pid_by_name,
    fire_driver_release,
    is_pid_alive,
    list_descendant_pids,
    validate_release_driver,
    wait_for_target_pid,
    wait_until_inferior_resumed,
)
from agentic_pwndbg.server.manager import SessionManager
from agentic_pwndbg.server.session import GdbSession

FIXTURES_DIR = Path(__file__).parent / "fixtures"
TARGET = FIXTURES_DIR / "bin" / "target_interactive"
READY_REGEX = r"READY PID=(?P<pid>\d+)"
QUIT_BREAKPOINT = {"location": "target_interactive.c:30"}


def _wait_for(predicate: Callable[[], bool], timeout: float = 3) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        remaining = deadline - time.monotonic()
        assert remaining > 0, "Condition did not become true"
        time.sleep(min(0.01, remaining))


def _python(code: str, *args: str) -> list[str]:
    return [sys.executable, "-u", "-c", code, *args]


def test_find_pid_by_name_and_descendants() -> None:
    name = f"attach-fixture-{os.getpid()}"
    executable = shutil.which("cat")
    assert executable
    with (
        subprocess.Popen(
            [name],
            executable=executable,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as older,
        subprocess.Popen(
            [name],
            executable=executable,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as newer,
    ):
        for child in (older, newer):
            assert child.stdin and child.stdout
            child.stdin.write(b"ready\n")
            child.stdin.flush()
            assert child.stdout.readline() == b"ready\n"
        pids = list_descendant_pids(os.getpid())
        assert older.pid in pids and newer.pid in pids
        assert os.getpid() not in pids
        assert find_pid_by_name(name, parent_pid=os.getpid()) == newer.pid
        assert find_pid_by_name(name, parent_pid=os.getpid(), newest=False) == older.pid
        assert find_pid_by_name(name, parent_pid=os.getpid(), exclude_pids={newer.pid}) == older.pid
        assert find_pid_by_name(name, parent_pid=older.pid) is None
        assert (
            find_pid_by_name(executable, parent_pid=os.getpid(), exclude_pids={newer.pid})
            == older.pid
        )
        assert find_pid_by_name("cat", parent_pid=os.getpid()) == newer.pid
        assert (
            wait_for_target_pid(process_name=name, parent_pid=os.getpid(), timeout_ms=0)
            == newer.pid
        )
        older.terminate()
        # Observe the exited child before Popen reaps it to exercise zombie filtering.
        os.waitid(os.P_PID, older.pid, os.WEXITED | os.WNOWAIT)
        assert not is_pid_alive(older.pid)
        assert older.pid not in list_descendant_pids(os.getpid())


def test_wait_for_target_pid_file(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    pid_file.write_text("incomplete")
    with pytest.raises(TimeoutError, match="PID file"):
        wait_for_target_pid(pid_file=str(pid_file), timeout_ms=0)
    with pytest.raises(TimeoutError, match="PID file"):
        wait_for_target_pid(pid_file=str(tmp_path), timeout_ms=0)
    with pytest.raises(ValueError, match="positive"):
        wait_for_target_pid(pid=0)
    with pytest.raises(ValueError, match="Provide pid"):
        wait_for_target_pid()
    assert wait_for_target_pid(pid=os.getpid(), timeout_ms=0) == os.getpid()

    def publish_pid() -> None:
        pid_file.write_text(f"{os.getpid()}\n")

    publisher = threading.Timer(0.05, publish_pid)
    publisher.start()
    try:
        assert wait_for_target_pid(pid_file=str(pid_file)) == os.getpid()
    finally:
        publisher.join()


@pytest.mark.parametrize("selector", ["named_group", "first_group", "name", "leaf", "pid_file"])
def test_managed_driver_lifecycle(selector: str, tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    driver = ManagedDriver(
        _python(
            """
import os, signal, subprocess, sys
child = subprocess.Popen([sys.executable, '-c', 'import signal; signal.pause()'])
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
try:
    with open(sys.argv[1], 'w') as pid_file:
        pid_file.write(str(child.pid))
    print(f'READY PID={child.pid}', file=sys.stderr, flush=True)
    os.write(sys.stdout.fileno(), sys.stdin.buffer.read(4))
    signal.pause()
finally:
    child.terminate()
    child.wait()
""",
            str(pid_file),
        )
    )
    try:
        kwargs = {
            "named_group": {"ready_regex": READY_REGEX},
            "first_group": {"ready_regex": r"READY PID=(\d+)"},
            "name": {"ready_regex": r"READY PID=", "target_name": os.path.basename(sys.executable)},
            "leaf": {},
            "pid_file": {"pid_file": str(pid_file)},
        }[selector]
        ready = driver.wait_ready(timeout_ms=3000, **kwargs)
        child_pid = ready["pid"]
        assert child_pid in list_descendant_pids(driver.pid)
        assert driver.is_alive() and driver.returncode() is None

        assert driver.send_stdin("00ff", encoding="hex") == 2
        release = fire_driver_release(
            {"stdin_data": "QQ==", "encoding": "base64", "append_newline": True}, driver=driver
        )
        assert release == {"ok": True, "actions": ["stdin"], "bytes_written": 2}
        _wait_for(lambda: "\x00" in driver.output_preview()["stdout_text_preview"])
        _wait_for(
            lambda: f"READY PID={child_pid}\n" in driver.output_preview()["stderr_text_preview"]
        )
        first, second = driver.read_delta(max_bytes=2), driver.read_delta()
        assert base64.b64decode(first["stdout_b64"]) == b"\x00\xff"
        assert base64.b64decode(second["stdout_b64"]) == b"A\n"
        assert (
            first["stderr_text_preview"] + second["stderr_text_preview"]
            == f"READY PID={child_pid}\n"
        )
        assert driver.read_delta()["bytes_read"] == 0
    finally:
        driver.close()
    driver.close()
    assert driver.returncode() == 0
    assert not driver.is_alive()
    assert not is_pid_alive(driver.pid)
    assert not is_pid_alive(child_pid)
    assert list_descendant_pids(driver.pid) == []


def test_managed_driver_bounded_output_and_exit_diagnostics() -> None:
    driver = ManagedDriver(
        _python(
            """
import os, sys
for count in range(40):
    os.write(sys.stdout.fileno(), b'x' * 8192)
os.write(sys.stdout.fileno(), b' end-of-stdout\\n')
print('end-of-stderr', file=sys.stderr)
sys.exit(7)
"""
        )
    )
    try:
        with pytest.raises(RuntimeError, match=r"code 7.*end-of-stdout.*end-of-stderr"):
            driver.wait_ready(ready_regex="never ready", timeout_ms=5000)
        delta = driver.read_delta(max_bytes=400_000)
        assert len(base64.b64decode(delta["stdout_b64"])) == 256 * 1024
        assert delta["stdout_text_preview"].endswith(" end-of-stdout\n")
    finally:
        driver.close()


@pytest.mark.parametrize(
    ("code", "returncode"),
    [
        ("raise SystemExit(7)", 7),
        ("import os, signal; os.kill(os.getpid(), signal.SIGKILL)", -signal.SIGKILL),
    ],
)
def test_driver_exit_status_preserves_group_leader_until_close(
    monkeypatch: pytest.MonkeyPatch, code: str, returncode: int
) -> None:
    driver = ManagedDriver(_python(code))
    try:
        _wait_for(lambda: not driver.is_alive())
        assert driver.returncode() == returncode

        real_killpg = os.killpg
        observed_groups = []

        def check_group(pgid: int, sig: int) -> None:
            status = os.waitid(os.P_PID, driver.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            assert status is not None and status.si_pid == driver.pid
            assert os.getpgid(driver.pid) == pgid == driver.pid
            observed_groups.append(pgid)
            real_killpg(pgid, sig)

        with monkeypatch.context() as context:
            context.setattr(os, "killpg", check_group)
            driver.close()
        assert observed_groups == [driver.pid]
        assert driver.returncode() == returncode
        with pytest.raises(ChildProcessError):
            os.waitid(os.P_PID, driver.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    finally:
        driver.close()


def test_driver_env_overlays_inherited_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATTACH_TEST_INHERITED", "inherited")
    monkeypatch.setenv("ATTACH_TEST_OVERRIDE", "original")
    driver = ManagedDriver(
        _python(
            "import os, sys; "
            "print(os.environ.get('ATTACH_TEST_INHERITED'), os.environ.get('ATTACH_TEST_OVERRIDE')); "
            "sys.stdin.read()"
        ),
        env={"ATTACH_TEST_OVERRIDE": "overridden"},
    )
    try:
        _wait_for(lambda: bool(driver.output_preview()["stdout_text_preview"]))
        assert driver.read_delta()["stdout_text_preview"] == "inherited overridden\n"
    finally:
        driver.close()


@pytest.mark.parametrize(
    "spec",
    [
        {},
        {"delay_ms": 100},
        {"stdin": 4},
        {"stdin": "", "encoding": "unknown"},
        {"stdin": "_", "encoding": "base64"},
        {"stdin": "0x00", "encoding": "hex"},
        {"stdin": "go", "append_newline": 1},
        {"signal_pid": -1},
        {"signal_pid": True},
        {"signal_pid": "123"},
        {"signal_pid": "driver", "signal": "SIGUNKNOWN"},
        {"touch_file": ""},
        {"write_file": "/tmp/invalid\x00path"},
        {"fifo_path": "somewhere", "content": None},
        {"touch_file": "somewhere", "delay_ms": 1.1},
    ],
)
def test_validate_release_driver_rejects_invalid_specs(spec: dict) -> None:
    with pytest.raises(ValueError):
        validate_release_driver(spec)


def test_validate_release_driver_normalizes_without_mutating() -> None:
    spec = {"stdin_data": "", "delay_ms": -10}
    assert validate_release_driver(spec) == {
        "stdin": "",
        "delay_ms": 0,
        "encoding": "utf-8",
        "append_newline": False,
    }
    assert spec == {"stdin_data": "", "delay_ms": -10}
    assert validate_release_driver({"touch_file": "go", "delay_ms": 10000})["delay_ms"] == 5000
    assert validate_release_driver({"signal_pid": os.getpid()})["delay_ms"] == 40
    assert fire_driver_release({"stdin": "go"})["ok"] is False


def test_fire_driver_release_files_and_fifo(tmp_path: Path) -> None:
    touched = tmp_path / "touch"
    written = tmp_path / "write"
    assert fire_driver_release(
        {"touch_file": str(touched), "write_file": str(written), "content": "GO"}
    ) == {
        "ok": True,
        "actions": ["touch_file", "write_file"],
    }
    assert touched.read_bytes() == b""
    assert written.read_text() == "GO"
    assert fire_driver_release({"touch_file": str(written)})["ok"]
    assert written.read_text() == "GO"

    fifo = tmp_path / "gate"
    os.mkfifo(fifo)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        result = fire_driver_release({"fifo_path": str(fifo)})
        assert result["ok"] and result["fifo_bytes_written"] == 3
        assert os.read(reader, 8192) == b"go\n"
    finally:
        os.close(reader)
    started = time.monotonic()
    result = fire_driver_release({"fifo_path": str(fifo)})
    assert not result["ok"] and "reader" in result["error"]
    assert time.monotonic() - started < 3


@pytest.mark.parametrize(
    ("state", "explicit_signal"), [("running", True), ("stopped", True), ("stopped", False)]
)
def test_fire_driver_release_signals(state: str, explicit_signal: bool) -> None:
    driver = ManagedDriver(
        _python(
            """
import os, signal, sys
if sys.argv[1] == 'stopped':
    os.kill(os.getpid(), signal.SIGSTOP)
else:
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
    print('waiting')
    signal.sigwait({signal.SIGUSR1})
print('released')
""",
            state,
        )
    )
    try:
        if state == "stopped":
            os.waitid(os.P_PID, driver.pid, os.WSTOPPED | os.WNOWAIT)
        else:
            _wait_for(lambda: "waiting" in driver.output_preview()["stdout_text_preview"])
        signo = signal.SIGCONT if state == "stopped" else signal.SIGUSR1
        release = {"signal_pid": "driver" if explicit_signal else driver.pid}
        if explicit_signal:
            release["signal"] = signo.name
        result = fire_driver_release(release, driver=driver)
        assert result["ok"] and result["signal"] == signo
        _wait_for(lambda: driver.returncode() is not None)
        _wait_for(lambda: "released" in driver.output_preview()["stdout_text_preview"])
    finally:
        driver.close()


def test_session_dispatches_driver_release_while_waiting_for_rpc(tmp_path: Path) -> None:
    session = GdbSession()
    requests: Queue[bytes] = Queue()
    responses: Queue[bytes] = Queue()
    session._sock = Mock(
        **{
            "sendall.side_effect": requests.put,
            "recv.side_effect": lambda _: responses.get(timeout=4),
        }
    )
    pid = os.getpid()
    marker = tmp_path / "skipped"
    driver = ManagedDriver(
        _python("import signal, sys; print(sys.stdin.readline().strip()); signal.pause()")
    )
    session.driver = driver

    def bridge() -> None:
        init = protocol.RpcRequest.from_line(requests.get(timeout=4))
        assert init.method == protocol.METHOD_INIT_TARGET
        responses.put(
            protocol.RpcResponse.success(init.id, {"mode": "attach", "inferior_pid": pid}).to_line()
        )

        run = protocol.RpcRequest.from_line(requests.get(timeout=4))
        assert run.method == protocol.METHOD_RUN and run.params == {"action": "continue"}
        _wait_for(lambda: "GO" in driver.output_preview()["stdout_text_preview"])
        stopped = {"inferior_pid": pid, "alive": True, "stop_reason": "breakpoint"}
        responses.put(protocol.RpcResponse.success(run.id, stopped).to_line())

        step = protocol.RpcRequest.from_line(requests.get(timeout=4))
        assert step.params == {"action": "stepi"}
        responses.put(protocol.RpcResponse.success(step.id, stopped).to_line())

        shutdown = protocol.RpcRequest.from_line(requests.get(timeout=4))
        assert shutdown.method == protocol.METHOD_SHUTDOWN
        responses.put(protocol.RpcResponse.success(shutdown.id, {}).to_line())

    with ThreadPoolExecutor(max_workers=1) as worker:
        serving = worker.submit(bridge)
        try:
            result = session.call(protocol.METHOD_INIT_TARGET, {"mode": "attach", "pid": pid})
            assert result["inferior_state"] == session.inferior_state == "paused"
            with pytest.raises(ValueError, match="positive PID"):
                session.call(protocol.METHOD_RUN, release_driver={"signal_pid": -1})

            result = session.call(
                protocol.METHOD_RUN,
                {"action": "continue"},
                release_driver={"stdin": "GO\n"},
                timeout_ms=3500,
            )
            assert result["driver_release"] == {
                "ok": True,
                "actions": ["stdin"],
                "bytes_written": 3,
            }
            assert result["driver_alive"] and result["driver_stdout_delta"] == "GO\n"

            result = session.call(
                protocol.METHOD_RUN,
                {"action": "stepi"},
                release_driver={"touch_file": str(marker), "delay_ms": 5000},
                timeout_ms=1000,
            )
            assert result["driver_release"]["skipped"]
            assert not marker.exists()
        finally:
            session.close()
        serving.result()
    assert not driver.is_alive()


@pytest.mark.parametrize("outcome", ["resumed", "timed_out", "stopped_again", "rpc_completed"])
def test_driver_release_waits_for_kernel_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    marker = tmp_path / "released"
    waiting = threading.Event()
    blocked = threading.Event()
    session = GdbSession()
    session._sock = Mock()

    with subprocess.Popen(_python("import signal; signal.pause()")) as inferior:

        def stop_inferior() -> None:
            os.kill(inferior.pid, signal.SIGSTOP)
            os.waitid(os.P_PID, inferior.pid, os.WSTOPPED)

        def observe_resume(pid: int, stop: threading.Event, *, timeout_s: float = 1.5) -> bool:
            assert pid == inferior.pid
            waiting.set()
            if outcome == "timed_out":
                timeout_s = 0.06
            resumed = wait_until_inferior_resumed(pid, stop, timeout_s=timeout_s)
            if resumed and outcome == "stopped_again" and timeout_s > 0:
                stop_inferior()
            if not resumed:
                blocked.set()
            return resumed

        def read_response(_request_id: str, _timeout_s: float) -> dict:
            assert waiting.wait(3), "Release worker did not wait for a kernel resume"
            assert not marker.exists()
            if outcome in ("resumed", "stopped_again"):
                os.kill(inferior.pid, signal.SIGCONT)
            if outcome == "resumed":
                _wait_for(marker.exists)
            elif outcome != "rpc_completed":
                assert blocked.wait(3)
            return {"ok": True, "inferior_pid": inferior.pid, "alive": True}

        try:
            stop_inferior()
            session.inferior_pid = inferior.pid
            monkeypatch.setattr(session_module, "wait_until_inferior_resumed", observe_resume)
            monkeypatch.setattr(session, "_read_matching_response", read_response)
            result = session.call(
                protocol.METHOD_RUN,
                {"action": "continue"},
                release_driver={"touch_file": str(marker), "delay_ms": 0},
            )
            if outcome == "resumed":
                assert marker.exists()
                assert result["driver_release"] == {"ok": True, "actions": ["touch_file"]}
            else:
                assert not marker.exists()
                assert blocked.is_set()
                assert result["driver_release"]["skipped"]
        finally:
            session._sock = None
            session.close()
            inferior.kill()


@pytest.fixture(scope="module")
def interactive_target() -> Path:
    subprocess.run(["make", "-C", str(FIXTURES_DIR), "bin/target_interactive"], check=True)
    return TARGET.resolve()


@pytest.fixture
def manager() -> Iterator[SessionManager]:
    manager = SessionManager()
    try:
        yield manager
    finally:
        manager.close_all()


def test_standalone_scenario_accepts_both_release_payload_forms(
    manager: SessionManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(GdbSession, "start", Mock(return_value={}))
    monkeypatch.setattr(GdbSession, "call", Mock(return_value={"ok": True}))
    started = manager.create_session(binary="/fixture/target")
    nested_marker = tmp_path / "nested"
    flat_marker = tmp_path / "flat"
    result = manager.run_scenario(
        started["session_id"],
        [
            {"op": "release_driver", "release_driver": {"touch_file": str(nested_marker)}},
            {"op": "release_driver", "touch_file": str(flat_marker)},
        ],
    )
    assert result["ok"], result
    assert nested_marker.exists() and flat_marker.exists()


def test_attach_waits_for_driver_regex_with_explicit_pid(
    manager: SessionManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = os.getpid()
    wait_ready = ManagedDriver.wait_ready

    def send_trigger_and_wait(
        driver: ManagedDriver, *, ready_regex: str, timeout_ms: int, require_pid: bool
    ) -> dict:
        assert (ready_regex, timeout_ms, require_pid) == ("^READY", 1000, False)
        driver.send_stdin("prepare\n")
        return wait_ready(
            driver, ready_regex=ready_regex, timeout_ms=timeout_ms, require_pid=require_pid
        )

    def start(session: GdbSession) -> None:
        assert session.driver is not None
        assert session.driver.output_preview()["stdout_text_preview"] == "READY\n"

    def call(session: GdbSession, method: str, params: dict, **kwargs: object) -> dict:
        assert method == protocol.METHOD_INIT_TARGET
        assert params["pid"] == pid
        return {"ok": True, "inferior_pid": pid}

    monkeypatch.setattr(ManagedDriver, "wait_ready", send_trigger_and_wait)
    monkeypatch.setattr(GdbSession, "start", start)
    monkeypatch.setattr(GdbSession, "call", call)
    started = manager.create_session(
        mode="attach",
        pid=pid,
        driver_cmd=_python("import sys; sys.stdin.readline(); print('READY'); sys.stdin.read()"),
        driver_ready_regex="^READY",
        driver_timeout_ms=1000,
    )
    assert started["ok"] and started["inferior_pid"] == pid


@pytest.mark.parametrize("auto_run", [True, "until_stdin", "off"])
def test_launch_auto_run_defers_breakpoints_that_need_mappings(
    manager: SessionManager, monkeypatch: pytest.MonkeyPatch, auto_run: bool | str
) -> None:
    specs = [
        {"location": "libc!malloc"},
        {"location": "main"},
        {"location": "pie!helper+0x10", "temporary": True},
        {"location": "LIBC + 0x10"},
        {"location": "heap+0x10", "kind": "watch"},
        {"location": "loader!_dl_fixup"},
        {"location": "*(2 * (libm.so.6!sin + 0x10))"},
        {"location": "target.c:42"},
    ]
    before_run = [specs[1], {**specs[2], "location": "*((char *)&'helper' + (16))"}, specs[7]]
    after_run = [specs[i] for i in (0, 3, 4, 5, 6)]
    call = Mock(
        side_effect=(
            [
                {"ok": True},
                {"ok": True, "added": before_run},
                {"ok": True, "alive": True, "paused_reason": "waiting_stdin"},
                {"ok": True, "added": after_run},
            ]
            if auto_run != "off"
            else [{"ok": True}, {"ok": True, "added": specs}]
        ),
    )
    monkeypatch.setattr(GdbSession, "start", Mock(return_value={"ok": True}))
    monkeypatch.setattr(GdbSession, "call", call)
    started = manager.create_session(binary="/fixture/target", auto_run=auto_run, breakpoints=specs)
    requests = [entry.args for entry in call.call_args_list]
    assert requests[0][0] == protocol.METHOD_INIT_TARGET
    if auto_run == "off":
        assert requests[1:] == [(protocol.METHOD_BREAKPOINTS, {"action": "add", "specs": specs})]
        assert started["breakpoints"] == specs
    else:
        assert requests[1:] == [
            (protocol.METHOD_BREAKPOINTS, {"action": "add", "specs": before_run}),
            (protocol.METHOD_RUN, {"action": "run", "until_stdin": True, "profile": "minimal"}),
            (protocol.METHOD_BREAKPOINTS, {"action": "add", "specs": after_run}),
        ]
        assert started["breakpoints"] == before_run + after_run
    assert started["ok"]


_DRIVER_SCRIPT = r"""
import ctypes
import os
import signal
import subprocess
import sys
from pathlib import Path

target, gate, *paths = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)

def allow_fixture_attach():
    # The debugger and this fixture are siblings under Yama ptrace_scope=1.
    # This opt-in applies only to the fixture child.
    if libc.prctl(0x59616D61, ctypes.c_ulong(-1), 0, 0, 0) < 0:
        raise OSError(ctypes.get_errno(), 'PR_SET_PTRACER')

if gate == 'signal':
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
elif gate == 'file':
    # Watch for the creation of the release file before publishing the PID.
    release_path = Path(paths[1])
    inotify = libc.inotify_init1(os.O_CLOEXEC)
    if inotify < 0 or libc.inotify_add_watch(inotify, os.fsencode(release_path.parent), 0x100) < 0:
        raise OSError(ctypes.get_errno(), 'inotify')

child = subprocess.Popen(
    [target, '--loop'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    text=True, preexec_fn=allow_fixture_attach,
)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
try:
    assert child.stdout.readline() == 'MENU>\n'
    child.stdin.write('STAGE_1\n')
    child.stdin.flush()
    assert child.stdout.readline() == 'ECHO:STAGE_1\n'
    assert child.stdout.readline() == 'MENU>\n'
    print(f'READY PID={child.pid}', flush=True)

    if paths:
        Path(paths[0]).write_text(str(child.pid))
    if gate == 'stdin':
        assert sys.stdin.readline() == 'GO\n'
    elif gate == 'signal':
        signal.sigwait({signal.SIGUSR1})
    else:
        while not release_path.exists():
            os.read(inotify, 4096)
        os.close(inotify)

    child.stdin.write('TRIGGER_42\n')
    child.stdin.flush()
    assert child.stdout.readline() == 'ECHO:TRIGGER_42\n'
    print('ECHO:TRIGGER_42', flush=True)
    print('stage 2 complete', file=sys.stderr, flush=True)
    assert child.stdout.readline() == 'MENU>\n'
    child.stdin.write('quit\n')
    child.stdin.flush()

    # Leave both processes alive until the caller closes the paused session.
    assert child.stdout.readline() == 'BYE\n'
    sys.stdin.read()
finally:
    child.terminate()
    child.wait()
"""


def test_managed_attach_releases_on_continue_and_reaps_driver(
    manager: SessionManager, interactive_target: Path, tmp_path: Path
) -> None:
    started = manager.create_session(
        mode="attach",
        binary=str(interactive_target),
        driver_cmd=_python(_DRIVER_SCRIPT, str(interactive_target), "stdin"),
        driver_ready_regex=READY_REGEX,
        breakpoints=[QUIT_BREAKPOINT],
        gdbinit_mode="plain_gdb",
    )
    assert started["ok"], started
    assert started["driver_alive"]
    assert f"READY PID={started['inferior_pid']}" in started["driver_stdout_preview"]
    assert len(started["breakpoints"]) == 1
    session = manager.get_session(started["session_id"])
    assert started["inferior_state"] == session.inferior_state == "paused"

    with pytest.raises(ValueError):
        session.call(protocol.METHOD_RUN, {"action": "continue"}, release_driver={"stdin": 42})
    assert session.inferior_state == "paused"

    run = session.call(
        protocol.METHOD_RUN,
        {"action": "continue", "profile": "minimal"},
        release_driver={"stdin": "GO\n"},
        timeout_ms=5000,
        interrupt_on_timeout=True,
    )
    assert run["ok"] and run["stop_reason"] == "breakpoint", run
    assert run["driver_release"] == {"ok": True, "actions": ["stdin"], "bytes_written": 3}
    assert run["driver_alive"]
    assert "ECHO:TRIGGER_42" in run["driver_stdout_delta"]
    assert "stage 2 complete" in run["driver_stderr_delta"]

    marker = tmp_path / "skipped"
    done = session.call(
        protocol.METHOD_RUN,
        {"action": "stepi", "profile": "minimal"},
        release_driver={"touch_file": str(marker), "delay_ms": 5000},
        timeout_ms=3000,
    )
    assert done["ok"] and done["driver_release"]["skipped"]
    assert not marker.exists()

    assert manager.close_session(started["session_id"])["closed"]
    assert not is_pid_alive(started["driver_pid"])
    assert not is_pid_alive(started["inferior_pid"])
    assert list_descendant_pids(started["driver_pid"]) == []


@pytest.mark.parametrize("gate", ["file", "signal"])
def test_external_driver_pid_file_and_release(
    manager: SessionManager,
    interactive_target: Path,
    tmp_path: Path,
    gate: str,
) -> None:
    pid_file = tmp_path / "child.pid"
    release_path = tmp_path / "go"
    driver = ManagedDriver(
        _python(_DRIVER_SCRIPT, str(interactive_target), gate, str(pid_file), str(release_path))
    )
    try:
        started = manager.create_session(
            mode="attach",
            pid_file=str(pid_file),
            breakpoints=[QUIT_BREAKPOINT],
            gdbinit_mode="plain_gdb",
        )
        assert started["ok"], started
        release = (
            {"touch_file": str(release_path)}
            if gate == "file"
            else {"signal_pid": driver.pid, "signal": "SIGUSR1"}
        )
        sid = started["session_id"]
        marker = tmp_path / "scenario-marker"
        scenario = manager.run_scenario(
            sid,
            [
                {"op": "release_driver", "touch_file": str(marker)},
                {"op": "continue", "release_driver": release},
            ],
        )
        assert scenario["ok"], scenario
        assert marker.exists()
        run = scenario["results"][1]
        assert run["stop_reason"] == "breakpoint", run
        assert run["driver_release"]["ok"]
        assert "ECHO:TRIGGER_42" in driver.output_preview()["stdout_text_preview"]
        assert manager.close_session(sid)["closed"]
        assert driver.is_alive()
    finally:
        driver.close()


def test_startup_breakpoints_precede_launch_auto_run(
    manager: SessionManager,
    interactive_target: Path,
) -> None:
    started = manager.create_session(
        binary=str(interactive_target),
        breakpoints=[{"location": "main"}],
        auto_run=True,
        gdbinit_mode="plain_gdb",
    )
    assert started["ok"], started
    assert started["stop_reason"] == "breakpoint"
    assert started["breakpoints"][0]["location"] == "main"


def test_breakpoint_failure_cleans_up_managed_driver(
    manager: SessionManager, interactive_target: Path, tmp_path: Path
) -> None:
    pid_file = tmp_path / "child.pid"
    started = manager.create_session(
        mode="attach",
        driver_cmd=_python(_DRIVER_SCRIPT, str(interactive_target), "stdin", str(pid_file)),
        driver_ready_regex=READY_REGEX,
        pid_file=str(pid_file),
        breakpoints=[{}],
        gdbinit_mode="plain_gdb",
    )
    assert not started["ok"]
    assert manager.list_sessions() == []
    assert not is_pid_alive(int(pid_file.read_text()))
