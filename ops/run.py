"""``python -m ops exec``: the target's commands in its container, with a log.

Before the commands: the check that the profile has a session (it replaces the host's
``aws sts get-caller-identity``), and the logins of scripts/auth.py, which read the Users
stack's outputs. Each command runs under a pseudo-terminal when the container has one, so the
prompts of deploy, destroy, erase and login behave as at a terminal; without one (CI, CONFIRM,
a value piped to erase) it reads the container's standard input directly.
"""

from __future__ import annotations

import fcntl
import os
import pty
import select
import selectors
import shlex
import signal
import subprocess
import sys
import termios
import tty

from ops.log import Log

AUDIENCE = "https://pii-token-{env}.invalid/agent"


def _out(data: bytes, err: bool = False) -> None:
    stream = sys.stderr.buffer if err else sys.stdout.buffer
    stream.write(data)
    stream.flush()


def _exit_code(status: int) -> int:
    code = os.waitstatus_to_exitcode(status)
    return 128 - code if code < 0 else code


def _copy_winsize(source: int, target: int) -> None:
    try:
        size = fcntl.ioctl(source, termios.TIOCGWINSZ, b"\0" * 8)
        fcntl.ioctl(target, termios.TIOCSWINSZ, size)
    except OSError:
        pass


def run_pty(argv: list[str], log: Log) -> int:
    pid, master = pty.fork()
    if pid == 0:
        try:
            os.execvp(argv[0], argv)  # noqa: S606 - argv from the plan, no shell
        except OSError as error:
            os.write(2, f"error: {argv[0]}: {error.strerror}\n".encode())
        os._exit(127)
    _copy_winsize(0, master)
    previous = signal.signal(signal.SIGWINCH, lambda *_: _copy_winsize(0, master))
    saved = termios.tcgetattr(0)
    tty.setraw(0)
    inputs = [master, 0]
    try:
        while True:
            ready, _, _ = select.select(inputs, [], [])
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:  # EIO: the child closed the terminal
                    data = b""
                if not data:
                    break
                _out(data)
                log.write(data.replace(b"\r\n", b"\n"))
            if 0 in ready:
                data = os.read(0, 4096)
                if data:
                    os.write(master, data)
                else:
                    inputs.remove(0)
    finally:
        termios.tcsetattr(0, termios.TCSAFLUSH, saved)
        signal.signal(signal.SIGWINCH, previous)
        os.close(master)
    _, status = os.waitpid(pid, 0)
    return _exit_code(status)


def run_pipe(argv: list[str], log: Log) -> int:
    try:
        child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # noqa: S603 - argv from the plan
    except OSError as error:
        message = f"error: {argv[0]}: {error.strerror}\n".encode()
        _out(message, err=True)
        log.write(message)
        return 127
    forwarded = {
        sig: signal.signal(sig, lambda number, _: child.send_signal(number))
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    }
    selector = selectors.DefaultSelector()
    for pipe, is_stderr in ((child.stdout, False), (child.stderr, True)):
        if pipe is None:
            raise RuntimeError("the child was started without a pipe")
        selector.register(pipe.fileno(), selectors.EVENT_READ, is_stderr)
    try:
        while selector.get_map():
            for key, _ in selector.select():
                data = os.read(key.fd, 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                _out(data, err=key.data)
                log.write(data)
        child.wait()
    finally:
        selector.close()
        for pipe in (child.stdout, child.stderr):
            if pipe is not None:
                pipe.close()
        for sig, handler in forwarded.items():
            signal.signal(sig, handler)
    return 128 - child.returncode if child.returncode < 0 else child.returncode


def run_step(argv: list[str], log: Log) -> int:
    log.note("+ " + shlex.join(argv))
    return run_pty(argv, log) if sys.stdin.isatty() else run_pipe(argv, log)


class StepError(Exception):
    """A step before the commands failed; the message is shown and logged."""


def check_session(profile: str) -> None:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        boto3.Session().client("sts").get_caller_identity()
    except (BotoCoreError, ClientError) as error:
        raise StepError(
            f"error: profile {profile} has no valid session ({error}); "
            f"log in: aws sso login --profile {profile}"
        ) from None


def login_endpoints(env: str) -> tuple[str, str]:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    stack = f"PiiToken-{env}-Users"
    try:
        found = boto3.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]
    except (BotoCoreError, ClientError) as error:
        raise StepError(f"error: the outputs of {stack} could not be read ({error})") from None
    outputs = {o["OutputKey"]: o["OutputValue"] for o in found.get("Outputs", [])}
    try:
        return outputs["LoginDomain"], outputs["LoginClientId"]
    except KeyError as missing:
        raise StepError(f"error: {stack} has no output {missing}") from None


def auth_command(env: str, user: str, domain: str, client_id: str, *extra: str) -> list[str]:
    return [
        "python",
        "scripts/auth.py",
        *extra,
        "--login-domain",
        domain,
        "--client-id",
        client_id,
        "--audience",
        AUDIENCE.format(env=env),
        "--env",
        env,
        "--user",
        user,
    ]


def split_steps(argv: list[str]) -> tuple[list[str], list[list[str]]]:
    """Options before the first ``--``; after it, the commands separated by ``--then``."""
    if "--" not in argv:
        return argv, []
    cut = argv.index("--")
    steps: list[list[str]] = [[]]
    for arg in argv[cut + 1 :]:
        if arg == "--then":
            steps.append([])
        else:
            steps[-1].append(arg)
    return argv[:cut], [s for s in steps if s]


def execute(
    target: str,
    steps: list[list[str]],
    say: list[str],
    session: bool,
    refresh: list[str],
    login: str | None,
) -> int:
    env = os.environ.get("ENV", "")
    profile = os.environ.get("AWS_PROFILE", "")
    log = Log(
        target, env, os.environ.get("ACCOUNT_NAME", ""), profile, os.environ.get("AWS_REGION", "")
    )
    code = 1
    try:
        for line in say:
            _out(line.encode() + b"\n")
            log.note(line)
        commands = []
        if session:
            check_session(profile)
        if refresh or login:
            domain, client_id = login_endpoints(env)
            commands += [auth_command(env, u, domain, client_id, "--refresh") for u in refresh]
            if login:
                # docker publishes the container's port on the host's 127.0.0.1 only.
                listen = "0.0.0.0"  # noqa: S104 - the container's interfaces, not the host's
                commands.append(
                    auth_command(
                        env, login, domain, client_id, "--print-url", "--listen-host", listen
                    )
                )
        code = 0
        for argv in commands + steps:
            code = run_step(argv, log)
            if code:
                break
    except StepError as error:
        _out(str(error).encode() + b"\n", err=True)
        log.note(str(error))
        code = 1
    finally:
        log.close(code)
        _out(f"log: {log.path}\n".encode(), err=True)
    return code
