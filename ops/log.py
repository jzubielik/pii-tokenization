"""The log of one make command: logs/<UTC start>-<target>[-<env>].log, directory 0700, file 0600.

A header names the target, the environment, the account, the profile, the Region and the start;
a footer the exit code and the duration. The log holds what the commands print, never what is
typed: a hidden prompt (erase) is not echoed, so its value is not in the log either.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from infra.naming import validate_env

LOG_DIR = Path("logs")


def _valid_env(env: str) -> str:
    try:
        return validate_env(env)
    except ValueError:
        return ""


class Log:
    def __init__(self, target: str, env: str, account: str, profile: str, region: str):
        self.start = time.time()
        env = _valid_env(env)
        LOG_DIR.mkdir(mode=0o700, exist_ok=True)
        os.chmod(LOG_DIR, 0o700)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.start))
        base = f"{stamp}-{target}" + (f"-{env}" if env else "")
        for attempt in range(1, 100):
            path = LOG_DIR / (base + (f"-{attempt}" if attempt > 1 else "") + ".log")
            try:
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                continue
        else:
            raise FileExistsError(f"no free log name for {base}")
        os.fchmod(descriptor, 0o600)
        self.path = path
        self._file = os.fdopen(descriptor, "wb")
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.start))
        for key, value in (
            ("target", target),
            ("env", env),
            ("account", account),
            ("profile", profile),
            ("region", region),
            ("start", started),
        ):
            self._file.write(f"{key}: {value or '-'}\n".encode())
        self._file.write(b"---\n")
        self._file.flush()

    def write(self, data: bytes) -> None:
        self._file.write(data)
        self._file.flush()

    def note(self, text: str) -> None:
        self.write(text.encode() + b"\n")

    def close(self, code: int) -> None:
        duration = time.time() - self.start
        self._file.write(f"---\nexit: {code}\nduration: {duration:.1f} s\n".encode())
        self._file.close()
