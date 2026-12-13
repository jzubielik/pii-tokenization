"""python -m ops plan <target> ... | python -m ops exec <target> ... -- <command> (Makefile)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

from ops import config, run
from ops.config import ConfigError, Request
from ops.log import Log
from ops.plan import Host, plan, profile_var


def _plan(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m ops plan")
    parser.add_argument("target")
    parser.add_argument("--image", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--home", required=True)
    parser.add_argument("--uid", required=True)
    parser.add_argument("--gid", required=True)
    parser.add_argument("--tty", action="store_true")
    parser.add_argument("--set", action="append", default=[], dest="names")
    parser.add_argument("--shell", action="append", default=[])
    args = parser.parse_args(argv)
    # Only the variables of the make command line are read; make passes each with -e NAME.
    cli = {name: os.environ.get(name, "") for name in args.names if name.isidentifier()}
    request = Request(
        args.target, cli, frozenset(args.shell) & frozenset(config.GUARDED_SHELL_VARS)
    )
    host = Host(args.repo, args.home, args.uid, args.gid, args.image, args.tty)
    data: dict[str, Any] = {}
    try:
        data = config.load(Path(config.CONFIG_FILE))
        arguments, _ = plan(args.target, host, request, data)
    except ConfigError as error:
        try:
            s = config.resolve(request, data, profile_var(args.target))
        except ConfigError:
            s = config.Settings(args.target, request.get("ENV"), request.get("ACCOUNT"), "", {})
        log = Log(args.target, s.env, s.account, s.profile, s["REGION"])
        log.note(f"error: {error}")
        log.close(2)
        print(f"error: {error}", file=sys.stderr)
        print(f"log: {log.path}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(b"".join(a.encode() + b"\0" for a in arguments))
    return 0


def _exec(argv: list[str]) -> int:
    options, steps = run.split_steps(argv)
    parser = argparse.ArgumentParser(prog="python -m ops exec")
    parser.add_argument("target")
    parser.add_argument("--say", action="append", default=[])
    parser.add_argument("--session", action="store_true")
    parser.add_argument("--refresh", action="append", default=[])
    parser.add_argument("--login")
    args = parser.parse_args(options)
    return run.execute(args.target, steps, args.say, args.session, args.refresh, args.login)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["plan"]:
        return _plan(argv[1:])
    if argv[:1] == ["exec"]:
        return _exec(argv[1:])
    print("usage: python -m ops plan|exec <target> ...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
