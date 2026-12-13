"""Fails on a package of this interpreter's environment that has a newer release and is not
listed for the environment in outdated-exceptions.txt, and on a listed package that has none:
an exception is removed as soon as the release that held the package back is replaced."""

import json
import subprocess
import sys
from pathlib import Path

EXCEPTIONS = Path("outdated-exceptions.txt")
EVERY = "*"


def canonical(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def accepted(text: str, environment: str) -> set[str]:
    """The packages listed for the environment: lines of ``environment package``."""
    listed = set()
    for line in text.splitlines():
        fields = line.split("#")[0].split()
        if len(fields) == 2 and fields[0] == environment:
            listed.add(fields[1] if fields[1] == EVERY else canonical(fields[1]))
    return listed


def findings(outdated: dict[str, tuple[str, str]], listed: set[str]) -> list[str]:
    if EVERY in listed:
        return []
    behind = [
        f"{name} {installed} has a newer release {latest}"
        for name, (installed, latest) in sorted(outdated.items())
        if name not in listed
    ]
    stale = [
        f"{name} is listed but has no newer release" for name in sorted(listed - set(outdated))
    ]
    return behind + stale


def main() -> int:
    environment = sys.argv[1]
    listing = subprocess.run(  # noqa: S603 - this interpreter's own pip
        [sys.executable, "-m", "pip", "list", "--outdated", "--format=json", "--no-cache-dir",
         "--disable-pip-version-check"],
        check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    outdated = {
        canonical(p["name"]): (p["version"], p["latest_version"]) for p in json.loads(listing)
    }
    found = findings(outdated, accepted(EXCEPTIONS.read_text(encoding="utf-8"), environment))
    for line in found:
        print(f"{environment}: {line}")
    print(f"outdated: {environment}; failures: {len(found)}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
