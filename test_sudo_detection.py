# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Voidreaper2026 / LamSystems
"""Sudo detection and rewrite: `sudo` only counts when it is RUN, never when
it is just an argument (`grep sudo /etc/group`, `man sudo`, `espeak-ng sudo`).

Regression for: the gate popped a password dialog for commands that merely
mentioned the word, then rewrote that word to `sudo -S -p ''` inside the
arguments, so the password was fed to a program that was not sudo.
"""

import os
import sys
import pathlib
import types

os.environ.pop("LAMSYSTEMS_COMMANDER_MODE", None)
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "src"))

# Same stubs as test_prefilter.py: only the pure functions are needed.
fake_fastmcp = types.ModuleType("mcp.server.fastmcp")
class _Ctx: ...
fake_fastmcp.Context = _Ctx
mcp_pkg = types.ModuleType("mcp"); mcp_pkg.server = types.ModuleType("mcp.server")
mcp_pkg.server.fastmcp = fake_fastmcp
sys.modules["mcp"] = mcp_pkg
sys.modules["mcp.server"] = mcp_pkg.server
sys.modules["mcp.server.fastmcp"] = fake_fastmcp

import importlib
importlib.import_module("lamsystems_commander")
fake_prompt = types.ModuleType("lamsystems_commander.prompt")
async def _noop(*a, **k): ...
fake_prompt.request_sudo_approval = _noop
fake_prompt.sudo_cache_enabled = lambda: False
fake_prompt.sudo_cache_get = lambda: None
fake_prompt.sudo_cache_put = lambda pw: None
fake_prompt.sudo_cache_clear = lambda: None
sys.modules["lamsystems_commander.prompt"] = fake_prompt

from lamsystems_commander.shell import (
    command_requires_sudo,
    _rewrite_sudo_in_command,
    _rewrite_sudo_to_pkexec,
)

S = "sudo -S -p ''"

# (command, expected command_requires_sudo)
DETECT = [
    # runs sudo
    ("sudo ls", True),
    ("sudo dnf install clippy", True),
    ("ls | sudo tee f", True),
    ("a && sudo b", True),
    ("a || sudo b", True),
    ("a; sudo b", True),
    ("a;sudo b", True),
    ("env X=1 sudo b", True),
    ("X=1 sudo b", True),
    ("nice -n 5 sudo b", True),
    ("timeout 30 sudo b", True),
    ("timeout 30s sudo b", True),
    ("nohup sudo b", True),
    ("time sudo b", True),
    ("/usr/bin/sudo ls", True),
    ('"sudo" ls', True),            # a quoted command word still runs sudo
    ("find . -exec sudo rm {} \\;", True),
    ("xargs sudo rm", True),
    ("cargo build 2>&1 | sudo tee log", True),
    ("sudo stat -c '%A %U %n' /x", True),
    # only mentions sudo
    ("espeak-ng -v en-gb -s 150 sudo", False),
    ("echo sudo", False),
    ("echo 'sudo ls'", False),
    ('echo "do not sudo"', False),
    ("grep sudo /etc/group", False),
    ("man sudo", False),
    ("which sudo", False),
    ("ls sudo/", False),
    ("cat notes.sudo", False),
    ("pseudo ls", False),
    ("cargo build 2>&1 | tail -20", False),
    ("sleep 10 &", False),
    ("", False),
    # malformed: conservative fallback still gates a bare sudo word
    ("sudo echo 'unterminated", True),
]

# (command, expected rewrite with `sudo -S -p ''`)
REWRITE = [
    ("sudo ls", f"{S} ls"),
    ("sudo grep sudo /etc/group", f"{S} grep sudo /etc/group"),
    ("ls | sudo tee f > /dev/null", f"ls | {S} tee f > /dev/null"),
    ("a && sudo b && echo sudo", f"a && {S} b && echo sudo"),
    ("env X=1 sudo b", f"env X=1 {S} b"),
    ("cargo build 2>&1 | sudo tee log", f"cargo build 2>&1 | {S} tee log"),
    ("echo 'sudo' && sudo ls", f"echo 'sudo' && {S} ls"),
    ('"sudo" ls', f"{S} ls"),
    ("espeak-ng sudo", "espeak-ng sudo"),
    ("grep sudo /etc/group", "grep sudo /etc/group"),
]

PKEXEC = [
    ("sudo grep sudo /etc/group", "pkexec grep sudo /etc/group"),
    ("ls | sudo tee f", "ls | pkexec tee f"),
]


def main() -> int:
    fails = 0
    print(f"{'expected':<9} {'actual':<9} ok  command")
    print("-" * 80)
    for cmd, want in DETECT:
        got = command_requires_sudo(cmd)
        ok = got == want
        fails += not ok
        print(f"{str(want):<9} {str(got):<9} {'' if ok else 'XX'}  {cmd}")
    print(f"\n{len(DETECT) - fails}/{len(DETECT)} detection tests pass\n")

    rfails = 0
    for cmd, want in REWRITE:
        got = _rewrite_sudo_in_command(cmd)
        ok = got == want
        rfails += not ok
        print(f"{'ok' if ok else 'FAIL'}  {cmd!r} -> {got!r}" + ("" if ok else f"  (want {want!r})"))
    for cmd, want in PKEXEC:
        got = _rewrite_sudo_to_pkexec(cmd)
        ok = got == want
        rfails += not ok
        print(f"{'ok' if ok else 'FAIL'}  pkexec {cmd!r} -> {got!r}" + ("" if ok else f"  (want {want!r})"))
    total = len(REWRITE) + len(PKEXEC)
    print(f"\n{total - rfails}/{total} rewrite tests pass")
    return 1 if (fails or rfails) else 0


if __name__ == "__main__":
    sys.exit(main())
