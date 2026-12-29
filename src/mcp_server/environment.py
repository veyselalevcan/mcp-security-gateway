"""The environment a child process gets: what a program needs to start, and no secrets."""

from __future__ import annotations

import os

ENV_NAMES = ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATH", "PATHEXT", "TEMP", "TMP", "TMPDIR",
             "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA")


def minimal_env() -> dict[str, str]:
    return {name: os.environ[name] for name in ENV_NAMES if name in os.environ}
