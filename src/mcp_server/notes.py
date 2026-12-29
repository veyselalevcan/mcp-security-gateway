"""read_note: read one Markdown note below the root folder, and nothing else."""

from __future__ import annotations

import os
import stat
import threading
from pathlib import Path

from pydantic import Field

from .tooling import Arguments, Tool, ToolError

MAX_PATH_CHARS = 260
DEVICE_NAMES = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
    + [f"{port}{n}" for port in ("COM", "LPT") for n in "0123456789¹²³"]
)
NOT_FOUND = "Note not found"


class ReadNoteArguments(Arguments):
    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS,
                      description="Path of a .md note, relative to the notes folder, "
                                  "for example projects/plan.md")


def _split(path: str) -> list[str]:
    """Check the text of a path before the file system sees it."""
    if any(ord(c) < 32 for c in path):
        raise ToolError("Refused: control characters in the path")
    if ":" in path:
        raise ToolError("Refused: drive letters and alternate data streams are not allowed")
    if path.startswith(("/", "\\")):
        raise ToolError("Refused: the path must be relative")
    parts = path.replace("\\", "/").split("/")
    for part in parts:
        if part == "..":
            raise ToolError("Refused: '..' is not allowed")
        if not part or part == ".":
            raise ToolError("Refused: empty or '.' path segment")
        if part.startswith("."):
            raise ToolError("Refused: hidden files and folders are not readable")
        if part.endswith((".", " ")) or any(c in '<>"|?*' for c in part):
            raise ToolError("Refused: invalid file name")
        if part.split(".")[0].rstrip().upper() in DEVICE_NAMES:
            raise ToolError("Refused: reserved device name")
    if not parts[-1].lower().endswith(".md"):
        raise ToolError("Refused: only .md notes are readable")
    return parts


def _hidden(path: Path) -> bool:
    attributes = getattr(path.lstat(), "st_file_attributes", 0)
    return path.name.startswith(".") or bool(attributes & getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 2))


def resolve_note(root: Path, path: str) -> Path:
    """Return the real file for ``path``. ``root`` must already be resolved.

    Links and junctions are followed first; every rule about where the file is applies to
    the result, so a link cannot lead to a place that a direct path could not.
    """
    parts = _split(path)
    try:
        real = Path(os.path.realpath(root.joinpath(*parts), strict=True))
        if not real.is_relative_to(root):
            raise ToolError(NOT_FOUND)
        step = root
        for part in real.relative_to(root).parts:
            step = step / part
            if _hidden(step):
                raise ToolError(NOT_FOUND)
        if real.suffix.lower() != ".md" or not real.is_file():
            raise ToolError(NOT_FOUND)
    except (OSError, ValueError):
        raise ToolError(NOT_FOUND) from None
    return real


def read_note_tool(root: Path, max_chars: int) -> Tool:
    root = Path(os.path.realpath(root, strict=True))
    if not root.is_dir():
        raise NotADirectoryError("the notes root is not a folder")

    def run(args: ReadNoteArguments, cancel: threading.Event) -> str:
        note = resolve_note(root, args.path)
        try:
            with note.open("rb") as handle:
                data = handle.read(max_chars * 4 + 4)  # enough bytes for max_chars characters
        except OSError:
            raise ToolError(NOT_FOUND) from None
        text = data.decode("utf-8-sig", errors="replace")
        if len(text) > max_chars:
            text = text[:max_chars] + "\n[truncated]"
        return text

    return Tool("read_note", "Read one Markdown note from the notes folder. Read-only.",
                ReadNoteArguments, run)
