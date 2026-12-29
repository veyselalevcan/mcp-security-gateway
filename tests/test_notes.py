"""read_note: path traversal and hidden files, including the Windows forms."""

import os
import subprocess
import sys

import pytest

from helpers import ask, call, text_of
from mcp_server.notes import read_note_tool
from mcp_server.server import Server

windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


@pytest.fixture
def read(server):
    def read(path):
        reply = ask(server, call("read_note", {"path": path}))
        return reply["result"]["isError"], text_of(reply)
    return read


@pytest.mark.parametrize("path,text", [
    ("plan.md", "synthetic plan"), ("projects/idea.md", "synthetic idea"),
    ("projects\\idea.md", "synthetic idea"), ("Ünlü note.MD", "unicode name"),
])
def test_reads_notes(read, path, text):
    assert read(path) == (False, text)


@pytest.mark.parametrize("path", [
    "../outside/private.md", "..\\outside\\private.md", "projects/../../outside/private.md",
    "projects/../plan.md", "..", "/etc/passwd.md", "\\outside\\private.md",
    "\\\\server\\share\\a.md", "//server/share/a.md", "\\\\?\\C:\\a.md", "\\\\.\\pipe\\a.md",
    "C:\\a.md", "C:a.md", "c:/a.md", "plan.md:stream.md", "plan.md::$DATA",
    "CON", "con.md", "NUL.md", "nul .md", "COM1.md", "lpt9.md", "COM¹.md", "AUX.x.md",
    "projects/PRN.md", ".hidden.md", ".hidden/config.md", "secret.txt", "plan", "plan.md.",
    "plan.md ", "projects./idea.md", "projects /idea.md", "projects//idea.md", "./plan.md",
    "plan.md\x00.txt", "pl\nan.md", "*.md", "a?.md", "a|b.md", "missing.md", "projects",
    "projects.md/x", "a" * 250 + ".md",
])
def test_refused(read, path):
    failed, text = read(path)
    assert failed
    assert not any(word in text for word in ("OUTSIDE", "HIDDEN", "NOT A NOTE", "synthetic"))


def test_error_text_has_no_absolute_path(read, notes_root):
    for path in ("missing.md", "../outside/private.md", str(notes_root / "plan.md")):
        failed, text = read(path)
        assert failed and notes_root.name not in text and notes_root.anchor not in text


def link_folder(link, target):
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


@pytest.fixture
def linked(tmp_path):
    root, outside = tmp_path / "notes", tmp_path / "outside"
    for folder in (root / ".secret", root / "open", outside):
        folder.mkdir(parents=True)
    (root / ".secret" / "a.md").write_text("HIDDEN", encoding="utf-8")
    (root / "open" / "b.md").write_text("fine", encoding="utf-8")
    (root / "open" / "data.txt").write_text("NOT A NOTE", encoding="utf-8")
    (outside / "c.md").write_text("OUTSIDE", encoding="utf-8")
    link_folder(root / "out", outside)
    link_folder(root / "peek", root / ".secret")
    link_folder(root / "alias", root / "open")
    server = Server([read_note_tool(root, 1000)])
    return root, lambda path: text_of(ask(server, call("read_note", {"path": path})))


def test_junction_or_symlink_outside_the_root(linked):
    _, read = linked
    assert read("out/c.md") == "Note not found"


def test_link_to_a_hidden_folder(linked):
    _, read = linked
    assert read("peek/a.md") == "Note not found"


def test_link_inside_the_root_works(linked):
    _, read = linked
    assert read("alias/b.md") == "fine"


def test_file_symlinks(linked):
    root, read = linked
    try:
        os.symlink(root.parent / "outside" / "c.md", root / "file.md")
        os.symlink(root / "open" / "data.txt", root / "text.md")
    except OSError:
        pytest.skip("this account may not create file symlinks")
    assert read("file.md") == read("text.md") == "Note not found"


@windows
def test_hidden_attribute(linked):
    root, read = linked
    subprocess.run(["attrib", "+h", str(root / "open")], check=True)
    assert read("open/b.md") == "Note not found"


@windows
def test_short_name_of_a_hidden_folder(linked):
    _, read = linked
    for short in ("SECRET~1", "SE1234~1"):
        assert read(f"{short}/a.md") == "Note not found"


def test_root_must_be_a_folder(tmp_path):
    with pytest.raises(OSError):
        read_note_tool(tmp_path / "missing", 10)
    (tmp_path / "f.md").write_text("x", encoding="utf-8")
    with pytest.raises(OSError):
        read_note_tool(tmp_path / "f.md", 10)
