import sys
from pathlib import Path

import pytest

from helpers import GatewayTarget
from mcp_gateway import audit
from mcp_server.notes import read_note_tool
from mcp_server.server import Server
from search_tool import search_tool


@pytest.fixture(autouse=True, scope="session")
def no_fsync():
    """Forcing records to disk changes nothing a test can see and costs about 20 ms each time."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(audit.os, "fsync", lambda fd: None)
        yield


@pytest.fixture(scope="session")
def notes_root(tmp_path_factory):
    base = tmp_path_factory.mktemp("base")
    root = base / "notes"
    for name, text in {
        "plan.md": "synthetic plan",
        "projects/idea.md": "synthetic idea",
        "Ünlü note.MD": "unicode name",
        ".hidden.md": "HIDDEN",
        ".hidden/config.md": "HIDDEN",
        "secret.txt": "NOT A NOTE",
    }.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (base / "outside").mkdir()
    (base / "outside" / "private.md").write_text("OUTSIDE", encoding="utf-8")
    return root


@pytest.fixture(scope="session")
def gateway_target(notes_root):
    """The same server behind the gateway, as a real process."""
    script = Path(__file__).with_name("demo_server.py")
    target = GatewayTarget({"demo": [sys.executable, str(script), str(notes_root)]})
    yield target
    target.close()


@pytest.fixture(params=["direct", "gateway"])
def server(request):
    """Tests that use this run twice and must see the same results."""
    name = "direct_server" if request.param == "direct" else "gateway_target"
    return request.getfixturevalue(name)


@pytest.fixture
def direct_server(notes_root):
    return Server([read_note_tool(notes_root, 1000), search_tool()], max_calls_per_minute=10**9)
