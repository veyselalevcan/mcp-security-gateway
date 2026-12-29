"""The audit log: one JSON line per event, each line tied to the one before it.

Byte form. A record is one JSON object written with no spaces and with ASCII only (every
other character is escaped), followed by "\n". "prev" is the SHA-256, in hex, of the bytes
of the line before it, without the "\n". The first line has 64 zeros.

The head file is a second copy of the end of the chain: the sequence number and hash of the
last line, with an HMAC under the audit key. It is written after the line, and nothing more is
written if that fails, so the log is never more than one line ahead of its head.

Every record is handed to the operating system before anything goes on, so it survives the end
of the gateway process. Only the start, stop and approve records are also forced to the disk: doing that
for each call costs far more than the call. A power cut or a crash of the system can therefore
lose the last records, and can leave a log that fails its check.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
import secrets
import sys
from collections.abc import Awaitable
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

log = logging.getLogger("mcp_gateway")

FIRST_PREV = "0" * 64
MAX_RECORD_BYTES = 4096  # newline included; the longest record we write is under half of it
KEY_BYTES = 32
OUTCOMES = frozenset({"ok", "tool_error", "protocol_error", "server_failure", "input_required",
                      "cancelled", "timed_out", "gateway_error", "definition_changed",
                      "labels_changed", "approval_expired"})
CONTROLS = ("flow", "pii", "pins", "policy")
PII_TYPES = ("card", "email", "iban", "phone")
LABELS = ("private_seen", "untrusted_seen")
ANSWERS = ("yes", "no", "cancel", "unclear")
WAYS = ("client", "terminal")
QUESTION = re.compile(r"[0-9a-f]{32}")
SCOPE_MODES = ("deny_only", "settle_fixed", "settle_all")
HASH = re.compile(r"[0-9a-f]{64}")
TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")


class AuditError(Exception):
    """The log cannot be used or written. The text is ours and holds no path or value."""


@dataclass(frozen=True)
class Paths:
    log: Path
    head: Path
    key: Path
    pins: Path | None = None

    @classmethod
    def resolve(cls, folder: Path, log: str, head: str, key: str, pins: str | None = None) -> Paths:
        """Relative paths are relative to ``folder``, the folder of the config file."""
        paths = cls(*((folder / name).resolve() for name in (log, head, key)))
        for name, path in (("head", paths.head), ("key", paths.key)):
            if path.is_relative_to(paths.log.parent):
                raise AuditError(f"audit.{name} must be outside the folder of audit.log")
        if paths.head == paths.key:
            raise AuditError("audit.head and audit.key must be two files")
        if pins is None:
            return paths
        path = (folder / pins).resolve()
        if path.is_relative_to(paths.log.parent) or path in (paths.head, paths.key):
            raise AuditError("pins must be a file of its own, outside the folder of audit.log")
        return replace(paths, pins=path)


def encode(record: dict[str, Any]) -> bytes:
    """The one byte form of a record, without the newline."""
    return json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def _head(key: bytes, seq: int, digest: str) -> bytes:
    mac = hmac.digest(key, f"head\0{seq}\0{digest}".encode(), "sha256").hex()
    return encode({"seq": seq, "hash": digest, "mac": mac})


# checking


@dataclass(frozen=True)
class Report:
    records: int = 0
    last_hash: str = FIRST_PREV
    problem: str | None = None  # the first thing that is wrong
    uncovered: bool = False  # the last line is newer than the head
    restarts: tuple[int, ...] = ()  # lines that were not covered when a gateway started again
    switched_off: tuple[tuple[int, str], ...] = ()  # start lines, and the controls that were off
    any_item: tuple[int, ...] = ()  # start lines of runs in which a scope could allow any item
    last_pins: str | None = None  # hash of the pin file after the last approval


def _wrong_field(record: dict[str, Any]) -> str | None:
    """What is wrong with the fields of one record. Fields we do not know are allowed."""
    def text(name: str, pattern: re.Pattern[str] | None = None) -> bool:
        value = record.get(name)
        return isinstance(value, str) and (pattern is None or bool(pattern.fullmatch(value)))

    def labels(name: str) -> bool:
        value = record.get(name)
        return isinstance(value, list) and all(label in LABELS for label in value)

    def counts(name: str) -> bool:
        value = record.get(name)
        return (isinstance(value, dict) and bool(value)
                and all(kind in PII_TYPES and type(n) is int and n > 0 for kind, n in value.items()))

    event = record.get("event")
    for name in ("restored", "masked"):  # numbers of personal values by type, never a value
        if name in record and not counts(name):
            return name
    if not text("time", TIME):
        return "time"
    for name in ("pin", "rule", "server", "tool", "args", "name"):
        if name in record and not text(name, HASH if name in ("pin", "args") else None):
            return name
    if "scope_entry" in record and not (type(record["scope_entry"]) is int and record["scope_entry"] > 0):
        return "scope_entry"
    if "settled" in record:  # the controls that would have asked
        settled = record["settled"]
        if (not isinstance(settled, list) or settled not in (["policy"], ["flow"], ["policy", "flow"])
                or record.get("decision") != "forward" or "scope_entry" not in record):
            return "settled"
    if "question" in record and not text("question", QUESTION):
        return "question"
    if event == "start":
        off = record.get("switched_off", [])
        if not isinstance(off, list) or not all(name in CONTROLS for name in off):
            return "switched_off"
        if record.get("any_item", True) is not True:
            return "any_item"
        if ("scope" in record or "scope_mode" in record) and not (
                text("scope", HASH) and record.get("scope_mode") in SCOPE_MODES):
            return "scope"
        if "request" in record and not (text("request", HASH) and "scope" in record):  # the request check
            return "request"
        return None if type(record.get("unconfirmed", 0)) is int else "unconfirmed"
    if event == "stop":
        return None
    if event in ("approve", "definition"):
        for name in ("server", "tool", "pin"):
            if name not in record:
                return name
        if event == "approve":
            return None if text("pins", HASH) else "pins"
        return None if record.get("state") in ("new", "changed") else "state"
    if event == "call":
        if record.get("decision") == "forward":
            wrong = [name for name in ("server", "tool", "args") if name not in record]
            return wrong[0] if wrong else None
        if record.get("decision") == "refuse":
            return None if text("reason") else "reason"
        if record.get("decision") == "ask":
            wrong = [name for name in ("server", "tool", "args", "pin", "question") if name not in record]
            if not labels("labels"):
                wrong.append("labels")
            return wrong[0] if wrong else None if record.get("through") in WAYS else "through"
        return "decision"
    if event == "answer":
        if "question" not in record:
            return "question"
        if record.get("answer") not in ANSWERS:
            return "answer"
        return None if record.get("through") in WAYS else "through"
    if event == "expire":
        return None if "question" in record else "question"
    if event == "label":
        call = record.get("call")
        if type(call) is not int or not 0 < call < record["seq"]:
            return "call"
        return None if labels("added") and record["added"] else "added"
    if event == "outcome":
        call = record.get("call")
        if type(call) is not int or not 0 < call < record["seq"]:
            return "call"
        return None if text("outcome") and record["outcome"] in OUTCOMES else "outcome"
    return "event"


def _read_head(path: Path, key: bytes) -> tuple[int, str] | str | None:
    """The sequence number and hash, None if there is no file, or what is wrong with it."""
    try:
        with open(path, "rb") as file:
            data = file.read(MAX_RECORD_BYTES)
    except FileNotFoundError:
        return None
    if not data:  # created, and nothing written to it yet
        return 0, FIRST_PREV
    try:
        head = json.loads(data)
        seq, digest = head["seq"], head["hash"]
        valid = (type(seq) is int and seq > 0 and HASH.fullmatch(digest)
                 and hmac.compare_digest(data, _head(key, seq, digest)))
    except (ValueError, TypeError, KeyError, RecursionError):
        valid = False
    if valid:
        return seq, digest
    return ("the head file is damaged or was not made with this key (a crash while it was "
            "written and tampering look the same)")


def check(paths: Paths, key: bytes) -> Report:
    """Read the log once, line by line. Raises OSError."""
    head = _read_head(paths.head, key)
    head_seq, head_hash = head if isinstance(head, tuple) else (0, FIRST_PREV)
    records, last, restarts, off, any_item, pins = 0, FIRST_PREV, [], [], [], None

    def bad(problem: str) -> Report:
        return Report(records, last, problem)

    try:
        file = open(paths.log, "rb")
    except FileNotFoundError:
        if head is None:
            return bad("there is no log and no head")
        return bad("the log is missing, but there is a head")
    with file:
        while line := file.readline(MAX_RECORD_BYTES):
            number = records + 1
            if not line.endswith(b"\n"):
                if len(line) == MAX_RECORD_BYTES:
                    return bad(f"line {number}: longer than any record")
                return bad(f"line {number}: incomplete, it has no end (a write that was cut short, "
                           "or the file was cut)")
            line = line[:-1]
            try:
                record = json.loads(line)
                if not isinstance(record, dict) or encode(record) != line:
                    return bad(f"line {number}: not in the form the gateway writes")
            except (ValueError, RecursionError):
                return bad(f"line {number}: not a JSON record")
            if type(record.get("seq")) is not int or record["seq"] != number:
                return bad(f"line {number}: wrong sequence number, lines were removed, added or moved")
            if record.get("prev") != last:
                return bad(f"line {number}: does not follow line {number - 1}, one of the two was changed")
            if wrong := _wrong_field(record):
                return bad(f"line {number}: bad field '{wrong}'")
            digest = sha256(line).hexdigest()
            if number == head_seq and digest != head_hash:
                return bad(f"line {number}: differs from the head, the line or the whole log was replaced")
            if record["event"] == "start" and "unconfirmed" in record:
                restarts.append(record["unconfirmed"])
            if record["event"] == "start" and record.get("switched_off"):
                off.append((number, ", ".join(record["switched_off"])))
            if record["event"] == "start" and "any_item" in record:
                any_item.append(number)
            if record["event"] == "approve":
                pins = record["pins"]
            records, last = number, digest
    if isinstance(head, str):
        return bad(head)
    if head is None:
        return bad("the head file is missing")
    if head_seq > records:
        return bad(f"line {records + 1}: missing. The log ends at line {records}, the head is at line "
                   f"{head_seq}: the end was cut off or the log was replaced")
    if records - head_seq > 1:
        return bad(f"line {head_seq + 2}: the head stops at line {head_seq}. The gateway leaves at most "
                   "one line after its head: lines were added or the head was rolled back")
    if not records:
        return bad("the log is empty")
    return Report(records, last, None, records > head_seq, tuple(restarts), tuple(off), tuple(any_item), pins)


def keyed(key: bytes, label: str, data: bytes) -> str:
    """A keyed hash. The label keeps the uses of the key apart."""
    return hmac.digest(key, label.encode() + b"\0" + data, "sha256").hex()


def read_key(path: Path) -> bytes:
    with open(path, "rb") as file:
        key = file.read(KEY_BYTES + 1)
    if len(key) != KEY_BYTES:
        raise AuditError("the audit key file does not hold a key")
    return key


# writing


def _lock(path: Path) -> int:
    """Lock ``<path>.lock``, not the file itself, so that the file can still be read."""
    fd = os.open(f"{path}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if sys.platform == "win32":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise AuditError("the audit log is in use by another gateway or verifier") from None
    return fd


@contextmanager
def locked(paths: Paths):
    """Only one process at a time uses a log, a head or a pin file."""
    fds = []
    try:
        for path in filter(None, (paths.log, paths.head, paths.pins)):
            fds.append(_lock(path))
        yield
    finally:
        for fd in fds:
            os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if not written:
            raise OSError("nothing was written")
        view = view[written:]


class AuditLog:
    """Appends records from one thread, so the event loop never waits for the disk itself.

    ``submit`` is called from one thread only. After a write has failed nothing more is
    written: the file may end in half a line.
    """

    def __init__(self, paths: Paths, **about: Any):
        """Check the log and continue it, or start a new one. Raises AuditError.

        ``about`` is what the start record says about this run.
        """
        self.paths = paths
        self.run_id = secrets.token_hex(8)  # one start of the gateway is one run
        self._files: list[int] = []
        self._thread: ThreadPoolExecutor | None = None
        self._broken = False
        try:
            for path in filter(None, (paths.log, paths.head, paths.key, paths.pins)):
                path.parent.mkdir(parents=True, exist_ok=True)
            self._lock = locked(paths)
            self._lock.__enter__()
        except OSError as error:
            raise AuditError(f"cannot open the audit files: {error.strerror}") from None
        try:
            self._open(paths, about)
        except OSError as error:
            self._release()
            raise AuditError(f"cannot open the audit files: {error.strerror}") from None
        except AuditError:
            self._release()
            raise

    def _open(self, paths: Paths, about: dict[str, Any]) -> None:
        log_exists, head_exists = paths.log.exists(), paths.head.exists()
        if not paths.key.exists():
            if log_exists or head_exists:
                raise AuditError("the audit key is missing, the log cannot be continued")
            fd = os.open(paths.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            try:
                _write_all(fd, secrets.token_bytes(KEY_BYTES))
                os.fsync(fd)
            finally:
                os.close(fd)
            report = Report()
            self._key = read_key(paths.key)
        else:
            self._key = read_key(paths.key)
            report = check(paths, self._key)
        if report.problem:
            raise AuditError(f"the audit log failed its check and was left as it is. {report.problem}. "
                             "See 'python -m mcp_gateway verify'. To start a new log, move the log, "
                             "the head and the key away together; the tools must then be approved again")
        self._seq, self._prev = report.records, report.last_hash
        self.last_pins = report.last_pins
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0)
        self._files.append(os.open(paths.log, flags | os.O_APPEND, 0o600))
        self._files.append(os.open(paths.head, flags, 0o600))  # overwritten in place, never shorter
        self._thread = ThreadPoolExecutor(1, "audit")
        extra = {"unconfirmed": report.records} if report.uncovered else {}
        if report.uncovered:
            log.warning("audit log: line %d is newer than the head (a crash, or an added line)",
                        report.records)
        self.submit("start", id=self.run_id, **about, **extra)[1].result()

    def digest(self, value: Any) -> str:
        """A keyed hash, so that a short argument cannot be found by trying values."""
        data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        return self.mac("args", data)

    def mac(self, label: str, data: bytes) -> str:
        return keyed(self._key, label, data)

    def submit(self, event: str, **fields: Any) -> tuple[int, Future[None]]:
        """Queue one record. Returns its sequence number; the future ends when it is written."""
        if self._thread is None:
            raise AuditError("the audit log is closed")
        self._seq += 1
        return self._seq, self._thread.submit(self._append, self._seq, event, fields)

    def write(self, event: str, **fields: Any) -> tuple[int, Awaitable[None]]:
        """``submit`` for the event loop. A cancelled wait does not cancel the write."""
        seq, written = self.submit(event, **fields)
        return seq, asyncio.shield(asyncio.wrap_future(written))

    def _append(self, seq: int, event: str, fields: dict[str, Any]) -> None:
        if self._broken:
            raise AuditError("the audit log cannot be written")
        try:
            now = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            line = encode({"seq": seq, "time": now, "event": event, **fields, "prev": self._prev})
            if len(line) >= MAX_RECORD_BYTES:
                raise ValueError("record too long")
            record_file, head_file = self._files
            _write_all(record_file, line + b"\n")
            sync = event in ("start", "stop", "approve")
            if sync:
                os.fsync(record_file)
            self._prev = sha256(line).hexdigest()
            os.lseek(head_file, 0, os.SEEK_SET)
            _write_all(head_file, _head(self._key, seq, self._prev))
            if sync:
                os.fsync(head_file)
        except Exception as error:
            self._broken = True
            log.error("audit log: write failed (%s); calls are refused until a restart",
                      type(error).__name__)
            raise AuditError("the audit log cannot be written") from None

    def close(self) -> None:
        """Write the stop record and let go of the files."""
        if self._thread is None:
            return
        try:
            self.submit("stop")[1].result()
        except AuditError:
            pass  # said already
        self._release()

    def _release(self) -> None:
        if self._thread:
            self._thread.shutdown()
            self._thread = None
        for fd in self._files:
            os.close(fd)
        self._files = []
        self._lock.__exit__(None, None, None)


def verify(paths: Paths) -> int:
    """Check a log and say the result. 0 intact, 1 problem, 2 not checked, 3 last line uncovered."""
    try:
        if not paths.key.exists():
            raise AuditError("the audit key is missing")
        with locked(paths):
            report = check(paths, read_key(paths.key))
    except (OSError, AuditError) as error:
        print(f"NOT CHECKED: {error.strerror if isinstance(error, OSError) else error}")
        return 2
    if report.problem:
        print(f"PROBLEM: {report.problem}")
        return 1
    for line in report.restarts:
        print(f"note: line {line} was not covered by the head when a gateway started again")
    for line, names in report.switched_off:
        print(f"note: the run that starts at line {line} had these controls switched off: {names}")
    for line in report.any_item:
        print(f"note: in the run that starts at line {line} a scope entry could allow any item")
    if report.uncovered:
        print(f"UNCONFIRMED: {report.records} records. The chain is intact, but line {report.records} is "
              "newer than the head. A crash between the two writes does this, and so does one added "
              "line; the two cannot be told apart")
        return 3
    print(f"OK: {report.records} records, the chain and the head agree")
    return 0
