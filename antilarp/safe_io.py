"""safe_io.py — confined I/O primitives.

Path-scoping to a supplied root, atomic writes, and two kinds of read: best-effort
(``safe_read_text``, ``iter_jsonl_dicts``: never raise, for corpora and display) and
authoritative (``read_jsonl_strict``: raises unless every record was read, for any
decision that depends on the ledger). The low layer that keeps the ledger restart-safe: a half-written
file or a stray symlink path can't corrupt the log the firewall exists to protect.

stdlib-only, zero-dependency, zero-network. Vendored intact so the standalone repo
has no external coupling — the caller supplies the confinement `root` explicitly
(no fixed directory layout is assumed).
"""
from __future__ import annotations

import json
import math
import os
import stat
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

Pathish = str | os.PathLike[str]

MAX_BYTES = 5_000_000


class LedgerReadError(ValueError):
    """An authoritative read could not account for every record in the file."""


def resolve_in_root(path: Pathish, root: Pathish) -> Path | None:
    """Resolve ``path`` only if it remains inside ``root``.

    Relative paths are interpreted under ``root``. Absolute paths are accepted
    only when their resolved target is inside ``root``. Any ``..`` component,
    symlink escape, symlink loop, or filesystem resolution error returns ``None``.
    This is the generic anti-symlink-escape guard the writer leans on.
    """
    raw_path = Path(path)
    if ".." in raw_path.parts:
        return None

    try:
        safe_root = Path(root).resolve()
        candidate = raw_path if raw_path.is_absolute() else safe_root / raw_path
        resolved = candidate.resolve()
    except (OSError, RuntimeError):
        return None

    try:
        resolved.relative_to(safe_root)
    except ValueError:
        return None
    return resolved


def _read_bounded(path: Pathish, root: Pathish, max_bytes: int) -> bytes:
    """Confined, bounded read. Raises FileNotFoundError if the file is missing and
    LedgerReadError if it exists but cannot be read in full."""
    resolved = resolve_in_root(path, root)
    if resolved is None:
        raise LedgerReadError(f"{path}: path escapes root or cannot be resolved")
    try:
        st = resolved.stat()
        if not stat.S_ISREG(st.st_mode):
            raise LedgerReadError(f"{path}: not a regular file")
        if st.st_size > max_bytes:
            raise LedgerReadError(f"{path}: larger than the {max_bytes}-byte limit")
        with resolved.open("rb") as fh:
            data = fh.read(max_bytes + 1)
    except FileNotFoundError:
        raise
    except OSError as e:
        raise LedgerReadError(f"{path}: unreadable ({e.strerror or type(e).__name__})") from e
    if len(data) > max_bytes:
        raise LedgerReadError(f"{path}: larger than the {max_bytes}-byte limit")
    return data


def safe_read_text(path: Pathish, root: Pathish, max_bytes: int = MAX_BYTES) -> str:
    """Confined, bounded text read that never raises.

    Returns an empty string for any confinement violation, unsafe target, oversized
    file, invalid byte limit, or ``OSError``. Bytes are decoded as UTF-8 with
    replacement so a corrupt or mixed-encoding file cannot crash a read.
    """
    try:
        return _read_bounded(path, root, max_bytes).decode("utf-8", errors="replace")
    except (FileNotFoundError, LedgerReadError):
        return ""


def atomic_write(path: Pathish, text: str) -> None:
    """Atomically write text via a same-directory replace.

    The temporary file is created in the target directory, flushed, fsynced, and
    then installed with ``os.replace``. A power cut mid-write leaves the prior file
    intact. Callers remain responsible for choosing a confined path before writing.
    """
    target = Path(path)
    parent = target.parent
    tmp_name: str | None = None

    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            newline="",
            dir=parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_name = fh.name
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())

        os.replace(tmp_name, target)
        tmp_name = None

        try:
            dir_fd = os.open(parent, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _jsonl_lines(text: str) -> Iterator[tuple[int, str]]:
    """Non-blank (lineno, line) pairs. Splits on "\n" only: ``str.splitlines`` also breaks
    on U+0085, U+2028 and U+2029, which are legal inside a JSON string."""
    for lineno, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if line.strip():
            yield lineno, line


def iter_jsonl_dicts(path: Pathish, root: Pathish,
                     warn: bool = False) -> Iterator[dict[str, Any]]:
    """Best-effort: yield valid dict records from a confined JSONL file.

    Blank, malformed, non-dict, unsafe, unreadable, and oversized inputs are
    skipped. The iterator never raises for bad JSONL content, so its result can be
    incomplete; use ``read_jsonl_strict`` for any decision that depends on it.

    With ``warn=True``, a skipped line (``path:lineno``) or an existing file that cannot
    be read is reported to stderr instead of vanishing. warn never changes what is
    *yielded* (no new raises).
    """
    def skipped(msg: str) -> None:
        if warn:
            print(f"warning: {msg}", file=sys.stderr)

    try:
        text = _read_bounded(path, root, MAX_BYTES).decode("utf-8", errors="replace")
    except FileNotFoundError:
        return
    except LedgerReadError as e:
        skipped(str(e))
        return
    for lineno, line in _jsonl_lines(text):
        try:
            record = json.loads(line)
        except (ValueError, RecursionError) as e:
            skipped(f"{path}:{lineno}: skipped malformed JSON ({e})")
            continue
        if isinstance(record, dict):
            yield record
        else:
            skipped(f"{path}:{lineno}: skipped non-dict JSON record")


def _refuse_constant(name: str) -> None:
    raise ValueError(f"{name} is not valid JSON")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):    # 1e999 is legal JSON but overflows to infinity
        raise ValueError(f"number out of range: {text}")
    return value


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    record = dict(pairs)
    if len(record) != len(pairs):
        seen: set[str] = set()
        for key, _ in pairs:
            if key in seen:
                raise ValueError(f"duplicate key {key!r}")
            seen.add(key)
    return record


def loads_strict(text: str) -> Any:
    """``json.loads`` without its two silent repairs: it raises ValueError on NaN or an
    infinity, and on a repeated object key (where ``json.loads`` keeps only the last value)."""
    return json.loads(text, parse_constant=_refuse_constant, parse_float=_finite_float,
                      object_pairs_hook=_unique_keys)


def read_jsonl_strict(path: Pathish, root: Pathish,
                      missing_ok: bool = False) -> list[dict[str, Any]]:
    """Authoritative: every record in the file, or LedgerReadError.

    Refuses a missing (unless ``missing_ok``), unreadable, or oversized file, invalid
    UTF-8, malformed JSON (see ``loads_strict``), and non-dict records. Only an existing file that is empty or
    all whitespace reads as empty.
    """
    try:
        text = _read_bounded(path, root, MAX_BYTES).decode("utf-8")
    except FileNotFoundError:
        if missing_ok:
            return []
        raise LedgerReadError(f"{path}: file not found") from None
    except UnicodeDecodeError as e:
        raise LedgerReadError(f"{path}: not valid UTF-8 (byte {e.start})") from None
    records = []
    for lineno, line in _jsonl_lines(text):
        try:
            record = loads_strict(line)
        except (ValueError, RecursionError) as e:
            raise LedgerReadError(f"{path}:{lineno}: malformed JSON ({e})") from None
        if not isinstance(record, dict):
            raise LedgerReadError(f"{path}:{lineno}: record is not a JSON object")
        records.append(record)
    return records
