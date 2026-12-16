"""Isolated stdlib-only regex matching worker for Hermes Regex Guard.

Invoked via ``python -I -B _regex_worker.py`` by ``analyzer._run_regex_worker``
with a minimal scrubbed environment. Reads a single JSON payload from stdin,
runs Python ``re`` matching over the bounded samples with a cooperative soft
deadline check, writes structured JSON to stdout, and exits. The parent process
enforces the hard wall-clock deadline by terminating this worker on expiry.

Zero network access, zero file I/O, zero third-party dependencies.
"""

from __future__ import annotations

import json
import re
import sys
import time
from typing import Any

_ALLOWED_FLAG_MASK = re.IGNORECASE | re.MULTILINE | re.DOTALL | re.VERBOSE | re.ASCII
_VALID_MODES = frozenset({"search", "match", "fullmatch", "findall"})


def _write_json(payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()


def _match_to_dict(match: re.Match[str]) -> dict[str, Any]:
    return {
        "span": [match.start(), match.end()],
        "match": match.group(0),
        "groups": [g if g is not None else None for g in match.groups()],
        "named_groups": {
            k: (v if v is not None else None)
            for k, v in match.groupdict().items()
        },
    }


def _fail(code: str, message: str) -> int:
    _write_json({"ok": False, "error": {"code": code, "message": message}})
    return 0


def main() -> int:
    start = time.monotonic()

    try:
        raw_bytes = sys.stdin.buffer.read()
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as err:
        return _fail("REGEX_WORKER_ERROR", f"Invalid worker request JSON: {err}")

    if not isinstance(payload, dict):
        return _fail("REGEX_WORKER_ERROR", "Worker request payload must be a JSON object.")

    pattern = payload.get("pattern")
    flag_mask = payload.get("flag_mask", 0)
    mode = payload.get("mode", "search")
    samples = payload.get("samples", [])
    max_matches = payload.get("max_matches", 50)
    deadline_ms = payload.get("deadline_ms", 1000)

    if not isinstance(pattern, str):
        return _fail("REGEX_WORKER_ERROR", "Worker parameter 'pattern' must be a string.")
    if isinstance(flag_mask, bool) or not isinstance(flag_mask, int):
        return _fail("REGEX_WORKER_ERROR", "Worker parameter 'flag_mask' must be an integer.")
    if not isinstance(mode, str) or mode not in _VALID_MODES:
        return _fail("REGEX_WORKER_ERROR", f"Unsupported worker mode: {mode!r}.")
    if not isinstance(samples, list) or not all(isinstance(item, str) for item in samples):
        return _fail("REGEX_WORKER_ERROR", "Worker parameter 'samples' must be a list of strings.")
    if isinstance(max_matches, bool) or not isinstance(max_matches, int) or max_matches < 1:
        return _fail("REGEX_WORKER_ERROR", "Worker parameter 'max_matches' must be a positive integer.")
    if isinstance(deadline_ms, bool) or not isinstance(deadline_ms, int) or deadline_ms < 1:
        return _fail("REGEX_WORKER_ERROR", "Worker parameter 'deadline_ms' must be a positive integer.")

    safe_flags = flag_mask & _ALLOWED_FLAG_MASK
    soft_deadline = start + (deadline_ms / 1000.0)

    try:
        compiled = re.compile(pattern, safe_flags)
    except (re.error, OverflowError, RecursionError, ValueError) as err:
        return _fail("INVALID_REGEX", f"Invalid Python regex: {err}")

    sample_matches: list[list[dict[str, Any]]] = []

    for sample_text in samples:
        if time.monotonic() >= soft_deadline:
            _write_json({"ok": False, "timed_out": True})
            return 0

        matches_payload: list[dict[str, Any]] = []
        if mode == "findall":
            for match in compiled.finditer(sample_text):
                if time.monotonic() >= soft_deadline:
                    _write_json({"ok": False, "timed_out": True})
                    return 0
                matches_payload.append(_match_to_dict(match))
                if len(matches_payload) >= max_matches:
                    break
                if time.monotonic() >= soft_deadline:
                    _write_json({"ok": False, "timed_out": True})
                    return 0
        else:
            runner = getattr(compiled, mode)
            match = runner(sample_text)
            if time.monotonic() >= soft_deadline:
                _write_json({"ok": False, "timed_out": True})
                return 0
            if match is not None:
                matches_payload.append(_match_to_dict(match))

        sample_matches.append(matches_payload)

    _write_json({"ok": True, "sample_matches": sample_matches})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
