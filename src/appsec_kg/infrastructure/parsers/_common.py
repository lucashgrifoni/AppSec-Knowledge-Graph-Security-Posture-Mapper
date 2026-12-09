"""Shared helpers for parsers."""

from __future__ import annotations

import functools
import hashlib
import json
import re
import reprlib
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import yaml
from pydantic import ValidationError as PydanticValidationError
from yaml.composer import ComposerError

from appsec_kg.domain.entities import Provenance
from appsec_kg.errors import (
    AppSecKgError,
    ParseError,  # re-exported for legacy import paths
)

__all__ = [
    "MAX_INPUT_BYTES",
    "ParseError",
    "compute_finding_fingerprint",
    "input_errors_as_parse_error",
    "load_json",
    "load_yaml",
    "make_provenance",
    "parse_bool",
    "parse_datetime",
    "parse_optional_datetime",
    "parser_entrypoint",
    "read_input_text",
    "reject_unpaired_surrogates",
    "safe_load_yaml",
    "short_repr",
]

MAX_INPUT_BYTES = 64 * 1024 * 1024
"""Largest input file appsec-kg reads: 64 MiB.

Every input (workspace YAML, SARIF, SBOMs, scanner output, EPSS/KEV/OpenCRE feeds,
``graph.json``, gate policies) is read whole into memory, and nothing else bounded it.
A larger file is refused with a ParseError instead of being read. Fixed on purpose:
there is no flag or config key to raise it.
"""

# What a parser raises when a file has the wrong shape: a list where a mapping was
# expected (AttributeError / TypeError), a value that does not convert or validate
# (ValueError, which covers pydantic's ValidationError, JSONDecodeError and
# UnicodeDecodeError), a missing key or index (LookupError), a number out of float range
# (ArithmeticError), or nesting deeper than the interpreter recurses (RecursionError).
_INPUT_ERRORS: tuple[type[Exception], ...] = (
    TypeError,
    ValueError,
    AttributeError,
    LookupError,
    ArithmeticError,
    RecursionError,
)
_MAX_DETAIL_CHARS = 300
_READ_CHUNK_BYTES = 1024 * 1024

_repr = reprlib.Repr(maxlevel=3, maxdict=4, maxlist=4, maxtuple=4, maxstring=60, maxother=60)


def short_repr(value: object) -> str:
    """``repr(value)`` cut to a bounded size, for echoing input values in error messages.

    An error message used to embed the full repr of the offending value, so one oversized
    value (or a YAML alias expanded into billions of items) produced a message of hundreds
    of megabytes and minutes of CPU just to build it.
    """
    return _repr.repr(value)


def _describe_input_error(exc: BaseException) -> str:
    if isinstance(exc, PydanticValidationError):
        parts = []
        for error in exc.errors()[:3]:
            location = ".".join(str(part) for part in error["loc"])
            part = f"{location}: {error['msg']}" if location else error["msg"]
            if error["type"] != "missing":
                part += f" (got {short_repr(error['input'])})"
            parts.append(part)
        if exc.error_count() > 3:
            parts.append(f"and {exc.error_count() - 3} more")
        return f"invalid {exc.title}: " + "; ".join(parts)
    if isinstance(exc, UnicodeDecodeError):
        return f"not valid UTF-8 (invalid byte at offset {exc.start})"
    detail = str(exc)
    if len(detail) > _MAX_DETAIL_CHARS:
        detail = detail[:_MAX_DETAIL_CHARS] + "..."
    return f"{type(exc).__name__}: {detail}"


@contextmanager
def input_errors_as_parse_error(source: object, where: str | None = None) -> Iterator[None]:
    """Turn an exception caused by malformed input inside the block into a ParseError.

    The one place where parser crashes on a wrongly shaped file become the PARSE_ERROR
    contract (exit 2, never a traceback), with a message naming the file (``source``) and,
    when the caller knows it, the entry (``where``: ``applications[3]``, ``nodes[12]``).
    Errors that are already an AppSecKgError pass through unchanged.
    """
    prefix = ": ".join(str(part) for part in (source, where) if part is not None)
    try:
        yield
    except AppSecKgError:
        raise
    except KeyError as exc:
        if where is None:
            raise ParseError(f"{prefix}: {_describe_input_error(exc)}") from exc
        # `entry["id"]` on an entry that lacks it: the message parsers have always given.
        raise ParseError(f"{prefix} missing required field {short_repr(exc.args[0])}") from exc
    except _INPUT_ERRORS as exc:
        raise ParseError(f"{prefix}: {_describe_input_error(exc)}") from exc


def parser_entrypoint[F: Callable[..., Any]](func: F) -> F:
    """Run a parser under :func:`input_errors_as_parse_error` for the file it reads.

    Every public parser takes the input path as its first argument, so whatever a file
    contains, calling a parser raises nothing but an AppSecKgError.
    """

    @functools.wraps(func)
    def wrapper(path: Path, *args: Any, **kwargs: Any) -> Any:
        with input_errors_as_parse_error(path):
            return func(path, *args, **kwargs)

    return cast(F, wrapper)


def read_input_text(path: Path) -> str:
    """Read an input file as UTF-8 text, refusing one larger than :data:`MAX_INPUT_BYTES`.

    Reads in 1 MiB chunks and stops as soon as the limit is crossed. A single
    ``read(MAX_INPUT_BYTES + 1)`` would allocate the whole 64 MiB buffer on every call.
    """
    data = bytearray()
    with path.open("rb") as stream:
        while chunk := stream.read(_READ_CHUNK_BYTES):
            data += chunk
            if len(data) > MAX_INPUT_BYTES:
                raise ParseError(
                    f"{path}: file exceeds the {MAX_INPUT_BYTES}-byte input size limit",
                    hint="appsec-kg refuses input files larger than 64 MiB.",
                )
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParseError(
            f"{path}: {_describe_input_error(exc)}",
            hint="Save the file as UTF-8. Windows PowerShell 5.1 writes UTF-16 with `>`.",
        ) from exc


# A JSON `\ud800` or YAML `\ud800` / `\U0000D800` escape: the only way a surrogate gets into
# a document, since the text itself is valid UTF-8. Also matches escaped valid pairs and an
# escaped backslash before `ud800`, which the check below then accepts.
_SURROGATE_ESCAPE = re.compile(r"\\(?:u|U0000)[dD][89a-fA-F]")


def reject_unpaired_surrogates(path: object, text: str, document: Any) -> None:
    """Refuse a document holding a string with an unpaired UTF-16 surrogate.

    An escape in ``\\ud800``-``\\udfff`` that is not half of a valid pair decodes to a str
    Python holds but cannot encode as UTF-8. Every check passed it (``validate`` exited
    0), then ``ingest`` crashed writing ``graph.json``. PyYAML never joins an escaped pair,
    so in YAML any surrogate escape is refused.
    """
    if not _SURROGATE_ESCAPE.search(text):
        return
    pending = [document]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                raise ParseError(
                    f"{path}: not valid Unicode: {short_repr(item)} holds an unpaired "
                    "UTF-16 surrogate (an escape in \\ud800-\\udfff)",
                    hint=(
                        "Write the character itself. In JSON a surrogate escape must be half "
                        "of a valid pair; in YAML write \\U0001F600, not \\ud83d\\ude00."
                    ),
                ) from None
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list | tuple | set):
            pending.extend(item)


def load_json(path: Path) -> Any:
    """Read an input file with :func:`read_input_text` and decode it as JSON.

    Raises ``json.JSONDecodeError`` for invalid JSON, as ``json.loads`` does, and a
    ParseError for an unpaired surrogate (:func:`reject_unpaired_surrogates`).
    """
    text = read_input_text(path)
    document = json.loads(text)
    reject_unpaired_surrogates(path, text, document)
    return document


class _NoAliasSafeLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` that refuses aliases (``*name``).

    An alias reuses an anchored node, so a few hundred bytes of nested aliases describe
    billions of values ("billion laughs"). Loading them is cheap, but anything that walks
    or prints the result (pydantic validation, an error message) runs for minutes. No
    workspace file or gate policy needs them.
    """

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise ComposerError(
                None,
                None,
                f"found alias *{event.anchor[:40]}: YAML aliases are not supported",
                event.start_mark,
            )
        return super().compose_node(parent, index)


def safe_load_yaml(text: str) -> Any:
    """``yaml.safe_load`` without aliases; raises ``yaml.YAMLError`` on invalid YAML.

    The loader subclasses ``SafeLoader``, so it keeps ``SafeConstructor``: plain data
    only, no ``!!python/*`` tags. This is what ``yaml.safe_load`` does internally.
    """
    loader = _NoAliasSafeLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def parse_bool(entry: Mapping[str, Any], key: str, default: bool, path: Path, where: str) -> bool:
    """Read a boolean field, accepting only a native YAML ``true`` / ``false``.

    ``bool("false")`` is ``True``, so a quoted ``"false"`` used to switch the flag on.
    An absent key takes ``default``; any value that is not a boolean is a ParseError.
    """
    if key not in entry:
        return default
    value = entry[key]
    if isinstance(value, bool):
        return value
    raise ParseError(
        f"{path}: {where}.{key} must be true or false (unquoted), got {short_repr(value)}"
    )


_FINGERPRINT_PRIORITY_KEYS = ("primaryLocationLineHash", "contextRegionHash")


def compute_finding_fingerprint(
    *,
    tool: str,
    rule_id: str | None,
    location: str | None,
    sarif_partial_fingerprints: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
) -> str:
    """Compute a stable, deterministic fingerprint for a security finding.

    Strategy (ordered):

    1. If ``sarif_partial_fingerprints`` carries a vendor-provided value under
       ``primaryLocationLineHash`` or ``contextRegionHash`` (per SARIF 2.1.0
       section 3.27), reuse it directly — it already captures code-shape
       changes more accurately than coordinates do.
    2. Otherwise, hash a canonical pipe-delimited string built from
       ``tool``, ``rule_id``, ``location`` and any extra deterministic keys.

    Returns a SHA-256 hex digest truncated to 16 characters.
    """

    if sarif_partial_fingerprints:
        for key in _FINGERPRINT_PRIORITY_KEYS:
            value = sarif_partial_fingerprints.get(key)
            if value:
                return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
        # Fall back to the first key in stable lexical order if no priority match.
        for key in sorted(sarif_partial_fingerprints):
            value = sarif_partial_fingerprints[key]
            if value:
                return hashlib.sha256(f"{key}={value}".encode()).hexdigest()[:16]

    extra_parts = [f"{k}={v}" for k, v in sorted(extra.items())] if extra else []
    canonical = "|".join([tool, rule_id or "", location or "", *extra_parts])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def load_yaml(path: Path) -> dict[str, Any]:
    """Load a YAML document, returning an empty dict if the file is absent."""
    if not path.is_file():
        return {}
    text = read_input_text(path)
    try:
        data = safe_load_yaml(text) or {}
    except yaml.YAMLError as exc:
        raise ParseError(f"{path}: invalid YAML: {exc}") from exc
    reject_unpaired_surrogates(path, text, data)
    if not isinstance(data, dict):
        raise ParseError(f"{path}: root document must be a mapping, got {type(data).__name__}")
    return data


def parse_datetime(value: Any, field_name: str, path: Path) -> datetime:
    """Parse ISO-8601 timestamps; require timezone-aware values."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if not isinstance(value, str) or not value:
        raise ParseError(f"{path}: field {field_name!r} must be an ISO-8601 string")
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ParseError(
            f"{path}: field {field_name!r} is not ISO-8601: {short_repr(value)}"
        ) from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_optional_datetime(value: Any, field_name: str, path: Path) -> datetime | None:
    if value is None:
        return None
    return parse_datetime(value, field_name, path)


def make_provenance(
    source: str,
    parser: str,
    source_path: str | None,
    ingested_at: datetime,
) -> Provenance:
    return Provenance(
        source=source,
        source_path=source_path,
        ingested_at=ingested_at,
        parser=parser,
    )
