"""Structured logging for Vulnaware.

Every module should obtain its logger as::

    import logging
    log = logging.getLogger("vulnaware.<area>")

The root logger is configured once via :func:`configure` at process startup.
Two output formats are supported (chosen by ``settings.get("logging.format")``:

* ``"json"``  — one JSON object per line; machine-friendly; default for
  production and container stdout.  Fields: ``ts``, ``level``, ``logger``,
  ``msg``, plus any ``extra`` kwargs passed to the log call.

* ``"human"`` — human-readable ``key=value`` line; handy during dev/console
  sessions.

The JSON format is designed so a downstream health-notification hook can
trivially filter on ``level == "ERROR"`` to promote feed-break events into
Telegram/email alerts (Phase 4).
"""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Optional

from vulnaware.config import Settings

__all__ = ["configure"]


# ---------------------------------------------------------------------------
# JSON formatter
# ---------------------------------------------------------------------------

def resolve_tz(name: Optional[str]) -> "timezone | ZoneInfo":
    """Return a tzinfo for *name*, falling back to UTC.

    Never raises: logging is what would report a bad value, so a typo in
    ``timezone`` must not take the logger down with it.
    """
    if not name or str(name).strip().upper() == "UTC":
        return timezone.utc
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(str(name).strip())
    except Exception:
        # print, not log: the logger is mid-construction here.
        print(
            f"vulnaware.logging: unknown timezone {name!r} — using UTC",
            file=sys.stderr,
        )
        return timezone.utc


def offset_label(dt: datetime) -> str:
    """Compact UTC offset: ``+03``, ``-04``, ``+05:30``, ``+05:45``.

    Minutes are kept when non-zero — trimming them unconditionally would
    misreport India (+05:30) and Nepal (+05:45) as whole-hour zones.
    """
    off = dt.utcoffset()
    if off is None:
        return ""
    total = int(off.total_seconds())
    sign = "-" if total < 0 else "+"
    hours, minutes = divmod(abs(total) // 60, 60)
    return f"{sign}{hours:02d}" if minutes == 0 else f"{sign}{hours:02d}:{minutes:02d}"


class _JsonFormatter(logging.Formatter):
    """Emit each log record as a single-line JSON object."""

    def __init__(self, tz=None) -> None:
        super().__init__()
        self._tz = tz or timezone.utc

    def format(self, record: logging.LogRecord) -> str:
        # Base fields.  isoformat carries the offset (…+03:00), so the
        # timestamp stays sortable, machine-parseable and unambiguous about
        # which wall clock it refers to.
        obj: dict = {
            "ts": datetime.fromtimestamp(record.created, tz=self._tz)
                          .isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        # Exception info.
        if record.exc_info:
            obj["exc"] = self.formatException(record.exc_info)
        # Any extra fields attached via logging.getLogger(...).info(..., extra={...}).
        skip = {
            "name", "msg", "args", "created", "filename", "funcName",
            "levelname", "levelno", "lineno", "module", "msecs", "message",
            "pathname", "process", "processName", "relativeCreated",
            "thread", "threadName", "exc_info", "exc_text", "stack_info",
            # Python 3.12+ stamps asyncio's task name on every record —
            # without this, every JSON line carries "taskName": null.
            "taskName",
        }
        for key, value in record.__dict__.items():
            if key not in skip:
                obj[key] = value
        return json.dumps(obj, ensure_ascii=False, default=str)


# ---------------------------------------------------------------------------
# Human formatter
# ---------------------------------------------------------------------------

class _HumanFormatter(logging.Formatter):
    """Emit compact, human-readable log lines."""

    _LEVEL_ABBR = {
        "DEBUG":    "DBG",
        "INFO":     "INF",
        "WARNING":  "WRN",
        "ERROR":    "ERR",
        "CRITICAL": "CRT",
    }

    def __init__(self, tz=None) -> None:
        super().__init__()
        self._tz = tz or timezone.utc

    def format(self, record: logging.LogRecord) -> str:
        dt = datetime.fromtimestamp(record.created, tz=self._tz)
        # The offset is part of the line: without it a bare 17:03:22 says
        # nothing about which clock it belongs to.
        ts = f"{dt.strftime('%H:%M:%S')} {offset_label(dt)}"
        level = self._LEVEL_ABBR.get(record.levelname, record.levelname[:3])
        line = f"{ts} {level} {record.name} | {record.getMessage()}"
        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        return line


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def configure(
    settings: Optional[Settings] = None,
    *,
    fmt: Optional[str] = None,
    level: Optional[str] = None,
    tz: Optional[str] = None,
) -> logging.Logger:
    """Configure the root Vulnaware logger and return it.

    Parameters are read from *settings* if provided; keyword overrides take
    precedence (useful in tests).  Calling this more than once is safe —
    duplicate handlers are not added.

    Args:
        settings: Loaded :class:`~vulnaware.config.Settings`.  When ``None``,
            falls back to ``fmt`` / ``level`` kwargs or hardcoded defaults.
        fmt: ``"json"`` or ``"human"``.  Overrides ``settings.logging.format``.
        level: Log level string.  Overrides ``settings.logging.level``.
        tz: IANA timezone name for timestamps.  Overrides ``settings.timezone``.

    Returns:
        The ``"vulnaware"`` :class:`logging.Logger`.
    """
    resolved_fmt = fmt
    resolved_level = level
    resolved_tz = tz

    if settings is not None:
        resolved_fmt = resolved_fmt or settings.get("logging.format", "json")
        resolved_level = resolved_level or settings.get("logging.level", "INFO")
        resolved_tz = resolved_tz or settings.get("timezone", "UTC")

    resolved_fmt = (resolved_fmt or "json").lower()
    resolved_level = (resolved_level or "INFO").upper()
    tzinfo = resolve_tz(resolved_tz)

    root_log = logging.getLogger("vulnaware")

    # Idempotency guard: if already configured at the same level/format, skip.
    if root_log.handlers:
        return root_log

    numeric_level = getattr(logging, resolved_level, logging.INFO)
    root_log.setLevel(numeric_level)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(numeric_level)

    if resolved_fmt == "human":
        handler.setFormatter(_HumanFormatter(tzinfo))
    else:
        handler.setFormatter(_JsonFormatter(tzinfo))

    root_log.addHandler(handler)
    # Do not also hand records to the root logger: this logger owns its own
    # handler, so if anything ever configures root (a library calling
    # basicConfig, a supervisor, another entrypoint) every line would be
    # emitted twice — once as JSON here and once in root's format, corrupting
    # a JSON log pipeline.
    root_log.propagate = False

    # Suppress noisy library loggers.
    for name in ("sqlalchemy.engine", "alembic", "urllib3", "httpx"):
        logging.getLogger(name).setLevel(logging.WARNING)

    root_log.debug(
        "Logging configured",
        extra={"log_format": resolved_fmt, "log_level": resolved_level},
    )
    return root_log
