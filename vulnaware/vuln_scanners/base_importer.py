"""Shared types for all scanner importers.

Every scanner module returns an :class:`ImportResult` describing what happened
during one import run.  The :class:`BaseImporter` ABC defines the contract;
concrete importers override :meth:`BaseImporter.run_file`.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def chunked(seq, size: int):
    """Yield consecutive slices of *seq* at most *size* long.

    Bulk statements must be chunked: PostgreSQL caps a single statement at
    65 535 bind parameters, which a full MaxPatrol export easily exceeds.
    """
    if size <= 0:
        raise ValueError("size must be > 0")
    for i in range(0, len(seq), size):
        yield seq[i : i + size]


@dataclass
class ImportResult:
    """Outcome of a single scanner import run."""

    source: str                     # scanner name, e.g. "maxpatrol_csv"
    file_path: str                  # absolute path of the imported file
    rows_read: int = 0              # raw CSV rows parsed
    rows_expanded: int = 0          # after per-CVE expansion
    rows_deduped: int = 0           # after pandas dedup
    imported: int = 0               # new findings inserted
    updated: int = 0                # existing findings updated (content changed)
    unchanged: int = 0              # fingerprint seen, content identical
    skipped_gate: int = 0           # failed import gate (no vuln_id or no asset id)
    skipped_severity: int = 0       # severity not in prioritisation.eligible_severities
    skipped_cve_less: int = 0       # CVE-less, non-critical → dropped
    manual_review: int = 0          # CVE-less, BDU-keyed → manual_review table
    dismissed_skipped: int = 0      # deleted from the dashboard, unchanged since
    errors: int = 0                 # individual row-level errors
    started_at: datetime = field(default_factory=_utcnow)
    finished_at: Optional[datetime] = None
    error: Optional[str] = None     # fatal error (entire import failed)

    def finish(self) -> "ImportResult":
        self.finished_at = _utcnow()
        return self

    @property
    def elapsed_seconds(self) -> Optional[float]:
        if self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None

    def summary(self) -> str:
        return (
            f"source={self.source} file={Path(self.file_path).name} "
            f"read={self.rows_read} expanded={self.rows_expanded} "
            f"deduped={self.rows_deduped} "
            f"imported={self.imported} updated={self.updated} "
            f"unchanged={self.unchanged} gate_skip={self.skipped_gate} "
            f"severity_skip={self.skipped_severity} "
            f"cve_less_drop={self.skipped_cve_less} manual_review={self.manual_review} "
            f"dismissed_skip={self.dismissed_skipped} "
            f"errors={self.errors}"
        )


class BaseImporter(ABC):
    """Abstract base for all scanner importers."""

    source_name: str = "unknown"

    def __init__(self, session):
        self.session = session
        import logging
        self.log = logging.getLogger(f"vulnaware.scanners.{self.source_name}")

    @abstractmethod
    def run_file(self, path: Path) -> ImportResult:
        """Import one file.  Concrete subclasses implement this."""
