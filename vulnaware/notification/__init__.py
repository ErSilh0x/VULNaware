"""Vulnaware Phase 4 — notification subsystem.

Two notification classes:
  vuln    — SOC recipients, one Telegram message per finding, multi-vuln email digest.
  health  — Ops recipients, feed-break / stale-feed / service errors.

Entry point::

    from vulnaware.notification.dispatcher import NotificationDispatcher
"""
