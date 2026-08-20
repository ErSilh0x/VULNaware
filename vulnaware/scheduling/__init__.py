"""Vulnaware Phase 5 — APScheduler worker.

Runs the full pipeline on a cron schedule:
  feeds → prioritise → notify → ITSM tickets

Entry point::

    from vulnaware.scheduling.worker import start
    start(settings)
"""
