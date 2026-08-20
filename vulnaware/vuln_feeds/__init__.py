"""Threat-intelligence feed loaders for Vulnaware (Phase 2).

Each feed class inherits :class:`BaseFeed` and implements ``_run()``.  The
:class:`FeedRunner` in :mod:`runner` orchestrates them.

Feed name constants match the ``feed_name`` column in ``feed_state``:
  "cisa_kev", "vulncheck_kev", "vulncheck_nvd", "fstec_bdu"
"""
__all__ = ["BaseFeed", "FeedRunResult"]
