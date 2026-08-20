"""Vulnaware ITSM integrations — pluggable ticketing backends.

Two platforms today: Jira Service Management (REST API v3, cloud) and
osTicket.  More are coming — see
:mod:`vulnaware.itsm_integrations.registry` for the checklist to add one.

Callers never import a platform's dispatcher directly.  They go through
:func:`get_dispatcher`, which resolves the single enabled
``itsm.<platform>.enabled`` block via
:func:`vulnaware.config.active_itsm_platform` and constructs that platform's
dispatcher by name.  That is what keeps platform names out of
``scheduling/jobs.py``, ``dashboard/routes/actions.py`` and
``scheduling/worker.py``.
"""
from __future__ import annotations

import importlib
import logging
from typing import Optional

log = logging.getLogger("vulnaware.itsm")


def get_dispatcher(session, settings) -> tuple[Optional[object], Optional[str]]:
    """Return ``(dispatcher, error)`` for the single enabled ITSM platform.

    - No platform enabled → ``(None, None)`` — "no ITSM configured", the
      normal quiet state; callers must not treat this as an error.
    - More than one platform enabled → ``(None, "…")`` — refuses rather than
      picking one; see :func:`vulnaware.config.active_itsm_platform`.
    - Exactly one enabled → the platform's dispatcher, constructed with
      ``(session, settings)``, exactly like every dispatcher's ``__init__``.

    Imports the platform's module lazily, inside this function, so a
    deployment using only one platform never loads the other's package.
    """
    from vulnaware.config import active_itsm_platform
    from vulnaware.itsm_integrations.registry import platform_for

    key, err = active_itsm_platform(settings)
    if err:
        return None, err
    if key is None:
        return None, None

    entry = platform_for(key)
    if entry is None:
        # active_itsm_platform() only returns keys from the registry, so this
        # is unreachable in practice — kept as a defensive, logged fallback
        # rather than a bare KeyError deep in a scheduled job.
        log.error("itsm: %r resolved as active but is not in the registry", key)
        return None, f"itsm platform {key!r} is not registered"

    try:
        module = importlib.import_module(entry.module)
        dispatcher_cls = getattr(module, entry.dispatcher)
    except Exception as exc:
        log.error("itsm: could not load dispatcher for %r: %s", key, exc)
        return None, f"itsm platform {key!r} dispatcher could not be loaded: {exc}"

    return dispatcher_cls(session, settings), None
