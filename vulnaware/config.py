"""Vulnaware runtime configuration.

Settings are loaded from two sources:
  1. ``config.yaml``  — all non-sensitive settings.
  2. ``.env``         — secrets only (DB password, API tokens, bot tokens).

The real environment (os.environ) always takes precedence over ``.env``, which
means Docker --env / docker-compose ``environment:`` overrides work naturally.

Any *non-secret* setting can also be overridden per-process via an environment
variable named ``VULNAWARE_<DOTTED_KEY>`` with dots replaced by underscores,
e.g. ``VULNAWARE_DATABASE_HOST=postgres`` overrides ``database.host``.  This is
how docker-compose points the containers at the ``postgres`` service while the
same config.yaml keeps ``127.0.0.1`` for host-side runs.  Override values pass
through the key's registered validator for coercion; an invalid override is
ignored (with a warning) and the config.yaml value is used instead.

Usage::

    from vulnaware.config import load_settings
    settings = load_settings()           # auto-discovers config.yaml + .env
    url = settings.database_url()

Writing back::

    settings.set("database.user", "vulnaware")
    settings.save()                      # non-secrets → config.yaml
    settings.set_secret("database.password", "s3cr3t")
    settings.save_secrets()             # secrets → .env (chmod 600)
"""
from __future__ import annotations

import logging
import os
import re
import stat
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from vulnaware.itsm_integrations.registry import PLATFORMS as _ITSM_PLATFORMS

log = logging.getLogger("vulnaware.config")

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_CONFIG_YAML = _PROJECT_ROOT / "vulnaware" / "config.yaml"
_DEFAULT_ENV_FILE = _PROJECT_ROOT / ".env"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_dotenv_if_available(env_file: Path) -> None:
    """Load .env without overriding already-set environment variables."""
    if not env_file.exists():
        return
    try:
        from dotenv import load_dotenv
        load_dotenv(env_file, override=False)
    except ImportError:
        # python-dotenv not installed; fall back to manual parse.
        with open(env_file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                key = key.strip()
                val = val.strip()
                if len(val) >= 2 and val[0] == val[-1] == '"':
                    # Double-quoted: decode the escapes save_secrets() writes
                    # (\" \\ \n) the same way python-dotenv does.
                    val = re.sub(
                        r"\\(.)",
                        lambda m: {"n": "\n"}.get(m.group(1), m.group(1)),
                        val[1:-1],
                    )
                else:
                    val = val.strip('"').strip("'")
                os.environ.setdefault(key, val)


def _deep_get(d: dict, dotted_key: str) -> Any:
    """Traverse ``d`` with a dotted key like 'database.host'."""
    parts = dotted_key.split(".")
    node = d
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            raise KeyError(dotted_key)
        node = node[part]
    return node


def _env_override_name(dotted_key: str) -> str:
    """Environment variable name that overrides a non-secret setting,
    e.g. 'database.host' → 'VULNAWARE_DATABASE_HOST'."""
    return "VULNAWARE_" + dotted_key.upper().replace(".", "_")


def _deep_set(d: dict, dotted_key: str, value: Any) -> None:
    """Set a value in nested ``d`` using a dotted key, creating intermediate dicts."""
    parts = dotted_key.split(".")
    node = d
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


def setting_truthy(value: Any) -> bool:
    """Interpret a config flag that may arrive as a bool OR a string.

    A hand-edited config.yaml can hold ``enabled: "false"`` — plain
    ``bool(value)`` treats that as True.  Every enabled/download-style
    flag check must use this so the feed runner, feed modules, and the
    prioritisation engine agree on what "disabled" means.

    **A blank value is off, not on.**  A key written with nothing after it
    (``ai.enabled:``, or ``~``) parses as ``None``, and ``str(None)`` is
    ``"none"`` — which is not in the falsy set, so this used to return True and
    *enable* the feature the operator was plainly trying to switch off.  Every
    caller here gates something that costs money, sends traffic or deletes
    files, and for each of them "off" is the recoverable reading: a disabled
    feed goes stale and raises HOLD, which is announced, while a silently
    enabled LLM just runs.
    """
    if value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    return str(value).strip().lower() not in {"false", "no", "0", "off"}


def setting_hidden(value: Any, default: bool = False) -> bool:
    """Interpret a ``hide_assets``-style redaction flag, failing to REDACT.

    Deliberately *not* :func:`setting_truthy` and deliberately not the
    dispatchers' ``_get_bool``: the two flag families have opposite safe
    directions.  For ``enabled``, an unrecognised value should mean "not
    configured, send nothing" — fail closed.  For a redaction switch the same
    allow-list logic (``value in {"true","yes","1","on"}``) resolves
    ``hide_assets: y`` or ``hide_assets: "ДА"`` to False and mails every
    hostname in clear, unannounced and unrecoverable — the messages are gone.

    So: anything not explicitly falsy redacts.  Same reasoning as
    :func:`engine_mode` — the safe side of an ambiguous switch is the quiet one.
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in {"false", "no", "0", "off"}


# Values the top-level ``mode`` setting accepts.  Kept next to the helper below
# so the validator and the runtime reader cannot disagree about the vocabulary.
_ENGINE_MODES = frozenset({"auto", "manual"})


def engine_mode(settings) -> str:
    """Return the engine dispatch mode: ``"auto"`` or ``"manual"``.

    ``auto`` — the worker sends notifications and raises tickets on schedule.
    ``manual`` — nothing is dispatched automatically; the analyst sends from
    the dashboard's vulnerability card.  Scoring runs identically either way;
    this setting gates only what leaves the system.

    Like :func:`setting_truthy`, every read of the mode must come through here
    so the worker, both dispatchers and the dashboard cannot drift on what a
    given value means.

    Two different fallbacks, for two different situations:

    - **Key absent** → ``auto``.  That is "never configured, use the shipped
      default", and it is what keeps an existing install behaving as before.
    - **Value present but unrecognised** (``mode: manul``) → ``manual``.  A
      hand-edited config.yaml bypasses validation entirely, so a typo has to
      land somewhere, and the two errors are not symmetric: dispatching when
      the operator meant not to blasts a SOC channel and opens Jira tickets,
      which cannot be taken back, while staying silent is announced in the
      startup log and on the dashboard badge, and is fixed by correcting the
      typo.  The safe side of an ambiguous switch is the quiet one.

    **Takes effect on worker restart, not immediately.**  ``Settings.get`` reads
    an in-memory snapshot loaded once in ``worker.main()``, and that same object
    is bound into every job, so changing ``mode`` at runtime does not register
    or unregister the notify/ITSM jobs.  The dispatchers' own gate reads the
    same stale object, so ``auto -> manual`` is not honoured live either.  The
    help string says so; making it live would mean re-reading config per tick,
    which is a scheduling change rather than a fix to this function.
    """
    if settings is None:
        return "auto"
    raw = settings.get("mode", None)
    if raw is None:
        return "auto"
    value = str(raw).strip().lower()
    if value in _ENGINE_MODES:
        return value
    log.warning(
        "Unrecognised mode %r — falling back to 'manual' so nothing is sent "
        "on a schedule; set it to 'auto' or 'manual'", raw,
    )
    return "manual"


def is_manual_mode(settings) -> bool:
    """True when automatic dispatch is off.  See :func:`engine_mode`."""
    return engine_mode(settings) == "manual"


def active_itsm_platform(settings) -> tuple[Optional[str], Optional[str]]:
    """Resolve which itsm.<platform>.enabled block is active.

    Returns ``(platform_key, error)``.  Iterates
    :data:`vulnaware.itsm_integrations.registry.PLATFORMS`, so a platform added
    to the registry is picked up here with no edit.

    - **Zero enabled** → ``(None, None)`` — "no ITSM configured", the normal,
      quiet state (matches every other family's ``enabled: false``).
    - **Exactly one enabled** → ``(key, None)``.
    - **More than one enabled** → ``(None, "…")``.  The run refuses rather than
      picking one, for the same reason :func:`engine_mode` treats an
      unrecognised value as the quiet side: wrongly sending a ticket into an
      arbitrary desk cannot be undone, wrongly staying quiet is announced (the
      caller surfaces the error string) and reversible.
    """
    if settings is None:
        return None, None
    enabled = [
        p.key for p in _ITSM_PLATFORMS
        if setting_truthy(settings.get(f"itsm.{p.key}.enabled", False))
    ]
    if not enabled:
        return None, None
    if len(enabled) > 1:
        return None, (
            "more than one ITSM platform is enabled ("
            + ", ".join(enabled) + ") — enable exactly one"
        )
    return enabled[0], None


# ---------------------------------------------------------------------------
# Validation registry
# ---------------------------------------------------------------------------

# Each entry: (dotted_key, validator_fn_or_None, secret=bool)
# validator: callable(value) -> (coerced_value, None) | (None, error_str)
# secret=True → value lives in .env, NOT config.yaml.

def _v_nonempty_str(value: Any):
    s = str(value).strip()
    if not s:
        return None, "must be a non-empty string"
    return s, None

def _v_str_allow_empty(value: Any):
    """Like _v_nonempty_str but accepts "" — for settings that are only
    required when a feature flag elsewhere is enabled (e.g. MaxPatrol API
    host/group_id, which stay blank while scanner.maxpatrol.api.enabled is
    false)."""
    return str(value).strip(), None

def _v_not_local_email(value: Any):
    """Like _v_str_allow_empty, but rejects a .local / bare localhost email
    domain.

    Confirmed empirically against a live osTicket instance: its server-side
    "Contact Information" form rejects a submitter email on a .local (or
    bare localhost) domain outright, regardless of RFC822 syntax validity —
    with the generic error "Unable to create new ticket :user Incomplete
    client information", which gives no hint the domain is the cause. Every
    ticket create then fails the same way until the domain is changed, so
    this is caught here rather than only in a runtime API error.
    """
    s = str(value).strip()
    if s and "@" in s:
        domain = s.rsplit("@", 1)[1].lower()
        if domain == "localhost" or domain.endswith(".local"):
            return None, (
                "must not be a .local or bare localhost domain — osTicket "
                "rejects these server-side with a generic 'Incomplete "
                "client information' error; use a real domain"
            )
    return s, None

def _v_int_positive(value: Any):
    try:
        i = int(value)
    except (TypeError, ValueError):
        return None, "must be an integer"
    if i <= 0:
        return None, "must be > 0"
    return i, None

def _v_int_non_negative_or_empty(value: Any):
    """An optional non-negative integer — "" means "unset, let the ITSM use
    its own default" (e.g. GLPI's entities_id/itilcategories_id, where 0 is
    itself a meaningful id — the root entity / uncategorized — so it can't
    double as the "unset" sentinel the way _v_int_positive's implicit "must
    be > 0" does for other settings)."""
    s = str(value).strip()
    if not s:
        return "", None
    try:
        i = int(s)
    except (TypeError, ValueError):
        return None, "must be an integer, or empty"
    if i < 0:
        return None, "must be >= 0"
    return i, None

def _v_qod(value: Any):
    """A Quality-of-Detection percentage (0-100). Unlike _v_int_positive,
    0 is a valid value here — it means "import everything", not "unset"."""
    try:
        i = int(value)
    except (TypeError, ValueError):
        return None, "must be an integer"
    if not 0 <= i <= 100:
        return None, "must be between 0 and 100"
    return i, None

def _v_float_non_negative(value: Any):
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None, "must be a number"
    if f < 0:
        return None, "must be >= 0"
    return f, None

def _v_bool(value: Any):
    if isinstance(value, bool):
        return value, None
    s = str(value).strip().lower()
    if s in {"true", "yes", "1", "on"}:
        return True, None
    if s in {"false", "no", "0", "off"}:
        return False, None
    return None, "must be a boolean (true/false)"

def _v_engine_mode(value: Any):
    s = str(value).strip().lower()
    if s not in _ENGINE_MODES:
        return None, "must be 'auto' or 'manual'"
    return s, None

def _v_log_format(value: Any):
    s = str(value).strip().lower()
    if s not in {"json", "human"}:
        return None, "must be 'json' or 'human'"
    return s, None

def _v_log_level(value: Any):
    s = str(value).strip().upper()
    if s not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        return None, "must be DEBUG | INFO | WARNING | ERROR | CRITICAL"
    return s, None

def _v_language(value: Any):
    s = str(value).strip().lower()
    if s not in {"en", "ru"}:
        return None, "must be 'en' or 'ru'"
    return s, None

def _v_port(value: Any):
    try:
        i = int(value)
    except (TypeError, ValueError):
        return None, "must be an integer"
    if not 1 <= i <= 65535:
        return None, "must be a port number (1-65535)"
    return i, None

def _v_smtp_port(value: Any):
    try:
        i = int(value)
    except (TypeError, ValueError):
        return None, "must be an integer"
    # Any valid port, and the number carries no meaning beyond "where the
    # server listens" — how the connection is secured is tls_mode's job.
    if not 1 <= i <= 65535:
        return None, "must be a port number (1-65535)"
    return i, None

def _v_tls_mode(value: Any):
    s = str(value).strip().lower()
    if s not in {"starttls", "ssl", "none"}:
        return None, "must be 'starttls', 'ssl' or 'none'"
    return s, None

def _v_str_list(value: Any):
    """A list of strings — accepts a YAML list or a comma-separated string
    (the console's `set` passes one string). Empty input → empty list."""
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value]
    else:
        items = [part.strip() for part in str(value).split(",")]
    return [i for i in items if i], None

def _v_severity_list(value: Any):
    allowed = {"critical", "high", "medium", "low"}
    items, _ = _v_str_list(value)
    items = [i.lower() for i in items]
    bad = [i for i in items if i not in allowed]
    if bad:
        return None, f"invalid severity {bad[0]!r} — allowed: critical, high, medium, low"
    if not items:
        return None, "must contain at least one severity"
    return items, None

def _v_proxy_url(value: Any):
    s = str(value).strip()
    if not s:
        return s, None
    parsed = urllib.parse.urlsplit(s)
    allowed = {"http", "https", "socks4", "socks5", "socks5h"}
    if parsed.scheme not in allowed:
        return None, "scheme must be one of http, https, socks4, socks5, socks5h"
    if not parsed.hostname:
        return None, "must include a host, e.g. socks5h://proxy.corp:1080"
    if parsed.username or parsed.password:
        return None, ("credentials go in .env via `set_secret proxy.username` / "
                      "`set_secret proxy.password`, not in the URL")
    return s, None

def _v_timezone(value: Any):
    """An IANA timezone name, validated against the tz database.

    Validated here rather than at use: an unknown name would otherwise
    surface as an APScheduler crash on worker startup, long after the typo,
    with nothing pointing back at the setting.  The close-match hint turns
    'Europe/Moskow' into a one-line fix.
    """
    s = str(value).strip()
    if not s:
        return None, "must not be empty (use 'UTC' for no offset)"
    # Short-circuit UTC exactly as resolve_tz() does.  ZoneInfo("UTC") still
    # needs a tz database, and this console is documented to run on the HOST,
    # which may not have one (Python ships no fallback on Windows) — without
    # this, `set timezone UTC`, the project default, fails as "unknown".
    if s.upper() == "UTC":
        return s, None
    try:
        from zoneinfo import ZoneInfo, available_timezones
        ZoneInfo(s)
    except ImportError:  # pragma: no cover - zoneinfo is stdlib on 3.9+
        return s, None
    except Exception:
        import difflib
        try:
            names = available_timezones()
        except Exception:  # pragma: no cover - no tz database available
            names = set()
        hint = difflib.get_close_matches(s, names, n=3, cutoff=0.6)
        msg = f"unknown timezone {s!r}"
        if hint:
            msg += " — did you mean: " + ", ".join(hint) + "?"
        else:
            msg += " — expected an IANA name such as 'Europe/Moscow' or 'UTC'"
        return None, msg
    return s, None

_SECRET_KEYS = frozenset({
    # Usernames are authentication information too — they live in .env next
    # to their passwords, never in config.yaml.
    "database.user",
    "database.password",
    "notifications.telegram.bot_token",
    "notifications.telegram.chat_id",
    "notifications.telegram.group_chat_id",
    "notifications.telegram.ops_chat_id",
    "notifications.email.smtp_user",
    "notifications.email.smtp_password",
    "scanner.maxpatrol.api.client_secret",
    "scanner.maxpatrol.api.login",
    "scanner.maxpatrol.api.password",
    "scanner.nessus.api.access_key",
    "scanner.nessus.api.secret_key",
    "scanner.greenbone.api.ssh_username",
    "scanner.greenbone.api.ssh_password",
    "scanner.greenbone.api.username",
    "scanner.greenbone.api.password",
    "feeds.vulncheck.api_token",
    "feeds.fstec_bdu.hf_token",
    "proxy.username",
    "proxy.password",
})

_VALIDATORS: dict[str, Any] = {
    # Deployment-wide: whether the worker dispatches on a schedule at all.
    # Read everywhere through engine_mode() / is_manual_mode().
    "mode": _v_engine_mode,
    # Deployment-wide: cron triggers, log timestamps and every rendered
    # timestamp (dashboard, audit trail, digests) follow this one value.
    "timezone": _v_timezone,
    "database.host": _v_nonempty_str,
    "database.port": _v_int_positive,
    "database.name": _v_nonempty_str,
    "database.user": _v_nonempty_str,
    "database.password": _v_nonempty_str,          # secret
    "logging.format": _v_log_format,
    "logging.level": _v_log_level,
    "scanner.delete_after_import": _v_bool,
    "scanner.maxpatrol.import_dir": _v_nonempty_str,
    "scanner.maxpatrol.export_filename": _v_nonempty_str,
    "scanner.maxpatrol.api.enabled": _v_bool,
    "scanner.maxpatrol.api.host": _v_str_allow_empty,
    "scanner.maxpatrol.api.api_port": _v_int_positive,
    "scanner.maxpatrol.api.front_port": _v_int_positive,
    "scanner.maxpatrol.api.group_id": _v_str_allow_empty,
    "scanner.maxpatrol.api.sleep_time": _v_int_positive,
    "scanner.maxpatrol.api.verify_tls": _v_bool,
    "scanner.maxpatrol.api.ca_path": _v_str_allow_empty,
    "scanner.maxpatrol.api.export_timeout_seconds": _v_int_positive,
    "scanner.maxpatrol.api.client_secret": _v_nonempty_str,
    "scanner.maxpatrol.api.login": _v_nonempty_str,
    "scanner.maxpatrol.api.password": _v_nonempty_str,
    "scanner.custom_csv.import_dir": _v_nonempty_str,
    "scanner.nessus.import_dir": _v_nonempty_str,
    "scanner.nessus.export_filename": _v_nonempty_str,
    "scanner.nessus.scans_folder": _v_str_allow_empty,
    "scanner.nessus.api.enabled": _v_bool,
    "scanner.nessus.api.host": _v_str_allow_empty,
    "scanner.nessus.api.port": _v_int_positive,
    "scanner.nessus.api.sleep_time": _v_int_positive,
    "scanner.nessus.api.verify_tls": _v_bool,
    "scanner.nessus.api.ca_path": _v_str_allow_empty,
    "scanner.nessus.api.export_timeout_seconds": _v_int_positive,
    "scanner.nessus.api.access_key": _v_nonempty_str,
    "scanner.nessus.api.secret_key": _v_nonempty_str,
    "scanner.greenbone.import_dir": _v_nonempty_str,
    "scanner.greenbone.export_filename": _v_nonempty_str,
    "scanner.greenbone.min_qod": _v_qod,
    "scanner.greenbone.api.enabled": _v_bool,
    "scanner.greenbone.api.host": _v_str_allow_empty,
    "scanner.greenbone.api.ssh_port": _v_port,
    "scanner.greenbone.api.tag": _v_str_allow_empty,
    "scanner.greenbone.api.ssh_known_hosts_file": _v_str_allow_empty,
    "scanner.greenbone.api.export_timeout_seconds": _v_int_positive,
    "scanner.greenbone.api.ssh_username": _v_nonempty_str,
    "scanner.greenbone.api.ssh_password": _v_nonempty_str,
    "scanner.greenbone.api.username": _v_nonempty_str,
    "scanner.greenbone.api.password": _v_nonempty_str,
    "feeds.cache_dir": _v_nonempty_str,
    "feeds.download_dir": _v_nonempty_str,
    "feeds.retry_minutes": _v_int_positive,
    "feeds.vulncheck.api_base": _v_nonempty_str,
    "feeds.cisa_kev.enabled": _v_bool,
    "feeds.cisa_kev.cadence_hours": _v_int_positive,
    "feeds.cisa_kev.url": _v_nonempty_str,
    "feeds.vulncheck_kev.enabled": _v_bool,
    "feeds.vulncheck_kev.cadence_hours": _v_int_positive,
    "feeds.vulncheck_kev.download": _v_bool,
    "feeds.vulncheck_kev.index": _v_nonempty_str,
    "feeds.vulncheck_kev.file": _v_str_allow_empty,
    "feeds.vulncheck_nvd.enabled": _v_bool,
    "feeds.vulncheck_nvd.cadence_hours": _v_int_positive,
    "feeds.vulncheck_nvd.download": _v_bool,
    "feeds.vulncheck_nvd.index": _v_nonempty_str,
    "feeds.vulncheck_nvd.dir": _v_str_allow_empty,
    "feeds.fstec_bdu.enabled": _v_bool,
    "feeds.fstec_bdu.cadence_hours": _v_int_positive,
    "feeds.fstec_bdu.hf_dataset": _v_str_allow_empty,
    "feeds.fstec_bdu.hf_split": _v_nonempty_str,
    "feeds.fstec_bdu.url": _v_str_allow_empty,
    "prioritisation.eligible_severities": _v_severity_list,
    "prioritisation.score_weights.kev_bonus": _v_float_non_negative,
    "prioritisation.score_weights.trending_bonus": _v_float_non_negative,
    "prioritisation.score_weights.ransomware_bonus": _v_float_non_negative,
    "prioritisation.score_weights.exploit_bonus": _v_float_non_negative,
    "notifications.telegram.enabled": _v_bool,
    "notifications.telegram.rate_limit_per_minute": _v_int_positive,
    "notifications.batch_size": _v_int_positive,
    "notifications.telegram.hide_assets": _v_bool,
    # Optional per-channel override; when unset, the email digest falls
    # back to the telegram toggle above.
    "notifications.email.hide_assets": _v_bool,
    "notifications.email.enabled": _v_bool,
    "notifications.email.smtp_host": _v_str_allow_empty,
    "notifications.email.smtp_port": _v_smtp_port,
    "notifications.email.tls_mode": _v_tls_mode,
    "notifications.email.smtp_user": _v_str_allow_empty,      # secret
    "notifications.email.from_address": _v_str_allow_empty,
    "notifications.email.tls_ca_path": _v_str_allow_empty,
    "notifications.email.tls_verify": _v_bool,
    "notifications.email.tls_check_hostname": _v_bool,
    "notifications.email.to_addresses": _v_str_list,
    "notifications.email.ops_to_addresses": _v_str_list,
    # itsm.<platform>.* validators, spread in from the ITSM platform registry
    # (vulnaware.itsm_integrations.registry.PLATFORMS) — there is no
    # itsm.enabled / itsm.platform key any more; the platform that runs is
    # whichever itsm.<platform>.enabled is true (see active_itsm_platform()).
    # Inline here, rather than merged in after the dict literal, so these
    # keys land in their natural position (between notifications and
    # scheduling) in setting_registry()'s output — the console's unfiltered
    # `settings` command lists keys in registry order, matching config.yaml's
    # section order.
    **{k: globals()[v] for p in _ITSM_PLATFORMS for k, v in p.validators.items()},
    "scheduling.scanner_import_interval_minutes": _v_int_positive,
    "scheduling.prioritise_interval_minutes": _v_int_positive,
    "scheduling.notify_interval_hours": _v_int_positive,
    "scheduling.itsm_interval_hours": _v_int_positive,
    "dashboard.tls_cert": _v_nonempty_str,
    "dashboard.tls_key": _v_nonempty_str,
    "dashboard.bind_host": _v_nonempty_str,
    "dashboard.bind_port": _v_int_positive,
    "dashboard.session_lifetime": _v_int_positive,
    "ai.enabled": _v_bool,
    "ai.model": _v_nonempty_str,
    "ai.base_url": _v_nonempty_str,
    "ai.language": _v_language,
    # VulnAnalyst.__init__ does bare int()/float() on these, outside the
    # try/except that guards analysis(), so bad values must be rejected here.
    "ai.max_tokens": _v_int_positive,
    "ai.timeout_seconds": _v_int_positive,
    "ai.temperature": _v_float_non_negative,
    "ai.max_calls_per_run": _v_int_positive,
    "proxy.url": _v_proxy_url,
    "proxy.feeds.enabled": _v_bool,
    "proxy.telegram.enabled": _v_bool,
    "proxy.itsm.enabled": _v_bool,
}

# .env key names for each secret dotted-key
_SECRET_ENV_NAMES: dict[str, str] = {
    "database.user": "DB_USER",
    "database.password": "DB_PASSWORD",
    "notifications.telegram.bot_token": "TG_BOT_TOKEN",
    "notifications.telegram.chat_id": "TG_CHAT_ID",
    "notifications.telegram.group_chat_id": "TG_GROUP_CHAT_ID",
    "notifications.telegram.ops_chat_id": "TG_OPS_CHAT_ID",
    "notifications.email.smtp_user": "SMTP_USER",
    "notifications.email.smtp_password": "SMTP_PASSWORD",
    # itsm.<platform>.* secrets, spread in from the registry — see the
    # matching comment in _VALIDATORS above for why this is inline rather
    # than a trailing .update().
    **{k: v for p in _ITSM_PLATFORMS for k, v in p.secrets.items()},
    "scanner.maxpatrol.api.client_secret": "MP_CLIENT_SECRET",
    "scanner.maxpatrol.api.login": "MP_LOGIN",
    "scanner.maxpatrol.api.password": "MP_PWD",
    "scanner.nessus.api.access_key": "NESSUS_ACCESS_KEY",
    "scanner.nessus.api.secret_key": "NESSUS_SECRET_KEY",
    "scanner.greenbone.api.ssh_username": "GVM_SSH_USERNAME",
    "scanner.greenbone.api.ssh_password": "GVM_SSH_PASSWORD",
    "scanner.greenbone.api.username": "GVM_USERNAME",
    "scanner.greenbone.api.password": "GVM_PASSWORD",
    "feeds.vulncheck.api_token": "VULNCHECK_API_TOKEN",
    "feeds.fstec_bdu.hf_token": "HF_TOKEN",
    "proxy.username": "PROXY_USER",
    "proxy.password": "PROXY_PASSWORD",
}

# One-line description per registered key — powers the console's `settings`
# command. Keep in sync with the comments in config.yaml.
_SETTING_HELP: dict[str, str] = {
    "mode": ("'auto' (worker sends on schedule) or 'manual' (analyst sends by "
             "hand) — restart the worker to apply"),
    "timezone": "IANA timezone for cron, logs and all displayed timestamps",
    "database.host": "PostgreSQL server host",
    "database.port": "PostgreSQL server port",
    "database.name": "Database name",
    "database.user": "Database username",
    "database.password": "Database password",
    "logging.format": "'json' (structured lines) or 'human' (key=value)",
    "logging.level": "DEBUG | INFO | WARNING | ERROR | CRITICAL",
    "scanner.delete_after_import": "Delete source CSV after successful import",
    "scanner.maxpatrol.import_dir": "MaxPatrol CSV drop folder (watched every tick)",
    "scanner.maxpatrol.export_filename": "Filename the API exporter writes into import_dir",
    "scanner.maxpatrol.api.enabled": "Pull exports from the MaxPatrol VM API (opt-in)",
    "scanner.maxpatrol.api.host": "MaxPatrol VM appliance host/IP",
    "scanner.maxpatrol.api.api_port": "OAuth token endpoint port",
    "scanner.maxpatrol.api.front_port": "assets_grid / export endpoint port",
    "scanner.maxpatrol.api.group_id": "Asset group ID for the export; empty = no filter",
    "scanner.maxpatrol.api.sleep_time": "Seconds before the first export-fetch attempt",
    "scanner.maxpatrol.api.verify_tls": "Verify the appliance's TLS certificate (default false)",
    "scanner.maxpatrol.api.ca_path": "CA bundle for an internal CA; set = verification on",
    "scanner.maxpatrol.api.export_timeout_seconds": "Wall-clock budget for one export, retries included",
    "scanner.maxpatrol.api.client_secret": "MaxPatrol API OAuth client secret",
    "scanner.maxpatrol.api.login": "MaxPatrol API login",
    "scanner.maxpatrol.api.password": "MaxPatrol API password",
    "scanner.custom_csv.import_dir": "Generic CSV drop folder",
    "scanner.nessus.import_dir": "Nessus CSV drop folder (watched every tick)",
    "scanner.nessus.export_filename": "Filename stem the API exporter writes into import_dir (per scan_id)",
    "scanner.nessus.scans_folder": "Nessus scan folder to export — name or numeric id (required for the API export)",
    "scanner.nessus.api.enabled": "Pull exports from the Nessus API (opt-in)",
    "scanner.nessus.api.host": "Nessus appliance host/IP",
    "scanner.nessus.api.port": "Nessus API port",
    "scanner.nessus.api.sleep_time": "Seconds between export-status polls",
    "scanner.nessus.api.verify_tls": "Verify the appliance's TLS certificate (default false)",
    "scanner.nessus.api.ca_path": "CA bundle for an internal CA; set = verification on",
    "scanner.nessus.api.export_timeout_seconds": "Wall-clock budget for the whole export run, retries included",
    "scanner.nessus.api.access_key": "Nessus API access key",
    "scanner.nessus.api.secret_key": "Nessus API secret key",
    "scanner.greenbone.import_dir": "Greenbone CSV drop folder (watched every tick)",
    "scanner.greenbone.export_filename": "Filename stem the API exporter writes into import_dir (per task_id)",
    "scanner.greenbone.min_qod": "Quality-of-Detection floor (0-100), matches the GSA UI default",
    "scanner.greenbone.api.enabled": "Pull exports from Greenbone over GMP (opt-in)",
    "scanner.greenbone.api.host": "Greenbone appliance host/IP",
    "scanner.greenbone.api.ssh_port": "SSH port bridging to gvmd's GMP Unix socket (no direct GMP TCP port exists)",
    "scanner.greenbone.api.tag": "Greenbone tag naming the host assets in scope (required for the API export)",
    "scanner.greenbone.api.ssh_known_hosts_file": "Where the SSH host key is pinned after trust-on-first-connect; empty = vuln_scanners/Greenbone/ssh/known_hosts",
    "scanner.greenbone.api.export_timeout_seconds": "Wall-clock budget for the whole export run, retries included",
    "scanner.greenbone.api.ssh_username": "Username for the SSH endpoint bridging to gvmd",
    "scanner.greenbone.api.ssh_password": "Password for the SSH endpoint bridging to gvmd",
    "scanner.greenbone.api.username": "Greenbone GMP username (authenticates the GMP session, separate from the SSH login)",
    "scanner.greenbone.api.password": "Greenbone GMP password",
    "feeds.cache_dir": "Local cache dir (CISA KEV, FSTEC URL fallback)",
    "feeds.download_dir": "Root dir for per-feed download subfolders",
    "feeds.retry_minutes": "Retry cadence for a FAILED feed (minutes)",
    "feeds.vulncheck.api_base": "VulnCheck v3 API base URL",
    "feeds.vulncheck.api_token": "VulnCheck v3 API token (NVD2 + KEV backups)",
    "feeds.cisa_kev.enabled": "Enable the CISA KEV feed",
    "feeds.cisa_kev.cadence_hours": "CISA KEV refresh cadence (hours)",
    "feeds.cisa_kev.url": "CISA KEV JSON endpoint",
    "feeds.vulncheck_kev.enabled": "Enable the VulnCheck KEV feed",
    "feeds.vulncheck_kev.cadence_hours": "VulnCheck KEV refresh cadence (hours)",
    "feeds.vulncheck_kev.download": "Download the backup archive via the API",
    "feeds.vulncheck_kev.index": "VulnCheck backup index name (KEV dataset)",
    "feeds.vulncheck_kev.file": "Fallback: explicit bulk JSON path (download=false)",
    "feeds.vulncheck_nvd.enabled": "Enable the VulnCheck NVD++ feed",
    "feeds.vulncheck_nvd.cadence_hours": "NVD++ refresh cadence (hours)",
    "feeds.vulncheck_nvd.download": "Download the backup archive via the API",
    "feeds.vulncheck_nvd.index": "VulnCheck backup index name (NVD 2.0 mirror)",
    "feeds.vulncheck_nvd.dir": "Fallback: dir of .json.gz files (download=false)",
    "feeds.fstec_bdu.enabled": "Enable the FSTEC BDU feed",
    "feeds.fstec_bdu.cadence_hours": "FSTEC BDU refresh cadence (hours)",
    "feeds.fstec_bdu.hf_dataset": "HuggingFace dataset id (CIRCL FSTEC export)",
    "feeds.fstec_bdu.hf_split": "HuggingFace dataset split",
    "feeds.fstec_bdu.hf_token": "HuggingFace token (optional — dataset is public)",
    "feeds.fstec_bdu.url": "Fallback: direct CSV/JSON/JSONL URL (hf_dataset empty)",
    "prioritisation.eligible_severities": "Severities to import and prioritise (comma-sep)",
    "prioritisation.score_weights.kev_bonus": "Bonus: CVE in CISA/VulnCheck KEV",
    "prioritisation.score_weights.trending_bonus": "Bonus: CVE on PT trending list",
    "prioritisation.score_weights.ransomware_bonus": "Bonus: ransomware association",
    "prioritisation.score_weights.exploit_bonus": "Bonus: public exploit in VulnCheck XDB",
    "notifications.batch_size": "Max findings sent per notify run (rest go next tick)",
    "notifications.telegram.enabled": "Enable Telegram notifications",
    "notifications.telegram.bot_token": "Telegram bot token (see docs/telegram.md)",
    "notifications.telegram.chat_id": "Telegram chat/channel for vuln cards",
    "notifications.telegram.group_chat_id": "Second chat/group for vuln cards (optional)",
    "notifications.telegram.ops_chat_id": "Telegram chat for ops/health alerts (optional)",
    "notifications.telegram.rate_limit_per_minute": "Outbound messages per minute cap",
    "notifications.telegram.hide_assets": "Redact hostname/FQDN from cards",
    "notifications.email.enabled": "Enable email notifications",
    "notifications.email.hide_assets": "Redact assets in email (falls back to telegram toggle)",
    "notifications.email.smtp_host": "SMTP server host",
    "notifications.email.smtp_port": "SMTP server port (any port; does not imply a TLS mode)",
    "notifications.email.tls_mode": "How to secure the SMTP connection: starttls | ssl | none",
    "notifications.email.smtp_user": "SMTP username",
    "notifications.email.smtp_password": "SMTP password",
    "notifications.email.from_address": "From: address for outbound mail",
    "notifications.email.tls_ca_path": "SMTP CA: PEM file or dir of PEMs (adds to system store)",
    "notifications.email.tls_verify": "Verify the SMTP server certificate (false = accept any)",
    "notifications.email.tls_check_hostname": "Check the SMTP cert matches the hostname",
    "notifications.email.to_addresses": "Vuln digest recipients (comma-sep)",
    "notifications.email.ops_to_addresses": "Ops/health alert recipients (comma-sep)",
    # itsm.<platform>.* help strings, spread in from the registry — see the
    # matching comment in _VALIDATORS above.
    **{k: v for p in _ITSM_PLATFORMS for k, v in p.help.items()},
    "scheduling.scanner_import_interval_minutes": "Scanner drop-folder poll interval (min)",
    "scheduling.prioritise_interval_minutes": "Prioritisation re-run cadence (minutes)",
    "scheduling.notify_interval_hours": "Notification dispatch cadence (hours)",
    "scheduling.itsm_interval_hours": "Ticket create/update cadence (hours)",
    "dashboard.tls_cert": "TLS certificate path (PEM)",
    "dashboard.tls_key": "TLS private key path (PEM)",
    "dashboard.bind_host": "Bind address (loopback by default)",
    "dashboard.bind_port": "Bind port (TLS)",
    "dashboard.session_lifetime": "Session lifetime in seconds",
    "ai.enabled": "Optional local LLM layer (off = fact-only templates)",
    "ai.model": "Model served by Docker Model Runner",
    "ai.base_url": "Internal URL of the ai-runner container",
    "ai.language": "LLM output language: en | ru",
    "ai.max_tokens": "LLM generation token limit",
    "ai.timeout_seconds": "HTTP timeout per LLM request (seconds)",
    "ai.temperature": "LLM sampling temperature",
    "ai.max_calls_per_run": "Max LLM calls per notify / ITSM run (rest send unenriched)",
    "proxy.url": "Outbound proxy: http:// | socks4:// | socks5:// | socks5h:// host:port",
    "proxy.username": "Proxy auth username (empty = no auth)",
    "proxy.password": "Proxy auth password (empty = no auth)",
    "proxy.feeds.enabled": "Route feed downloads through the proxy",
    "proxy.telegram.enabled": "Route Telegram Bot API calls through the proxy",
    "proxy.itsm.enabled": "Route ITSM API calls through the proxy",
}

# Every ITSM platform's secret keys, unioned in — a frozenset has no display
# order to protect, unlike _VALIDATORS/_SECRET_ENV_NAMES/_SETTING_HELP above,
# which spread the registry in inline so their itsm.<platform>.* entries land
# in their natural position rather than at the end.  See
# vulnaware.itsm_integrations.registry for why validators are named by
# string rather than passed as callables.
_SECRET_KEYS = frozenset(_SECRET_KEYS | {k for p in _ITSM_PLATFORMS for k in p.secrets})


def setting_registry() -> list[dict]:
    """Every configurable key, for the console's `settings` command.

    Returns a list of ``{"key", "secret", "env_name", "help"}`` dicts in
    registry order — non-secret keys from ``_VALIDATORS`` plus the secret
    keys (which carry their .env variable name).
    """
    entries: list[dict] = []
    seen: set[str] = set()
    for key in list(_VALIDATORS) + sorted(_SECRET_KEYS - set(_VALIDATORS)):
        if key in seen:
            continue
        seen.add(key)
        entries.append({
            "key": key,
            "secret": key in _SECRET_KEYS,
            "env_name": _SECRET_ENV_NAMES.get(key),
            "help": _SETTING_HELP.get(key, ""),
        })
    return entries


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

@dataclass
class Settings:
    """Resolved Vulnaware runtime configuration.

    ``_data``    holds the config.yaml values (mutable during console session).
    ``_secrets`` holds secret values pending a ``save_secrets()`` call.
    ``_yaml_path`` and ``_env_path`` are the file locations.
    """

    _data: dict = field(default_factory=dict, repr=False)
    _secrets: dict = field(default_factory=dict, repr=False)
    _yaml_path: Path = field(default=_DEFAULT_CONFIG_YAML, repr=False)
    _env_path: Path = field(default=_DEFAULT_ENV_FILE, repr=False)

    # -- getters -----------------------------------------------------------

    def get(self, dotted_key: str, default: Any = None) -> Any:
        """Return a config value by dotted key.  Falls back to *default*.

        Non-secret keys can be overridden per-process via
        ``VULNAWARE_<DOTTED_KEY>`` environment variables (see module
        docstring); overrides are coerced through the key's validator.
        """
        # Secrets come from the environment (already loaded at startup).
        # An empty value counts as unset: save_secrets() scaffolds every
        # registered secret into .env as NAME="" so operators can see them.
        if dotted_key in _SECRET_KEYS:
            env_name = _SECRET_ENV_NAMES.get(dotted_key, "")
            return os.environ.get(env_name) or default
        env_val = os.environ.get(_env_override_name(dotted_key))
        if env_val is not None:
            validator = _VALIDATORS.get(dotted_key)
            if validator is None:
                return env_val
            coerced, err = validator(env_val)
            if err is None:
                return coerced
            log.warning(
                "Ignoring invalid env override %s=%r for %s: %s",
                _env_override_name(dotted_key), env_val, dotted_key, err,
            )
        try:
            return _deep_get(self._data, dotted_key)
        except KeyError:
            return default

    def get_secret(self, dotted_key: str) -> Optional[str]:
        """Return a secret from the environment (never from the yaml)."""
        env_name = _SECRET_ENV_NAMES.get(dotted_key)
        if env_name is None:
            raise KeyError(f"'{dotted_key}' is not a registered secret key")
        return os.environ.get(env_name)

    # Convenience typed accessors used by other modules.

    def database_url(self) -> str:
        from urllib.parse import quote

        from sqlalchemy import URL
        # URL.create escapes the credentials itself, so they go in raw — a
        # pre-escaped value would be encoded twice and stop matching.  It also
        # brackets IPv6 hosts, which the old quote_plus would have mangled.
        #
        # It does *not* escape the database name, and make_url does not unquote
        # one, so quoting here is deliberate rather than symmetric: unescaped, a
        # name holding ? or # re-parses as URL structure and silently appends
        # libpq options (sslmode=disable); quoted, it simply fails to resolve.
        # A database name carrying URL-reserved characters is pathological, and
        # failing loudly on it beats connecting with options nobody asked for.
        # host stays raw on purpose — unix-socket paths and IPv6 literals both
        # contain characters escaping would corrupt, and a malformed host cannot
        # connect at all, so it already fails loudly.
        return URL.create(
            "postgresql+psycopg",
            username=str(self.get("database.user", "vulnaware")),
            password=self.get_secret("database.password") or "",
            host=self.get("database.host", "127.0.0.1"),
            port=int(self.get("database.port", 5432) or 5432),
            database=quote(str(self.get("database.name", "vulnaware")), safe=""),
        ).render_as_string(hide_password=False)

    # -- setters -----------------------------------------------------------

    def set(self, dotted_key: str, value: Any) -> tuple[Any, Optional[str]]:
        """Validate and stage a non-secret setting.

        Returns ``(coerced_value, None)`` on success or ``(None, error_msg)``
        on validation failure.  Call ``save()`` to persist.
        """
        if dotted_key in _SECRET_KEYS:
            return None, (
                f"'{dotted_key}' is a secret — use set_secret() instead"
            )
        validator = _VALIDATORS.get(dotted_key)
        if validator:
            coerced, err = validator(value)
            if err:
                return None, f"{dotted_key}: {err}"
            value = coerced
        _deep_set(self._data, dotted_key, value)
        return value, None

    def set_secret(self, dotted_key: str, value: str) -> tuple[str, Optional[str]]:
        """Validate and stage a secret value.

        Secrets are written to ``.env`` on ``save_secrets()`` and immediately
        injected into the current process environment.
        """
        if dotted_key not in _SECRET_KEYS:
            return None, (
                f"'{dotted_key}' is not a registered secret key"
            )
        validator = _VALIDATORS.get(dotted_key)
        if validator:
            coerced, err = validator(value)
            if err:
                return None, f"{dotted_key}: {err}"
            value = coerced
        self._secrets[dotted_key] = value
        # Immediately reflect in env so DB connections work without restart.
        env_name = _SECRET_ENV_NAMES[dotted_key]
        os.environ[env_name] = str(value)
        return value, None

    # -- persistence -------------------------------------------------------

    def save(self) -> None:
        """Write non-secret settings back to config.yaml, atomically.

        Temp file + replace, the same shape as :meth:`_write_env_lines`.
        ``open(path, "w")`` truncates before it writes, so an interrupt, a full
        disk or a crash mid-dump left the operator with an empty or half-written
        config.yaml and no backup — the one file that drives every schedule,
        gate and threshold in the system.  Writing beside it and renaming means
        the old content survives any failure; os.replace is atomic within a
        filesystem.

        No 0600 here, unlike .env: config.yaml holds no secrets by design, and
        the containers bind-mount it read-only.
        """
        tmp = self._yaml_path.parent / (self._yaml_path.name + ".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                yaml.dump(self._data, fh, default_flow_style=False,
                          allow_unicode=True, sort_keys=False)
            tmp.replace(self._yaml_path)
        except Exception:
            # Leave no half-written temp file behind for the next run to trip on.
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    # -- .env read / merge / write ------------------------------------------ #

    @staticmethod
    def _env_escape(value: Any) -> str:
        """Escape for the double-quoted .env form.

        A raw " or \\ would corrupt the line (dotenv misparses it or decodes
        \\x sequences), and a raw newline would inject a second .env entry.
        """
        return (
            str(value)
            .replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
        )

    def _read_env_lines(self) -> tuple[list, dict]:
        """Return (lines, {env_var_name: line_index}), preserving comments."""
        lines: list[str] = []
        if self._env_path.exists():
            with open(self._env_path, encoding="utf-8") as fh:
                lines = fh.readlines()
        keys: dict[str, int] = {}
        for idx, line in enumerate(lines):
            m = re.match(r"^([A-Z0-9_]+)\s*=", line)
            if m:
                keys[m.group(1)] = idx
        return lines, keys

    @staticmethod
    def _merge_env_line(lines: list, keys: dict, env_name: str, value: Any) -> None:
        """Replace *env_name* in place, or append it."""
        new_line = f'{env_name}="{Settings._env_escape(value)}"\n'
        if env_name in keys:
            lines[keys[env_name]] = new_line
        else:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(new_line)
            keys[env_name] = len(lines) - 1

    def _write_env_lines(self, lines: list) -> None:
        """Atomically write .env with 0600 permissions.

        os.open with mode 0600 rather than open()+chmod: the latter creates
        the file under the process umask (typically 0644), so every secret
        sits group/world-readable for the window between write and chmod.
        """
        tmp = self._env_path.parent / (self._env_path.name + ".tmp")
        fd = os.open(
            tmp,
            os.O_CREAT | os.O_WRONLY | os.O_TRUNC,
            stat.S_IRUSR | stat.S_IWUSR,   # 0o600
        )
        with open(fd, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
        # Explicit chmod too: O_CREAT does not reset the mode of a temp file
        # left behind by an earlier interrupted run.
        tmp.chmod(stat.S_IRUSR | stat.S_IWUSR)   # 0o600
        tmp.replace(self._env_path)

    def save_env_exports(self) -> None:
        """Write non-secret settings the *containers* need as env vars.

        Currently just TZ: docker-compose loads .env via ``env_file``, so
        exporting it here means the operator sets the timezone once in the
        console and Postgres and any third-party log lines follow, with no
        compose edit.  Vulnaware's own output is driven by the ``timezone``
        setting directly and does not depend on this.
        """
        lines, keys = self._read_env_lines()
        self._merge_env_line(lines, keys, "TZ", self.get("timezone", "UTC"))
        self._write_env_lines(lines)

    def save_secrets(self) -> None:
        """Merge staged secrets into .env and chmod 600 the file.

        Every registered secret env name is scaffolded into the file — keys
        that were never configured are written as ``NAME=""`` so operators
        can see at a glance which options exist and which are still unset.
        """
        existing_lines, existing_keys = self._read_env_lines()

        # Merge staged secrets.
        for dotted_key, value in self._secrets.items():
            self._merge_env_line(
                existing_lines, existing_keys,
                _SECRET_ENV_NAMES[dotted_key], value,
            )

        # Scaffold every registered-but-absent secret as an empty entry.
        missing = [
            (dotted_key, env_name)
            for dotted_key, env_name in _SECRET_ENV_NAMES.items()
            if env_name not in existing_keys
        ]
        if missing:
            if existing_lines and not existing_lines[-1].endswith("\n"):
                existing_lines[-1] += "\n"
            existing_lines.append("# --- not yet configured (set via run_config.py) ---\n")
            for dotted_key, env_name in missing:
                # Comment on its own line: the no-dotenv fallback parser in
                # _load_dotenv_if_available does not strip inline comments.
                existing_lines.append(f"# {dotted_key}\n")
                existing_lines.append(f'{env_name}=""\n')

        self._write_env_lines(existing_lines)
        self._env_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        self._secrets.clear()

    # -- display -----------------------------------------------------------

    def show(self, section: Optional[str] = None) -> dict:
        """Return the config dict (or a sub-section) for display.

        A secret that HAS a value shows as ``***``; one that does not shows as
        ``""``.  Both are listed, so the operator still sees which secret keys
        exist — but can now tell configured from unset, which is the question
        they are actually asking before a deploy.  Masking every registered key
        unconditionally reported ``smtp_password: ***`` for an empty
        ``SMTP_PASSWORD=""`` and read as "configured".

        Non-secret values are shown verbatim.
        """
        import copy
        data = copy.deepcopy(self._data)
        for dotted_key in _SECRET_KEYS:
            try:
                # get_secret reads the environment, which is where secrets live;
                # an empty string counts as unset, matching Settings.get.
                configured = bool(self.get_secret(dotted_key))
            except Exception:
                configured = False
            try:
                _deep_set(data, dotted_key, "***" if configured else "")
            except Exception:
                pass

        if section:
            try:
                data = _deep_get(data, section)
            except KeyError:
                return {}
        return data


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

def load_settings(
    yaml_path: Optional[Path] = None,
    env_file: Optional[Path] = None,
) -> Settings:
    """Load settings from *yaml_path* (or the default) and inject secrets from
    *env_file* (or the default ``.env``).  Returns a ready :class:`Settings`."""

    yaml_path = Path(yaml_path) if yaml_path else _DEFAULT_CONFIG_YAML
    env_file = Path(env_file) if env_file else _DEFAULT_ENV_FILE

    _load_dotenv_if_available(env_file)

    if yaml_path.exists():
        with open(yaml_path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    else:
        data = {}

    return Settings(_data=data, _yaml_path=yaml_path, _env_path=env_file)
