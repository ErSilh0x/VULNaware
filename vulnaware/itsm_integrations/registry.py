"""ITSM platform registry — the single place that knows a platform exists.

Adding a new ITSM platform (GLPI, iTop, OTOBO, Zammad, Znuny, …) should touch
**only** this file plus the new platform's own package:

    1. Fill in vulnaware/itsm_integrations/<platform>/{client,payload_builder,
       dispatcher}.py.  The dispatcher class exposes __init__(session, settings),
       run() -> ITSMResult and push_host_now(identity_fp, actor) -> str, reusing
       ITSMResult from vulnaware.itsm_integrations.base.
    2. Add one ITSMPlatform(...) entry to PLATFORMS below.
    3. Add the matching itsm.<key> sub-block to config.yaml with enabled: false.
    4. Write tests/test_itsm_<platform>.py — tests/test_itsm_registry.py already
       covers the registry wiring itself.
    5. Write docs/itsm_<platform>.md and link it from README.md.

Nothing in scheduling/jobs.py, dashboard/routes/actions.py, scheduling/worker.py,
config.py or _macros.html names a platform — they all go through this registry
and vulnaware.itsm_integrations.get_dispatcher().  That is the point: those
files, and the meta-tests that walk them, do not grow a new branch per platform.

Validators are named by the STRING name of a ``_v_*`` function in
vulnaware.config (e.g. ``"_v_bool"``), not passed as callables.  That keeps this
module import-light (stdlib only) so vulnaware.config can import PLATFORMS at
module scope with no import cycle; config.py resolves the names against its own
globals() when it merges the registry in.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ITSMPlatform:
    """One entry in the ITSM platform registry.

    key:
        The itsm.<key> config sub-block name, e.g. "osTicket".  Matched
        case-insensitively wherever an operator or .env supplies a platform
        name.
    module:
        Fully-qualified dotted path to the dispatcher module.
    dispatcher:
        Class name inside *module* implementing run() / push_host_now().
    validators:
        {dotted_key: "_v_xxx"} — validator function NAME from vulnaware.config,
        merged into config._VALIDATORS.  Every key must start with
        "itsm.<key>." (enforced by tests/test_itsm_registry.py).
    secrets:
        {dotted_key: ENV_VAR_NAME} — merged into config._SECRET_ENV_NAMES /
        config._SECRET_KEYS.  Secrets deliberately get no validators entry
        here, matching itsm.jira.api_token: unvalidated secrets are still
        listed (masked) by config.setting_registry().
    help:
        {dotted_key: "one-line description"} — merged into
        config._SETTING_HELP, powers the console's `settings` command.
    """

    key: str
    module: str
    dispatcher: str
    validators: dict = field(default_factory=dict)
    secrets: dict = field(default_factory=dict)
    help: dict = field(default_factory=dict)


JIRA = ITSMPlatform(
    key="jira",
    module="vulnaware.itsm_integrations.atlassian_jira.dispatcher",
    dispatcher="JiraDispatcher",
    validators={
        "itsm.jira.enabled": "_v_bool",
        "itsm.jira.base_url": "_v_str_allow_empty",
        "itsm.jira.project_key": "_v_str_allow_empty",
        "itsm.jira.user": "_v_str_allow_empty",          # secret
        "itsm.jira.api_version": "_v_int_positive",
        "itsm.jira.request_type": "_v_str_allow_empty",
    },
    secrets={
        "itsm.jira.user": "JIRA_USER",
        "itsm.jira.api_token": "JIRA_API_TOKEN",
    },
    help={
        "itsm.jira.enabled": "Enable ticketing into Jira Service Management",
        "itsm.jira.base_url": "Jira base URL, e.g. https://org.atlassian.net",
        "itsm.jira.project_key": "Jira project key for new tickets",
        "itsm.jira.user": "Jira account (email) the API token belongs to",
        "itsm.jira.api_token": "Jira API token",
        "itsm.jira.request_type": "JSM request type NAME for new tickets (as shown in the portal)",
        "itsm.jira.api_version": "3 = Jira Cloud (ADF), 2 = Server/Data Center (update path only)",
    },
)

OSTICKET = ITSMPlatform(
    key="osTicket",
    module="vulnaware.itsm_integrations.osTicket.dispatcher",
    dispatcher="OsTicketDispatcher",
    validators={
        "itsm.osTicket.enabled": "_v_bool",
        "itsm.osTicket.base_url": "_v_str_allow_empty",
        "itsm.osTicket.from_name": "_v_str_allow_empty",
        "itsm.osTicket.from_email": "_v_not_local_email",
        "itsm.osTicket.topic_id": "_v_str_allow_empty",
        "itsm.osTicket.priority_ids": "_v_str_allow_empty",
    },
    secrets={
        "itsm.osTicket.api": "OSTICKET_API_KEY",
    },
    help={
        "itsm.osTicket.enabled": "Enable ticketing into osTicket",
        "itsm.osTicket.base_url": "osTicket base URL, e.g. http://helpdesk.corp:8081",
        "itsm.osTicket.api": "osTicket API key (Admin > Manage > API Keys); must be bound to this host's source IP",
        "itsm.osTicket.from_name": "Submitter name new tickets are opened as",
        "itsm.osTicket.from_email": "Submitter email new tickets are opened as; stays constant across runs. Must NOT be a .local/localhost domain — osTicket rejects it server-side ('Incomplete client information')",
        "itsm.osTicket.topic_id": "Help topic id for new tickets; empty = osTicket default",
        "itsm.osTicket.priority_ids": "Optional severity=priorityId pairs, e.g. critical=4,high=3,medium=2,low=1,info=1; empty = osTicket default. A bare number with no '=' is silently dropped as malformed",
    },
)

ZNUNY = ITSMPlatform(
    key="znuny",
    module="vulnaware.itsm_integrations.znuny.dispatcher",
    dispatcher="ZnunyDispatcher",
    validators={
        "itsm.znuny.enabled": "_v_bool",
        "itsm.znuny.base_url": "_v_str_allow_empty",
        "itsm.znuny.webservice": "_v_str_allow_empty",
        "itsm.znuny.queue": "_v_str_allow_empty",
        "itsm.znuny.state": "_v_str_allow_empty",
        "itsm.znuny.type": "_v_str_allow_empty",
        "itsm.znuny.customer_user": "_v_str_allow_empty",
        "itsm.znuny.priority_names": "_v_str_allow_empty",
        "itsm.znuny.tls_ca_path": "_v_str_allow_empty",
        "itsm.znuny.tls_verify": "_v_bool",
        "itsm.znuny.tls_check_hostname": "_v_bool",
        # Also a secret (below) — same pattern as itsm.jira.user: the login
        # name is not sensitive enough to hide from `settings`, but it still
        # lives in .env like the password so both credentials rotate together.
        "itsm.znuny.user": "_v_str_allow_empty",
    },
    secrets={
        "itsm.znuny.user": "ZNUNY_USER",
        "itsm.znuny.password": "ZNUNY_PASSWORD",
    },
    help={
        "itsm.znuny.enabled": "Enable ticketing into Znuny",
        "itsm.znuny.base_url": "Znuny base URL, e.g. https://znuny.corp:8443",
        "itsm.znuny.webservice": "Name the GenericInterface web service was imported under (Admin > Web Services), e.g. GenericTicketConnectorREST",
        "itsm.znuny.user": "Znuny agent login (UserLogin) tickets are created/updated as",
        "itsm.znuny.password": "Znuny agent password",
        "itsm.znuny.queue": "Queue name new tickets are filed into",
        "itsm.znuny.state": "State name for new tickets, e.g. new",
        "itsm.znuny.type": "Optional ticket Type name; empty = Znuny default. Only required at all if the target Znuny has the Ticket::Type SysConfig option on",
        "itsm.znuny.customer_user": "Required — Znuny rejects ticket creation without it. Any syntactically valid email works and does not need to be a real registered Znuny customer, EXCEPT stock Znuny's default CheckEmailInvalidAddress SysConfig regex rejects anything @example.<tld> — root@localhost is on Znuny's own default bypass allowlist (CheckEmailValidAddress) and is the safest default",
        "itsm.znuny.priority_names": "Optional severity=PriorityName pairs, e.g. critical=4 high,high=4 high,medium=3 normal. Priority is required by Znuny for every ticket; a severity not covered here (or an empty setting) falls back to '3 normal', one of Znuny's stock priority names. A bare token with no '=' is silently dropped as malformed",
        "itsm.znuny.tls_ca_path": "PEM file or dir of PEMs trusted for the Znuny TLS certificate (adds to system store)",
        "itsm.znuny.tls_verify": "Verify the Znuny server certificate (false = accept any, still encrypted)",
        "itsm.znuny.tls_check_hostname": "Check the Znuny certificate matches the hostname (chain is still verified either way)",
    },
)

GLPI = ITSMPlatform(
    key="glpi",
    module="vulnaware.itsm_integrations.glpi.dispatcher",
    dispatcher="GlpiDispatcher",
    validators={
        "itsm.glpi.enabled": "_v_bool",
        "itsm.glpi.base_url": "_v_str_allow_empty",
        "itsm.glpi.entities_id": "_v_int_non_negative_or_empty",
        "itsm.glpi.itilcategories_id": "_v_int_non_negative_or_empty",
        "itsm.glpi.type": "_v_str_allow_empty",
        "itsm.glpi.urgency_names": "_v_str_allow_empty",
        "itsm.glpi.tls_ca_path": "_v_str_allow_empty",
        "itsm.glpi.tls_verify": "_v_bool",
        "itsm.glpi.tls_check_hostname": "_v_bool",
        # Also a secret (below) — same pattern as itsm.jira.user / itsm.znuny.user:
        # not sensitive enough to hide from `settings`, but lives in .env like
        # the password so both credentials rotate together.
        "itsm.glpi.user": "_v_str_allow_empty",
    },
    secrets={
        "itsm.glpi.client_id": "GLPI_CLIENT_ID",
        "itsm.glpi.client_secret": "GLPI_CLIENT_SECRET",
        "itsm.glpi.user": "GLPI_USER",
        "itsm.glpi.password": "GLPI_PASSWORD",
    },
    help={
        "itsm.glpi.enabled": "Enable ticketing into GLPI",
        "itsm.glpi.base_url": "GLPI base URL, e.g. https://glpi.corp:8440",
        "itsm.glpi.client_id": "OAuth client id (Setup > OAuth clients), password grant must be allowed on it",
        "itsm.glpi.client_secret": "OAuth client secret",
        "itsm.glpi.user": "GLPI account tickets are created/updated as (OAuth password-grant username)",
        "itsm.glpi.password": "GLPI account password",
        "itsm.glpi.entities_id": "Optional entity id new tickets are filed into (sent as the GLPI-Entity header); empty = the account's own default entity",
        "itsm.glpi.itilcategories_id": "Optional ITIL category id for new tickets; empty = GLPI default (uncategorized)",
        "itsm.glpi.type": "Ticket type: incident or request; empty/unrecognised falls back to incident",
        "itsm.glpi.urgency_names": "Optional severity=urgency pairs (1-5), e.g. critical=5,high=4,medium=3,low=2,info=1; empty or an uncovered severity falls back to 3 (Medium). Priority itself is left to GLPI's own urgency x impact computation. A bare token with no '=' is silently dropped as malformed",
        "itsm.glpi.tls_ca_path": "PEM file or dir of PEMs trusted for the GLPI TLS certificate (adds to system store)",
        "itsm.glpi.tls_verify": "Verify the GLPI server certificate (false = accept any, still encrypted)",
        "itsm.glpi.tls_check_hostname": "Check the GLPI certificate matches the hostname (chain is still verified either way)",
    },
)

PLATFORMS: tuple = (JIRA, OSTICKET, ZNUNY, GLPI)


def platform_for(key: str):
    """Return the ITSMPlatform matching *key* case-insensitively, or None."""
    if not key:
        return None
    wanted = str(key).strip().lower()
    for p in PLATFORMS:
        if p.key.lower() == wanted:
            return p
    return None


def platform_keys() -> tuple:
    """Config sub-block spellings of every registered platform, in order."""
    return tuple(p.key for p in PLATFORMS)
