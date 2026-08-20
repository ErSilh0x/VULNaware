"""Vulnaware GLPI ITSM integration.

Entry point::

    from vulnaware.itsm_integrations.glpi.dispatcher import GlpiDispatcher

See :mod:`vulnaware.itsm_integrations.registry` for how this package is wired
into the platform-agnostic dispatch path, and ``dispatcher.py``'s module
docstring for how GLPI's v2 ("high-level") REST API maps onto the
create-then-update host-ticket model Jira and Znuny already use.

Deliberately targets GLPI's **v2** API (`/api.php/v2`, OAuth2), not the
legacy `/apirest.php` one — a live pull of this GLPI instance's own hosted
OpenAPI spec (`/api.php/v2.3.0/doc.json`), cross-checked against the vendored
PHP source, is what every field/endpoint decision in this package is based
on, not `3rdResources/ITSMs/glpi/apirest.md` (which only documents the
legacy API).
"""
