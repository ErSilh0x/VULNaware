"""Vulnaware osTicket ITSM integration.

Entry point::

    from vulnaware.itsm_integrations.osTicket.dispatcher import OsTicketDispatcher

See :mod:`vulnaware.itsm_integrations.registry` for how this package is
wired into the platform-agnostic dispatch path, and ``dispatcher.py``'s
module docstring for why osTicket is "one ticket per host, ever" rather than
Jira's create-then-update model.
"""
