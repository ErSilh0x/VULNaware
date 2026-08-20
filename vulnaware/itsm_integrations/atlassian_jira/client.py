"""Jira REST API client — Jira Service Management.

Two APIs, because JSM needs both:

  ``/rest/servicedeskapi/…``  — creating and commenting on customer requests.
      A request created here carries a **request type**, so it lands in the
      portal and the queue and starts its SLA clock.  The platform API's
      ``/issue`` endpoint produces a work item with no request type: visible
      to agents, invisible as a service request.

  ``/rest/api/{2,3}/…``       — updating an existing ticket.  The Service Desk
      API has no update endpoint at all (no PUT/PATCH for summary,
      description or priority anywhere in its Request group), so edits have to
      go through the platform API on the same issue key.

Auth: Basic HTTP with user:api_token, identical for both.
All HTTP I/O uses stdlib urllib — no extra dependencies.
"""
from __future__ import annotations

import base64
import json
import logging
import urllib.error
import urllib.request
from typing import Any, Optional

log = logging.getLogger("vulnaware.itsm.jira.client")

_TIMEOUT = 20  # seconds


class JiraClient:
    """Thin Jira REST API wrapper.

    Parameters
    ----------
    base_url:
        Root of the Jira instance, e.g. ``https://yourorg.atlassian.net``.
    user:
        Jira account email (Cloud) or username (Server).
    api_token:
        Jira API token from .env (JIRA_API_TOKEN).  Never logged.
    api_version:
        ``3`` for Jira Cloud (ADF), ``2`` for Jira Server / DC.  Applies only
        to the platform-API calls (update / search); the Service Desk API is
        unversioned.
    opener:
        Optional ``urllib.request.OpenerDirector`` — pass
        ``net_proxy.build_opener(settings, "itsm")`` to route API calls
        through the configured outbound proxy.
    """

    def __init__(
        self,
        base_url: str,
        user: str,
        api_token: str,
        *,
        api_version: int = 3,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._user = user
        self._token = api_token
        self._ver = api_version
        self._auth_header = self._make_auth_header(user, api_token)
        self._opener = opener or urllib.request.build_opener()

    # -- Service Desk API (create + comment) -------------------------------- #

    def create_request(self, payload: dict) -> Optional[dict]:
        """POST /rest/servicedeskapi/request → ``CustomerRequestDTO`` or None.

        The response carries **``issueKey``**, not the platform API's ``key``.
        """
        return self._request("POST", "/rest/servicedeskapi/request", body=payload)

    def add_request_comment(
        self, issue_key: str, text: str, *, public: bool = False,
    ) -> bool:
        """POST a comment onto a customer request.

        ``public=False`` files it as an internal note: agents see it, the
        customer portal does not.  Vulnerability detail should not be pushed
        into a customer-visible comment stream by default.

        Body is plain text — the Service Desk API takes wiki markup here, not
        ADF, whatever the platform ``api_version`` is.
        """
        result = self._request(
            "POST",
            f"/rest/servicedeskapi/request/{issue_key}/comment",
            body={"body": text, "public": public},
        )
        return result is not None

    def get_service_desks(self) -> list:
        """Every service desk on the instance (paged)."""
        return self._paged("/rest/servicedeskapi/servicedesk")

    def get_request_types(self, service_desk_id) -> list:
        """Every request type on *service_desk_id* (paged)."""
        return self._paged(
            f"/rest/servicedeskapi/servicedesk/{service_desk_id}/requesttype"
        )

    def _paged(self, path: str, *, limit: int = 50, max_pages: int = 100) -> list:
        """Collect every page of a JSM paged response.

        JSM pages at 50 by default and reports ``isLastPage``.  Reading only
        the first page would silently miss request types on any service desk
        with more than 50 of them — and the failure would look like "that
        request type does not exist", which is the opposite of the truth.

        *max_pages* is a runaway guard: a malformed response that never sets
        ``isLastPage`` must not loop forever inside a scheduled job.
        """
        out: list = []
        start = 0
        for _ in range(max_pages):
            sep = "&" if "?" in path else "?"
            page = self._request("GET", f"{path}{sep}start={start}&limit={limit}")
            if not page:
                break
            values = page.get("values") or []
            out.extend(values)
            if page.get("isLastPage", True) or not values:
                break
            start += len(values)
        return out

    # -- Platform API (update + search) ------------------------------------- #

    def update_issue(self, issue_key: str, payload: dict) -> bool:
        """PUT /rest/api/{ver}/issue/{key} → True on success."""
        result = self._request(
            "PUT", f"/rest/api/{self._ver}/issue/{issue_key}", body=payload, expect_body=False
        )
        return result is not None

    def get_issue(self, issue_key: str) -> Optional[dict]:
        """GET /rest/api/{ver}/issue/{key} → issue dict or None."""
        return self._request("GET", f"/rest/api/{self._ver}/issue/{issue_key}")

    def search_issues(self, jql: str, max_results: int = 50) -> list:
        """POST /rest/api/{ver}/search → list of issue dicts."""
        payload = {"jql": jql, "maxResults": max_results, "fields": ["summary", "labels", "status"]}
        result = self._request("POST", f"/rest/api/{self._ver}/search", body=payload)
        if result is None:
            return []
        return result.get("issues", [])

    # -- Helpers ------------------------------------------------------------ #

    @property
    def api_version(self) -> int:
        return self._ver

    @staticmethod
    def _make_auth_header(user: str, token: str) -> str:
        raw = f"{user}:{token}".encode("utf-8")
        return "Basic " + base64.b64encode(raw).decode("ascii")

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: Optional[dict] = None,
        expect_body: bool = True,
    ) -> Optional[Any]:
        url = self._base + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": self._auth_header,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with self._opener.open(req, timeout=_TIMEOUT) as resp:
                if not expect_body:
                    return {}
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            try:
                err = json.loads(exc.read().decode("utf-8"))
            except Exception:
                err = {}
            log.error(
                "jira.%s %s → HTTP %s: %s",
                method, path, exc.code,
                err.get("errorMessages") or err.get("message") or str(exc),
            )
            return None
        except Exception as exc:
            log.error("jira.%s %s error: %s", method, path, exc)
            return None
