"""Vulnaware Phase 6 — end-to-end smoke test for the AI layer.

    python -m vulnaware.ai.smoke

Loads the real settings, builds the real prompt from a synthetic finding, calls
the model through :class:`~vulnaware.ai.llm_client.LLMClient`, and runs the
hallucination validator on what comes back.  Prints the accepted text, or the
exact reason it was rejected.

Sends nothing to Telegram, email or Jira, and touches no database — this is the
one place to confirm the model runner is actually wired up before trusting a
real dispatch run.  Exit code is 0 on success, 1 on any failure, so it can be
used as a healthcheck.
"""
from __future__ import annotations

# A finding chosen so the validator has something to bite on: a real CVE, a
# component with a version, an FQDN, and a fix naming a *different* version.
# If the model invents anything, it will almost certainly be one of these.
_SAMPLE = {
    "cve": "CVE-2021-44228",
    "severity": "high",
    "priority_score": 13.5,
    # Asset fields are present on purpose: the fact block must drop them.  If
    # any of these show up in the printed prompt, the redaction guarantee that
    # lets one stored text serve every channel is broken.
    "asset_key": "gateway.example.com|10.0.0.1",
    "ip": "10.0.0.1",
    "hostname": "gateway",
    "fqdn": "gateway.example.com",
    "vulnerable_component": "Apache Log4j 2.14.1",
    "description": "scanner one-liner that NVD should outrank",
    "patch": "Update to Apache Log4j 2.17.1 or later.",
    # Feed-sourced context, as the ai_enrich loader supplies it.
    "nvd_description": (
        "Apache Log4j2 JNDI features used in configuration, log messages and "
        "parameters do not protect against attacker-controlled LDAP and other "
        "JNDI related endpoints."
    ),
    "nvd_severity": "critical",
    "cvss_score": 10.0,
    "cvss_version": "3.1",
    "cvss_source": "nvd",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "kev_name": "Apache Log4j2 Deserialization of Untrusted Data",
    "kev_description": "Actively exploited in the wild since December 2021.",
    "vendor_project": "Apache",
    "product": "Log4j2",
    "is_kev": True,
    "is_trending": False,
    "known_ransomware": True,
    "has_exploit": True,
    "bdu_ids": [],
}

_ASSET_TOKENS = ("gateway.example.com", "10.0.0.1", "gateway")


def _fail(msg: str) -> int:
    print("FAIL: {}".format(msg))
    return 1


def main(argv=None) -> int:
    from vulnaware.config import load_settings, setting_truthy
    from vulnaware.ai.analyst import VulnAnalyst
    from vulnaware.ai.prompt_builder import (
        build_fact_block, build_system_prompt, build_user_prompt,
    )
    from vulnaware.ai.validator import validate

    settings = load_settings()

    if not setting_truthy(settings.get("ai.enabled", False)):
        print(
            "ai.enabled is false — the layer is off and every message sends "
            "without AI prose.\nTurn it on with: python run_config.py → "
            "set ai.enabled true → save"
        )
        return 1

    analyst = VulnAnalyst(settings)
    print("model     : {}".format(analyst._model))
    print("endpoint  : {}".format(analyst._client._url))  # type: ignore[union-attr]
    print("language  : {}".format(analyst._language))
    print("timeout   : {}s".format(analyst._timeout))
    print("-" * 68)

    fact_block = build_fact_block(_SAMPLE, analyst._language)
    print("FACT BLOCK (what the model is given):")
    print(fact_block)
    print("-" * 68)

    leaked = [t for t in _ASSET_TOKENS if t in fact_block]
    if leaked:
        return _fail(
            "asset identifiers reached the prompt: {}.\n"
            "  One stored text is reused by channels that hide assets and "
            "channels\n  that do not, so the host must never be injected. "
            "See prompt_builder.".format(", ".join(leaked))
        )
    print("redaction : OK — no asset identifier in the prompt")

    system = build_system_prompt(analyst._language)
    user = build_user_prompt(_SAMPLE, analyst._language)
    print("-" * 68)

    raw = analyst._client.complete(  # type: ignore[union-attr]
        system, user, analyst._model,
        max_tokens=analyst._max_tokens,
        temperature=analyst._temperature,
    )

    if raw is None:
        return _fail(
            "no usable response from the model runner.\n"
            "  Either it is unreachable (check ai.base_url and that Docker\n"
            "  Model Runner is enabled), or it returned only a reasoning\n"
            "  block — see the log line above and docs/ai.md."
        )

    print("RAW RESPONSE ({} chars):".format(len(raw)))
    print(raw)
    print("-" * 68)

    if "<think" in raw.lower():
        return _fail(
            "response still contains a <think> block after stripping — "
            "the reasoning guard in llm_client.py did not match this server's "
            "format.  Do not enable AI until this is fixed."
        )

    ok, reason = validate(raw, _SAMPLE)
    if not ok:
        print("VALIDATOR: REJECTED — {}".format(reason))
        print(
            "\nThis is the layer working as designed: the text is discarded "
            "and the\nmessage would send without it.  A rejection now and "
            "then is normal;\nconsistent rejection means the model is a poor "
            "fit or the prompt needs work."
        )
        return 1

    print(
        "VALIDATOR: PASSED — the ai_enrich job would store this text, and the "
        "Telegram\ncard, the email digest, the Jira ticket body and the dashboard "
        "card would all\nshow it."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
