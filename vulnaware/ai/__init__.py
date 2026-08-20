"""Vulnaware Phase 6 — optional AI analytical layer.

Feature-gated by ``ai.enabled`` in config.yaml (default: false).
When disabled, all outputs degrade to deterministic fact-only templates.

Entry point::

    from vulnaware.ai.analyst import VulnAnalyst
    analyst = VulnAnalyst(settings)
    text = analyst.analysis(finding_dict)   # str or None

Channels: "telegram" | "email" | "itsm"
Languages (ai.language): "en" | "ru" — governs the prompt only.  Every
message body is rendered by the calling channel's own template.

Design constraints
------------------
- LLM never originates fix facts.  All prompts inject literal facts from DB.
- Validator rejects any CVE / version / hostname absent from the input; the
  text is then dropped, not repaired.  No human gate.
- The layer only ever *adds* prose to an already-rendered deterministic body,
  so "AI disabled" and "AI unavailable" produce identical output.
- Entire layer is bypassed when ai.enabled = false.
"""
