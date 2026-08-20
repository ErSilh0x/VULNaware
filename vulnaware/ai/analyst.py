"""Vulnaware Phase 6 — VulnAnalyst: the AI enrichment entry point.

Usage (from any Phase 4/5 module)::

    from vulnaware.ai.analyst import VulnAnalyst

    analyst = VulnAnalyst(settings)
    text = analyst.analysis(finding_dict)   # str or None

Normally called by the ``ai_enrich`` job, which stores the result in
``finding_ai_text``; the send paths and the dashboard card read that row rather
than calling here.  The one exception is a manual dashboard send on a cold
cache, which generates inline under a short timeout.

When ``ai.enabled = false`` (the default) this returns ``None`` immediately
and never touches the network — zero latency, zero risk.

When enabled, the flow is:
  1. Render system prompt + user prompt (facts injected as literals).
  2. POST to Docker Model Runner (/v1/chat/completions).
  3. Run the hallucination validator on the LLM output.
  4. If the validator rejects, log and return None.
  5. Any exception → log and return None.  Never raises to caller.

``analysis`` returns text-or-nothing rather than a rendered message because
every consumer *augments* output it has already rendered — the Telegram card,
the email digest row, the Jira ticket body, the dashboard card.  The facts are the
consumer's template's job; this layer only ever adds prose on top, so "no AI"
and "AI unavailable" are the same thing to it: nothing to append.

One text serves all four.  The prompt therefore carries no asset identifiers,
which is what lets a single stored row be safe on a channel that hides assets
and one that does not.

Design constraints
------------------
- LLM never originates fix facts.
- No AI in the scoring path (Phase 3).
- Bounded-autonomous: auto-ships AI text but auto-drops bad output.
- air-gapped: Docker Model Runner, no external network calls.
"""
from __future__ import annotations

import logging
import time
from typing import Optional

log = logging.getLogger("vulnaware.ai.analyst")

_DEFAULT_MAX_TOKENS = 512
_DEFAULT_TEMPERATURE = 0.3

# Consecutive failures that trip the breaker.  Not a setting: the number that
# matters is the per-run call cap, which is.  Three is enough to tell a hung
# runner from one slow response without burning 3 x ai.timeout_seconds twice.
_BREAKER_THRESHOLD = 3


class AIBudget:
    """Per-run cap on LLM calls, with a circuit breaker and an optional clock.

    One LLM call per finding is real latency: a 60-row digest is 60 serial
    calls, and if the runner hangs, each one burns the full
    ``ai.timeout_seconds`` before giving up — half an hour of a notify job
    doing nothing.  Enrichment is optional by design, so it yields rather
    than delaying the send it is supposed to decorate.

    Three independent limits, because they catch different failures:

    - **max_calls** — how much work one run may do at all.
    - **threshold** — consecutive useless responses before giving up.  This
      catches a *dead* runner.
    - **deadline_seconds** — wall clock.  This catches a runner that is alive
      but slow, which the breaker cannot see: 50 successful calls at 8 s each
      is seven minutes of a caller waiting, with nothing "failing".  Callers
      with someone waiting on them set it; a background pass leaves it None.

    Not thread-safe, and deliberately so: one budget belongs to one run, and
    the runs are serialised by an advisory lock.
    """

    def __init__(
        self,
        max_calls: int,
        threshold: int = _BREAKER_THRESHOLD,
        *,
        deadline_seconds: Optional[float] = None,
        clock=time.monotonic,
    ) -> None:
        self._remaining = max(0, int(max_calls))
        self._threshold = threshold
        self._consecutive_failures = 0
        self._clock = clock
        self._deadline = (
            None if deadline_seconds is None else clock() + float(deadline_seconds)
        )
        self.calls = 0
        self.tripped = False
        self.exhausted = False
        self.expired = False

    def allow(self) -> bool:
        """True while the run may still spend an LLM call."""
        if self.tripped or self._remaining <= 0:
            return False
        if self._deadline is not None and self._clock() >= self._deadline:
            if not self.expired:
                self.expired = True
                log.info(
                    "AI time budget spent after %d call(s) — the rest of this "
                    "batch proceeds without enrichment",
                    self.calls,
                )
            return False
        return True

    def spend(self) -> None:
        """Charge one call against the budget."""
        self._remaining -= 1
        self.calls += 1
        if self._remaining <= 0 and not self.exhausted:
            self.exhausted = True
            log.info(
                "AI call budget spent after %d calls — remaining findings "
                "send without enrichment (raise ai.max_calls_per_run)",
                self.calls,
            )

    def record(self, produced_text: bool) -> None:
        """Report whether the call produced usable text, for the breaker."""
        if produced_text:
            self._consecutive_failures = 0
            return
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._threshold and not self.tripped:
            self.tripped = True
            log.warning(
                "AI layer produced nothing %d times in a row — skipping "
                "enrichment for the rest of this run",
                self._consecutive_failures,
            )


class VulnAnalyst:
    """Optional AI enrichment layer.

    Parameters
    ----------
    settings:
        A :class:`~vulnaware.config.Settings` instance (or any object with a
        ``.get(key, default)`` method).  Passing ``None`` is valid and results
        in ai.enabled = False behaviour.
    timeout_override:
        Cap the per-request HTTP timeout below ``ai.timeout_seconds``, for
        callers with a user waiting.  Never raises it above the setting.
    """

    def __init__(self, settings=None, *, timeout_override: Optional[int] = None) -> None:
        def _g(key: str, default=None):
            if settings is None:
                return default
            return settings.get(key, default)

        from vulnaware.config import setting_truthy
        # setting_truthy: a hand-edited config.yaml can hold enabled: "false";
        # bool() would turn AI on and stall every render on the LLM timeout.
        self._enabled: bool = setting_truthy(_g("ai.enabled", False))
        self._language: str = str(_g("ai.language", "en")).lower()
        self._model: str = str(_g("ai.model", "ai/qwen3:4B-UD-Q4_K_XL"))
        self._base_url: str = str(_g("ai.base_url", "http://ai-runner:8080"))
        self._max_tokens: int = int(_g("ai.max_tokens", _DEFAULT_MAX_TOKENS))
        self._temperature: float = float(_g("ai.temperature", _DEFAULT_TEMPERATURE))
        self._timeout: int = int(_g("ai.timeout_seconds", 30))
        # A caller with a user waiting on it (the dashboard buttons) may cap
        # the wait below the configured one.  Never above: the setting is the
        # operator's ceiling.
        if timeout_override is not None:
            self._timeout = min(self._timeout, int(timeout_override))

        self._client: Optional[object] = None
        if self._enabled:
            from vulnaware.ai.llm_client import LLMClient
            self._client = LLMClient(self._base_url, timeout=self._timeout)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analysis(self, finding: dict) -> Optional[str]:
        """Validated LLM prose, or ``None`` when there is nothing to add.

        ``None`` is returned when ``ai.enabled`` is false, the LLM is
        unreachable or returns nothing, the validator rejects the output, or
        anything raises.  Never raises.

        One text serves every consumer — the Telegram card, the email digest
        row, the Jira ticket body and the dashboard card read the same stored
        row (``finding_ai_text``), so there is no per-channel variant and no
        channel argument.

        The prompt carries no asset identifiers at all (see
        prompt_builder.build_fact_block), which is what makes one stored text
        safe on channels that disagree about ``hide_assets``.  Callers do not
        need to redact before calling.

        Parameters
        ----------
        finding:
            Dict with keys matching ORM column names (cve, severity,
            priority_score, vulnerable_component, description, patch/how_to_fix,
            is_kev, is_trending, known_ransomware, has_exploit, bdu_ids) plus
            the feed-joined context (nvd_description, nvd_severity, cvss_vector,
            kev_name, kev_description, vendor_project, product).
        """
        if not self._enabled:
            return None
        try:
            return self._llm_text(finding)
        except Exception as exc:
            log.error(
                "AI analysis failed for %s: %s — omitting",
                finding.get("cve", "?"), exc,
            )
            return None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _llm_text(self, finding: dict) -> Optional[str]:
        """Call the LLM and validate the result.  Returns None if unusable."""
        from vulnaware.ai.prompt_builder import build_system_prompt, build_user_prompt
        from vulnaware.ai.validator import find_mixed_script_words, validate

        system = build_system_prompt(self._language)
        user = build_user_prompt(finding, self._language)

        raw = self._client.complete(  # type: ignore[union-attr]
            system,
            user,
            self._model,
            max_tokens=self._max_tokens,
            temperature=self._temperature,
        )

        if raw is None:
            log.info("LLM returned None for %s", finding.get("cve", "?"))
            return None

        # Reported, not rejected and not repaired.  The prompt being written in
        # the output language is what fixes this; the log is how you find out
        # whether any residue survives that, and therefore whether it is worth
        # paying a rejection (a discarded paragraph plus a regeneration next
        # pass) to catch it.  See validator.find_mixed_script_words.
        mixed = find_mixed_script_words(raw)
        if mixed:
            log.warning(
                "AI output mixes scripts within a word for %s: %s — "
                "the model is code-switching; check ai.language and the prompt",
                finding.get("cve", "?"), ", ".join(mixed[:5]),
            )

        ok, reason = validate(raw, finding)
        if not ok:
            log.warning(
                "AI validator rejected output for %s: %s",
                finding.get("cve", "?"), reason,
            )
            return None

        return raw.strip()
