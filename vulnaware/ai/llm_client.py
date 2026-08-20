"""Vulnaware Phase 6 — HTTP client for the Docker Model Runner.

The Model Runner exposes an OpenAI-compatible REST API at the URL configured
in ``ai.base_url``.  Under docker-compose that value is injected by the
``models:`` block as ``VULNAWARE_AI_BASE_URL`` and already ends in ``/v1``;
a hand-written config may give a bare host instead.  Both are accepted.

Only stdlib is used (urllib.request / urllib.error / json) so this module
has zero extra dependencies beyond what Phase 4 already installed.

Air-gapped by design: the request carries finding text — asset names, CVEs,
scanner descriptions — so it must never reach an outbound proxy.  This module
builds its own opener with an empty ProxyHandler rather than using
``urllib.request.urlopen``'s global one, which reads HTTP_PROXY from the
process environment at call time.
"""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.request
from typing import Optional

log = logging.getLogger("vulnaware.ai.llm_client")

_DEFAULT_TIMEOUT = 30
_DEFAULT_MAX_TOKENS = 512
_DEFAULT_TEMPERATURE = 0.3

# Qwen3 is a hybrid-thinking model.  Served with its stock chat template,
# reasoning is ON and arrives inline in `content` as <think>…</think>.  The
# request below turns it off, but a server that ignores the flag must not be
# able to leak a chain of thought into a Telegram card or a Jira ticket, so
# the block is stripped here as well.  Also matches an *unterminated* block,
# which is what a max_tokens cut-off produces.
_THINK_RE = re.compile(r"<think\b[^>]*>.*?(?:</think>|\Z)", re.DOTALL | re.IGNORECASE)


def _strip_reasoning(text: str) -> str:
    """Remove <think> blocks from *text*, including an unclosed trailing one."""
    return _THINK_RE.sub("", text).strip()


def _timing_summary(data: dict, elapsed: float) -> str:
    """One-line performance summary of a completed call.

    On CPU a call splits into two separately-tunable halves — prefill (reading
    the fact block) and decode (writing the answer) — and which one dominates
    decides whether ``ai.max_tokens`` or the prompt_builder truncation limits
    are the thing worth lowering.  Wall clock alone cannot tell them apart.

    Both sources are optional and probed, never required: ``usage`` is
    OpenAI-standard, while ``timings`` is llama.cpp's own and is what actually
    carries the split.  A server that sends neither still gets the elapsed time.
    """
    parts = ["%.1fs" % elapsed]
    prompt_n = completed_n = None

    usage = data.get("usage")
    if isinstance(usage, dict):
        prompt_n = usage.get("prompt_tokens")
        completed_n = usage.get("completion_tokens")
        if prompt_n is not None:
            parts.append("prompt=%st" % prompt_n)
        if completed_n is not None:
            parts.append("completion=%st" % completed_n)

    timings = data.get("timings")
    rate = None
    if isinstance(timings, dict):
        prefill_ms = timings.get("prompt_ms")
        decode_ms = timings.get("predicted_ms")
        if prefill_ms is not None:
            parts.append("prefill=%.0fms" % prefill_ms)
        if decode_ms is not None:
            parts.append("decode=%.0fms" % decode_ms)
        rate = timings.get("predicted_per_second")

    # Fall back to the wall clock when the server reports no decode rate.  It
    # over-counts slightly by including prefill, which is fine for the question
    # this answers: is the model fast enough to finish a batch inside the
    # dispatcher's deadline?
    if rate is None and completed_n and elapsed > 0:
        rate = completed_n / elapsed
    if rate is not None:
        parts.append("%.1f tok/s" % rate)

    return " ".join(parts)


def _chat_completions_url(base_url: str) -> str:
    """Build the /chat/completions URL from *base_url*.

    Docker Model Runner injects an endpoint that already ends in ``/v1``;
    appending another would give ``/v1/v1/chat/completions``.
    """
    base = base_url.rstrip("/")
    if base.endswith("/v1"):
        return base + "/chat/completions"
    return base + "/v1/chat/completions"


class LLMClient:
    """Minimal client for an OpenAI-compatible /v1/chat/completions endpoint.

    Parameters
    ----------
    base_url:
        Base URL of the Model Runner — either a bare host
        (``http://ai-runner:8080``) or a full OpenAI base ending in ``/v1``.
    timeout:
        HTTP timeout in seconds.  Defaults to 30.
    """

    def __init__(
        self,
        base_url: str,
        *,
        timeout: int = _DEFAULT_TIMEOUT,
    ) -> None:
        self._url = _chat_completions_url(base_url)
        self._timeout = timeout
        # Empty ProxyHandler: the model runner is a local/internal endpoint and
        # the prompt carries finding data.  urlopen()'s default opener would
        # honour HTTP_PROXY from the environment — which docker-compose loads
        # wholesale from .env — and ship that data to an external host.  Same
        # pattern as net_proxy.build_opener for a non-proxied category.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str,
        *,
        max_tokens: int = _DEFAULT_MAX_TOKENS,
        temperature: float = _DEFAULT_TEMPERATURE,
    ) -> Optional[str]:
        """Send a chat-completion request and return the assistant's text.

        Returns ``None`` on any network / HTTP / parse error, and on a response
        that is empty once reasoning is stripped.  The caller is responsible
        for the fact-only fallback.
        """
        payload = json.dumps(
            {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": temperature,
                "max_tokens": max_tokens,
                "stream": False,
                # Qwen3 and friends read this from the chat template.  Without
                # it the model spends its whole token budget reasoning and the
                # answer is truncated away.  Servers that don't know the key
                # ignore it; _strip_reasoning covers those.
                "chat_template_kwargs": {"enable_thinking": False},
            },
            ensure_ascii=False,
        ).encode("utf-8")

        req = urllib.request.Request(
            self._url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        # Timed on every path, failures included: a call that burns the whole
        # ai.timeout_seconds before erroring is exactly the one worth seeing,
        # because it spends a dispatcher's deadline without producing anything.
        started = time.perf_counter()
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            log.warning(
                "LLM HTTP error %s %s after %.1fs: %s",
                exc.code, exc.reason, time.perf_counter() - started, exc.read()[:200],
            )
            return None
        except urllib.error.URLError as exc:
            log.warning(
                "LLM connection error after %.1fs: %s",
                time.perf_counter() - started, exc.reason,
            )
            return None
        except OSError as exc:
            log.warning(
                "LLM I/O error after %.1fs: %s", time.perf_counter() - started, exc,
            )
            return None
        elapsed = time.perf_counter() - started

        try:
            data = json.loads(body)
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, json.JSONDecodeError, TypeError) as exc:
            log.warning(
                "LLM response parse error after %.1fs: %s — body=%s",
                elapsed, exc, body[:200],
            )
            return None

        log.info("LLM call: %s", _timing_summary(data, elapsed))

        # "length" means the answer hit max_tokens and was cut mid-sentence.
        # Until now only the all-reasoning case was reported, so an ordinary
        # truncation reached the validator silently — where it either survives
        # as a half-finished paragraph or is rejected for a reason that looks
        # like a hallucination rather than a budget that is too small.
        if data["choices"][0].get("finish_reason") == "length":
            log.warning(
                "LLM answer truncated at max_tokens (%d) — lower the prompt "
                "size or raise ai.max_tokens", max_tokens,
            )

        if not text:
            return None

        stripped = _strip_reasoning(text)
        if not stripped:
            # All reasoning, no answer — the classic max_tokens-too-low result.
            log.warning(
                "LLM returned only a reasoning block (%d chars) — "
                "raise ai.max_tokens or check that thinking is disabled",
                len(text),
            )
            return None
        return stripped
