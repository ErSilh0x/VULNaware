"""Vulnaware Phase 6 — AI prompt templates.

Jinja2 template strings for the LLM prompt, sent to the Docker Model Runner
when ai.enabled = true.  They inject all known facts as literals so the LLM
cannot hallucinate them.

**One prompt, not one per channel.**  The generated text is stored once per
finding (``finding_ai_text``) and reused by the Telegram card, the email digest
row, the Jira ticket body and the dashboard card — so a finding costs one LLM call
instead of three, and the analyst reads on the card exactly what will be sent.

There is deliberately no fallback-body template here.  The AI layer only ever
*adds* prose to a message the calling channel has already rendered, so when the
model says nothing usable the caller simply appends nothing — see
analyst.VulnAnalyst.analysis.

**The prompt is written in the output language, not translated by it.**  An
English instruction saying "write in Russian" put the English word the model
was meant to translate directly in front of it, and a 4B at Q4 resolved that
by copying it — emitting ``Вulnerability`` (Cyrillic В + Latin ulnerability)
instead of ``уязвимость``.  Each language therefore has its own templates and
its own fact-block labels, so the model has nothing in the wrong script to
echo.  Fact *values* stay in their source language: translating one would be
the model originating a fact, which the design forbids.
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# LLM Prompt — system message
# ---------------------------------------------------------------------------

SYSTEM_PROMPT_EN = (
    "You are a concise, professional cybersecurity analyst for a SOC team.\n"
    "TASK: write a brief analysis of the vulnerability described below.\n"
    "STRICT RULES:\n"
    "  1. Use ONLY the facts listed in the input.\n"
    "  2. Do NOT invent, guess, or add any CVE IDs, version numbers, package\n"
    "     names, hostnames, IP addresses, or remediation steps that are not\n"
    "     explicitly listed.\n"
    "  3. If you are uncertain about a fact, omit it.\n"
    "  4. Write in English.\n"
    "  5. Plain text only — no markdown, no HTML, no bullet points.\n"
    "  6. Do NOT name the affected host or its IP address.  They are not\n"
    "     given to you, and the reader already has them."
)

# Rule 4 is the one this file exists for.  It is scoped rather than absolute:
# CVE-2021-44228, "Apache Log4j 2.14.1" and a CVSS vector must stay Latin, so a
# blanket "Cyrillic only" would make the model mangle the identifiers instead.
SYSTEM_PROMPT_RU = (
    "Вы — лаконичный профессиональный аналитик по кибербезопасности в SOC.\n"
    "ЗАДАЧА: кратко проанализируйте описанную ниже уязвимость.\n"
    "СТРОГИЕ ПРАВИЛА:\n"
    "  1. Используйте ТОЛЬКО факты, приведённые во входных данных.\n"
    "  2. НЕ придумывайте и НЕ добавляйте идентификаторы CVE, номера версий,\n"
    "     названия пакетов, имена хостов, IP-адреса и способы устранения,\n"
    "     которых нет в списке фактов.\n"
    "  3. Если в факте есть сомнения — опустите его.\n"
    "  4. Пишите по-русски, кириллицей. Латиница допускается ТОЛЬКО для\n"
    "     идентификаторов (CVE, CWE, БДУ), названий продуктов, номеров версий\n"
    "     и векторов CVSS. НЕ смешивайте кириллицу и латиницу внутри слова.\n"
    "  5. Только обычный текст — без markdown, HTML и списков.\n"
    "  6. НЕ называйте затронутый узел и его IP-адрес. Они вам не переданы,\n"
    "     и читатель их уже знает."
)

# ---------------------------------------------------------------------------
# LLM Prompt — user message
# ---------------------------------------------------------------------------

# ``{{ fact_block }}`` is rendered by prompt_builder.build_fact_block()

ANALYSIS_PROMPT_EN = (
    "Write a 3-4 sentence professional analysis of this vulnerability.\n"
    "Cover what it is, why the exploitation status and vector matter here, and\n"
    "what the fix is.  Do not restate the score.  Plain text.  No markdown.\n"
    "Use ONLY the facts below.\n\n"
    "{{ fact_block }}\n\n"
    "Analysis (English, 3-4 sentences):"
)

ANALYSIS_PROMPT_RU = (
    "Напишите профессиональный анализ этой уязвимости в 3-4 предложениях.\n"
    "Опишите, в чём она состоит, почему здесь важны статус эксплуатации и\n"
    "вектор, и в чём заключается исправление. Не повторяйте оценку.\n"
    "Обычный текст, без markdown. Используйте ТОЛЬКО факты ниже.\n\n"
    "{{ fact_block }}\n\n"
    "Анализ (по-русски, 3-4 предложения):"
)

_SYSTEM_PROMPTS = {"en": SYSTEM_PROMPT_EN, "ru": SYSTEM_PROMPT_RU}
_ANALYSIS_PROMPTS = {"en": ANALYSIS_PROMPT_EN, "ru": ANALYSIS_PROMPT_RU}

# Labels for the fact block, per language.  The model reads these immediately
# before writing, so an English label set is a standing invitation to answer in
# English.  Keys are stable; only the rendered text differs.
FACT_LABELS = {
    "en": {
        "cve": "CVE", "name": "Name", "vendor_product": "Vendor/Product",
        "severity": "Severity", "scanner": "scanner", "cvss": "CVSS",
        "vector": "Vector", "score": "Priority score", "component": "Component",
        "flags": "Threat intel", "description": "Description",
        "kev_description": "Known exploited", "fix": "Recommended fix",
        "unknown": "UNKNOWN",
    },
    "ru": {
        "cve": "CVE", "name": "Название", "vendor_product": "Вендор/Продукт",
        "severity": "Уровень", "scanner": "сканер", "cvss": "CVSS",
        "vector": "Вектор", "score": "Приоритет", "component": "Компонент",
        "flags": "Данные об угрозах", "description": "Описание",
        "kev_description": "Известная эксплуатация", "fix": "Рекомендуемое исправление",
        "unknown": "НЕИЗВЕСТНО",
    },
}

# Threat-intel flags are named in the prompt's fact block, so these are
# live in the Russian prompt path — not leftovers of the fact-only templates.
#
# KEV stays Latin: it is CISA's catalogue name, which Russian security writing
# keeps untranslated.  The old "КЕВ" was a transliteration built from the exact
# homoglyph letters (К/K, Е/E, В/B) — the prompt was demonstrating the very
# mixed-script pattern the output then reproduced.  БДУ is genuinely a Russian
# acronym and stays Cyrillic.
FLAGS_RU = {
    "KEV": "KEV",
    "Trending": "В трендах",
    "Ransomware": "Программа-вымогатель",
    "Exploit": "Публичный эксплойт",
    "BDU": "БДУ",
}


def get_system_prompt(language: str) -> str:
    """System prompt written *in* *language* — never translated into it."""
    return _SYSTEM_PROMPTS.get(language, SYSTEM_PROMPT_EN)


def get_analysis_prompt(language: str) -> str:
    """User-message template written *in* *language*."""
    return _ANALYSIS_PROMPTS.get(language, ANALYSIS_PROMPT_EN)


def get_fact_labels(language: str) -> dict:
    """Fact-block labels for *language*, falling back to English."""
    return FACT_LABELS.get(language, FACT_LABELS["en"])

# ---------------------------------------------------------------------------
# Lookup tables used by prompt_builder.py
# ---------------------------------------------------------------------------

_LANGUAGE_NAMES = {
    "en": "English",
    "ru": "Russian",
}


def get_language_name(language: str) -> str:
    """Map language code to a human-readable name for use in prompts."""
    return _LANGUAGE_NAMES.get(language, "English")
