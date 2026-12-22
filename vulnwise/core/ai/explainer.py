"""Asks the AI about one finding and remembers the answer."""

from __future__ import annotations

import hashlib

from ..models import Finding
from ..storage import Storage
from .prompts import SYSTEM, build_prompt, read_answer, speaks_to_ai
from .providers import AIConfig, ask


def explain(finding: Finding, config: AIConfig, storage: Storage | None = None, fresh: bool = False) -> dict:
    """Returns the answer as a dict. It is stored next to the finding and never changes the evidence."""
    fixed = build_prompt(finding, marker="CODE")            # the same code always gives the same key
    key = hashlib.sha256("\n".join((config.provider, config.url, config.model, SYSTEM, fixed)).encode()).hexdigest()
    answer = None if fresh or storage is None else storage.get_answer(key)
    if answer is None:
        answer = read_answer(ask(config, build_prompt(finding)))
        answer["model"] = config.model
        if storage is not None:
            storage.save_answer(key, answer)
    return {**answer, "suspicious_text": speaks_to_ai(finding)}
