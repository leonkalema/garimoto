"""LLM provider abstraction.

The planner needs a text-in, text-out model. This hides which provider supplies
it. The deterministic provider needs no key and returns nothing (the planner
falls back to its built-in strategy). The real providers import their SDK lazily
so the core never depends on them.

Set a key in the environment:
  ANTHROPIC_API_KEY for provider "anthropic"
  OPENAI_API_KEY   for provider "openai"
Ollama needs a local server, no key.
"""

from __future__ import annotations

import json
import os
from typing import Protocol

from ..config import LLMConfig


class ChatLLM(Protocol):
    def complete(self, system: str, user: str) -> str: ...

    @property
    def name(self) -> str: ...

    def token_estimate(self) -> int: ...


class DeterministicLLM:
    """No model. Signals the planner to use its built-in strategy."""

    name = "deterministic"

    def complete(self, system: str, user: str) -> str:
        return ""

    def token_estimate(self) -> int:
        return 0


class AnthropicLLM:  # pragma: no cover - needs key and network
    def __init__(self, cfg: LLMConfig) -> None:
        try:
            import anthropic  # type: ignore
        except ImportError as exc:
            raise RuntimeError("anthropic not installed. pip install garimoto[anthropic]") from exc
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set")
        self._client = anthropic.Anthropic(api_key=key)
        self._model = cfg.planner_model or cfg.model or "claude-sonnet-4-5"
        self._tokens = 0

    name = "anthropic"

    def complete(self, system: str, user: str) -> str:
        msg = self._client.messages.create(
            model=self._model,
            max_tokens=1024,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        self._tokens += getattr(msg.usage, "input_tokens", 0) + getattr(msg.usage, "output_tokens", 0)
        return "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")

    def token_estimate(self) -> int:
        return self._tokens


class OpenAILLM:  # pragma: no cover - needs key and network
    def __init__(self, cfg: LLMConfig) -> None:
        try:
            import openai  # type: ignore
        except ImportError as exc:
            raise RuntimeError("openai not installed. pip install garimoto[openai]") from exc
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            raise RuntimeError("OPENAI_API_KEY is not set")
        self._client = openai.OpenAI(api_key=key)
        self._model = cfg.planner_model or cfg.model or "gpt-4o"
        self._tokens = 0

    name = "openai"

    def complete(self, system: str, user: str) -> str:
        resp = self._client.chat.completions.create(
            model=self._model,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        self._tokens += getattr(resp.usage, "total_tokens", 0) or 0
        return resp.choices[0].message.content or ""

    def token_estimate(self) -> int:
        return self._tokens


class OllamaLLM:  # pragma: no cover - needs local server
    def __init__(self, cfg: LLMConfig) -> None:
        import urllib.request  # stdlib, no extra needed

        self._urllib = urllib.request
        self._host = cfg.ollama_host.rstrip("/")
        self._model = cfg.planner_model or cfg.model or "llama3.1"
        self._tokens = 0

    name = "ollama"

    def complete(self, system: str, user: str) -> str:
        body = json.dumps({
            "model": self._model,
            "system": system,
            "prompt": user,
            "stream": False,
        }).encode()
        req = self._urllib.Request(
            f"{self._host}/api/generate", data=body, headers={"Content-Type": "application/json"}
        )
        with self._urllib.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read())
        return data.get("response", "")

    def token_estimate(self) -> int:
        return self._tokens


def build_llm(cfg: LLMConfig) -> ChatLLM:
    provider = cfg.provider.lower()
    if provider == "deterministic":
        return DeterministicLLM()
    if provider == "anthropic":
        return AnthropicLLM(cfg)
    if provider == "openai":
        return OpenAILLM(cfg)
    if provider == "ollama":
        return OllamaLLM(cfg)
    raise ValueError(f"unknown LLM provider: {cfg.provider}")
