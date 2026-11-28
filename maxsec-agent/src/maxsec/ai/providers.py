"""Model providers. Default is local-only (Ollama / llama.cpp / LM Studio / vLLM on loopback)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from maxsec.policy import is_loopback_host


class ProviderError(Exception):
    pass


class BaseProvider:
    name = "base"

    def __init__(self, endpoint: str = "", model: str = "", timeout: float = 60.0) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.timeout = timeout

    @property
    def is_local(self) -> bool:
        return is_loopback_host(urlsplit(self.endpoint).hostname)

    def complete(self, system: str, user: str) -> str:
        raise NotImplementedError

    def _post(self, url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> dict[str, Any]:
        req = urllib.request.Request(  # noqa: S310 (scheme/host validated by PolicyEngine.check_egress)
            url, data=json.dumps(body).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                return json.loads(resp.read(2_000_000).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise ProviderError(f"HTTP {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise ProviderError(type(exc).__name__) from None


class MockProvider(BaseProvider):
    """Deterministic provider for tests and the harness."""

    name = "mock"

    def __init__(self, response: str | None = None, endpoint: str = "http://127.0.0.1:0") -> None:
        super().__init__(endpoint, "mock")
        self.response = response
        self.prompts: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.prompts.append((system, user))
        if self.response is not None:
            return self.response
        return json.dumps({"summary": "Mock triage summary.", "priority": "p2", "confidence": 0.5,
                           "false_positive_likely": False})


class OllamaProvider(BaseProvider):
    name = "ollama"

    def complete(self, system: str, user: str) -> str:
        data = self._post(f"{self.endpoint}/api/generate", {
            "model": self.model, "system": system, "prompt": user, "stream": False, "format": "json",
            "options": {"temperature": 0, "num_ctx": 8192},
        })
        return str(data.get("response", ""))


class OpenAICompatibleProvider(BaseProvider):
    """llama.cpp server, LM Studio, vLLM, or (opt-in) a cloud OpenAI-compatible API."""

    name = "openai_compatible"

    def __init__(self, endpoint: str, model: str, timeout: float = 60.0, api_key_env: str | None = None) -> None:
        super().__init__(endpoint, model, timeout)
        self.api_key_env = api_key_env

    def complete(self, system: str, user: str) -> str:
        headers = {}
        if self.api_key_env:
            key = os.environ.get(self.api_key_env)
            if not key:
                raise ProviderError(f"{self.api_key_env} not set")
            headers["Authorization"] = f"Bearer {key}"
        data = self._post(f"{self.endpoint}/v1/chat/completions", {
            "model": self.model, "temperature": 0, "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }, headers)
        try:
            return str(data["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError):
            raise ProviderError("unexpected response shape") from None


def build_provider(ai_cfg: dict[str, Any]) -> BaseProvider | None:
    kind = (ai_cfg.get("provider") or "none").lower()
    timeout = float(ai_cfg.get("timeout_seconds", 60))
    if kind == "none":
        return None
    if kind == "mock":
        return MockProvider()
    if kind == "ollama":
        return OllamaProvider(ai_cfg.get("endpoint", "http://127.0.0.1:11434"), ai_cfg.get("model", ""), timeout)
    if kind == "openai_compatible":
        return OpenAICompatibleProvider(ai_cfg["endpoint"], ai_cfg.get("model", ""), timeout,
                                        ai_cfg.get("api_key_env"))
    raise ValueError(f"unknown ai provider: {kind}")
