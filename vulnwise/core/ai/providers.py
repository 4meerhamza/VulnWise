"""Talks to an AI model: Ollama on this computer, or an online service with the user's own key.

Most services accept the same request format ("OpenAI-compatible"), so one function is enough for
all of them. Only the address, the model name and the key are different.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

from .prompts import SCHEMA, SYSTEM


@dataclass(frozen=True)
class Provider:
    title: str
    url: str
    model: str                # a sensible first choice; model names change often
    online: bool              # does code leave this computer?
    needs_key: bool
    key_page: str = ""
    note: str = ""


PROVIDERS: dict[str, Provider] = {
    "off": Provider("No AI", "", "", False, False),
    "ollama": Provider(
        "Ollama (free, on this computer)", "http://localhost:11434", "qwen3.5:9b", False, False,
        "https://ollama.com/download",
        "Your code stays on this computer. Install Ollama, then download a model with: ollama pull qwen3.5:9b"),
    "gemini": Provider(
        "Google Gemini (free key)", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-3.8-flash",
        True, True, "https://aistudio.google.com/apikey",
        "Google may use data from the free plan to improve its products. Use it only for code you may share."),
    "groq": Provider(
        "Groq (free key)", "https://api.groq.com/openai/v1", "openai/gpt-oss-120b", True, True,
        "https://console.groq.com/keys", "The free plan has a daily limit."),
    "openai": Provider(
        "OpenAI (paid key)", "https://api.openai.com/v1", "", True, True, "https://platform.openai.com/api-keys",
        "You pay OpenAI for each request."),
    "custom": Provider(
        "Other server (OpenAI-compatible)", "", "", True, False, "",
        "For example LM Studio or a server of your company. Enter the address up to and including /v1."),
}


class AIError(Exception):
    """A problem that the user can read and act on."""


@dataclass(frozen=True)
class AIConfig:
    provider: str
    model: str
    url: str
    key: str = ""

    @property
    def host(self) -> str:
        return urlparse(self.url).hostname or ""

    @property
    def is_encrypted(self) -> bool:
        return self.url.lower().startswith("https://")

    @property
    def is_local(self) -> bool:
        return self.host in ("localhost", "127.0.0.1", "::1")


def server_of(url: str) -> str:
    """https://AI.example.com:443/v1 becomes https://ai.example.com:443. A saved key belongs to one server."""
    try:
        parts = urlparse(url.strip())
        return f"{parts.scheme}://{parts.hostname}:{parts.port or {'http': 80, 'https': 443}.get(parts.scheme, 0)}" if parts.hostname else ""
    except ValueError:
        return ""


def make_config(provider: str, model: str, url: str, key: str) -> AIConfig:
    known = PROVIDERS[provider]
    address = (url if provider in ("ollama", "custom") and url else known.url).strip().rstrip("/")
    try:
        parts = urlparse(address)
        parts.port
    except ValueError:
        parts = urlparse("")
    if parts.scheme not in ("http", "https") or not parts.hostname or re.search(r"[\s\\@]", address):
        raise AIError("Enter the address of the AI server, for example http://localhost:1234/v1")
    config = AIConfig(provider, (model or known.model).strip(), address, "" if provider == "ollama" else key.strip())
    if parts.scheme == "http" and config.key and not config.is_local:
        raise AIError("This address starts with http://, so your key would be sent without encryption. Use https://")
    if not config.model:
        raise AIError("Enter the name of the model.")
    if known.needs_key and not config.key:
        raise AIError(f"{known.title.split(' (')[0]} needs an API key. Add it in Settings.")
    return config


def ask(config: AIConfig, prompt: str, timeout: int = 300) -> str:
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]
    if config.provider == "ollama":
        reply = _post(config, "/api/chat", {
            "model": config.model, "messages": messages, "stream": False, "format": SCHEMA,
            "options": {"temperature": 0, "num_ctx": 8192}}, timeout)
        return _dig(reply, "message", "content")
    body = {"model": config.model, "messages": messages, "temperature": 0,
            "response_format": {"type": "json_object"}}
    try:
        reply = _post(config, "/chat/completions", body, timeout)
    except AIError as error:
        if "(400)" not in str(error):
            raise
        # Some servers and models refuse these two options.
        del body["response_format"], body["temperature"]
        reply = _post(config, "/chat/completions", body, timeout)
    return _dig(reply, "choices", 0, "message", "content")


def list_ollama_models(url: str) -> list[str]:
    """The models that are already downloaded. Raises AIError when Ollama is not running."""
    config = AIConfig("ollama", "", (url or PROVIDERS["ollama"].url).rstrip("/"))
    reply = _send(urllib.request.Request(config.url + "/api/tags"), config, 5)
    return sorted(m["name"] for m in reply.get("models", []) if isinstance(m, dict) and "name" in m)


def _post(config: AIConfig, path: str, body: dict, timeout: int) -> dict:
    headers = {"Content-Type": "application/json", "User-Agent": "VulnWise"}
    if config.key:
        headers["Authorization"] = f"Bearer {config.key}"
    request = urllib.request.Request(config.url + path, json.dumps(body).encode("utf-8"), headers)
    return _send(request, config, timeout)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: it could carry the key and the code to another server."""

    def redirect_request(self, *args, **kwargs):
        return None


def _opener(config: AIConfig) -> urllib.request.OpenerDirector:
    context = ssl.create_default_context()
    try:
        import certifi
        context.load_verify_locations(certifi.where())
    except (ImportError, OSError):
        pass
    handlers = [_NoRedirect(), urllib.request.HTTPSHandler(context=context)]
    if config.is_local:
        handlers.append(urllib.request.ProxyHandler({}))     # do not send local requests to a proxy
    return urllib.request.build_opener(*handlers)


def _send(request, config: AIConfig, timeout: int) -> dict:
    try:
        with _opener(config).open(request, timeout=timeout) as response:
            data = json.loads(response.read(5_000_000))
    except urllib.error.HTTPError as error:
        raise AIError(_explain_status(error, config)) from error
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as error:
        if config.provider == "ollama" and config.is_local and "timed out" not in str(error):
            raise AIError("Ollama is not running. Start the Ollama app and try again.") from error
        reason = getattr(error, "reason", error)
        raise AIError(f"No answer from {config.host}: {reason}") from error
    except (ValueError, RecursionError) as error:
        raise AIError(f"{config.host} sent an answer that VulnWise cannot read.") from error
    if not isinstance(data, dict):
        raise AIError(f"{config.host} sent an answer that VulnWise cannot read.")
    return data


def _explain_status(error: urllib.error.HTTPError, config: AIConfig) -> str:
    try:
        detail = json.loads(error.read(20_000))
        detail = detail[0] if isinstance(detail, list) and detail else detail
        detail = detail.get("error", detail)
        detail = detail.get("message", "") if isinstance(detail, dict) else str(detail)
    except (ValueError, AttributeError, OSError, RecursionError):
        detail = ""
    if error.code in (401, 403):
        return f"{config.host} did not accept the API key ({error.code}). Check it in Settings."
    if error.code == 404 and config.provider == "ollama":
        return f"The model {config.model} is not downloaded. Run this command: ollama pull {config.model}"
    if error.code == 404:
        return f"{config.host} does not know the model {config.model} (404). Check the name in Settings."
    if error.code == 429:
        return "The limit of this AI service is reached (429). Wait a while and try again."
    return f"{config.host} answered with an error ({error.code}). {detail[:200]}".strip()


def _dig(data, *path) -> str:
    for key in path:
        try:
            data = data[key]
        except (KeyError, IndexError, TypeError) as error:
            raise AIError("The AI service sent an empty answer.") from error
    if not isinstance(data, str) or not data.strip():
        raise AIError("The AI service sent an empty answer.")
    return data
