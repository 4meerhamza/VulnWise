"""User settings, saved as JSON. The AI key is never written to this file."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, fields

from .paths import data_dir

KEY_SERVICE = "VulnWise"


@dataclass
class Settings:
    ai_provider: str = "off"             # "off", "ollama", "gemini", "groq", "openai", "custom"
    ai_model: str = ""
    ai_url: str = ""                     # only used by "ollama" and "custom"
    use_semgrep: bool = False            # a second opinion, when Semgrep is installed
    check_libraries: bool = True
    show_probably_safe: bool = False
    theme: str = "system"                # "system", "light" or "dark"
    last_folder: str = ""

    @classmethod
    def load(cls) -> "Settings":
        try:
            data = json.loads((data_dir() / "settings.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        if not isinstance(data, dict):
            return cls()
        known = {f.name: type(f.default) for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known and isinstance(v, known[k])})

    def save(self) -> None:
        file = data_dir() / "settings.json"
        temporary = file.with_suffix(".tmp")
        temporary.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        temporary.replace(file)


# --- The AI key -------------------------------------------------------------------------
_session_keys: dict[str, str] = {}


def load_key(provider: str) -> str:
    """Environment variable first, then this session, then the password store of the computer."""
    if os.environ.get("VULNWISE_API_KEY"):
        return os.environ["VULNWISE_API_KEY"]
    if provider in _session_keys:
        return _session_keys[provider]
    try:
        import keyring
        return keyring.get_password(KEY_SERVICE, provider) or ""
    except Exception:                    # no password store on this computer
        return ""


def save_key(provider: str, key: str) -> bool:
    """Returns True when the key is stored safely, False when it is kept only until the app closes."""
    _session_keys[provider] = key
    try:
        import keyring
        if key:
            keyring.set_password(KEY_SERVICE, provider, key)
        else:
            _session_keys.pop(provider, None)
            if keyring.get_password(KEY_SERVICE, provider):
                keyring.delete_password(KEY_SERVICE, provider)
        return True
    except Exception:
        return False
