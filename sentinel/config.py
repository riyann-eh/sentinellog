"""Configuration loading.

Loads config/config.yaml and deep-merges config/secrets.yaml on top of it
(secrets win). Provides a single `load_config` entry point plus a small helper
for dotted-key lookups.
"""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

import yaml

# Project root = parent of the "sentinel" package directory.
ROOT = Path(__file__).resolve().parent.parent

DEFAULT_CONFIG_PATH = ROOT / "config" / "config.yaml"
DEFAULT_SECRETS_PATH = ROOT / "config" / "secrets.yaml"


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge override into base, returning a new dict."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if (
            key in result
            and isinstance(result[key], dict)
            and isinstance(value, dict)
        ):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


class Config:
    """Thin wrapper over the merged config dict with dotted-key access."""

    def __init__(self, data: dict[str, Any]):
        self._data = data

    def get(self, dotted_key: str, default: Any = None) -> Any:
        node: Any = self._data
        for part in dotted_key.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return default
        return node

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def as_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self._data)

    def resolve_path(self, dotted_key: str, default: str | None = None) -> Path:
        """Resolve a config value that is a path, relative to project root."""
        value = self.get(dotted_key, default)
        if value is None:
            raise KeyError(f"No path configured at '{dotted_key}'")
        p = Path(value)
        return p if p.is_absolute() else (ROOT / p)


def load_config(
    config_path: str | os.PathLike | None = None,
    secrets_path: str | os.PathLike | None = None,
) -> Config:
    """Load and merge configuration.

    Order (later wins): config.yaml -> secrets.yaml.
    Missing secrets.yaml is fine (development default).
    """
    config_path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    secrets_path = Path(secrets_path) if secrets_path else DEFAULT_SECRETS_PATH

    with open(config_path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    if secrets_path.exists():
        with open(secrets_path, "r", encoding="utf-8") as fh:
            secrets = yaml.safe_load(fh) or {}
        data = _deep_merge(data, secrets)

    return Config(data)
