"""Minimal templating utilities."""
from __future__ import annotations

import html
from pathlib import Path
from string import Template
from typing import Any

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"


def render(template_name: str, *, context: dict[str, Any]) -> str:
    template_path = TEMPLATE_DIR / template_name
    if not template_path.exists():
        raise FileNotFoundError(template_path)
    raw = template_path.read_text(encoding="utf-8")
    tpl = Template(raw)
    safe_context = {k: str(v) for k, v in context.items()}
    return tpl.safe_substitute(**safe_context)


def escape(value: Any) -> str:
    return html.escape("" if value is None else str(value))

