"""
Turns model-written widget props into the exact shapes the React widgets render.

The planner's tool schema leaves `props` open, so a model can send a string where a
widget expects a list. Everything here is coerced or dropped, never passed through.
"""

from typing import Any

MAX_ITEMS = 50
MAX_TEXT = 2000
FIELD_TYPES = ("text", "number", "slider", "toggle")

# The buttons a table may have. Each acts on the one address its row shows.
ROW_ACTIONS = {
    "isolate_ip": {"action": "isolate_ip", "label": "Block", "style": "danger"},
    "unblock_ip": {"action": "unblock_ip", "label": "Unblock", "style": "default"},
}
ROW_ADDRESS = "_address"  # row key holding that address; rows without it get no buttons


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(v) for v in value[:MAX_ITEMS])[:MAX_TEXT]
    if isinstance(value, dict):
        return ", ".join(f"{k}: {_text(v)}" for k, v in list(value.items())[:MAX_ITEMS])[:MAX_TEXT]
    return str(value)[:MAX_TEXT]


def _items(value: Any) -> list:
    """A list, whatever the model sent: a lone item becomes a list of one."""
    if value is None:
        return []
    return list(value)[:MAX_ITEMS] if isinstance(value, (list, tuple)) else [value]


def _dicts(value: Any) -> list[dict]:
    return [v for v in _items(value) if isinstance(v, dict)]


def _number(value: Any, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return number if abs(number) < 1e15 else default  # also rejects NaN and infinity


def _form(props: dict) -> dict:
    written = props.get("fields")
    if written is None:  # models sometimes wrap it: {"data": [{"fields": [...]}]}
        written = next((d["fields"] for d in _dicts(props.get("data")) if d.get("fields")), None)
    fields = []
    for i, f in enumerate(_dicts(written)):
        kind = f.get("type") if f.get("type") in FIELD_TYPES else "text"
        name = _text(f.get("name")) or f"field{i + 1}"
        out: dict[str, Any] = {"name": name, "label": _text(f.get("label")) or name, "type": kind}
        if kind == "toggle":
            out["value"] = f.get("value") is True or str(f.get("value")).lower() == "true"
        elif kind == "slider":
            out["min"], out["max"] = _number(f.get("min"), 0), _number(f.get("max"), 100)
            out["value"] = _number(f.get("value"), out["min"])
        else:
            out["value"] = _text(f.get("value"))
        fields.append(out)
    return {"layoutType": "form", "fields": fields}


def _mitigation(props: dict) -> dict:
    return {
        "attackType": _text(props.get("attackType")) or "Active detections",
        "severity": props.get("severity") if props.get("severity") in ("low", "medium", "high", "critical") else "high",
        "blockDurationHours": int(min(72, max(1, _number(props.get("blockDurationHours"), 24)))),
        "scope": "local" if props.get("scope") == "local" else "global",
    }


def clean_props(component: str, props: Any) -> dict:
    """Render-safe props for the parts a model may write: a form's fields and containment
    options. Data the backend fills in itself is dropped here."""
    props = props if isinstance(props, dict) else {}
    if component == "DynamicDashboard":
        return _form(props)
    if component == "MitigationAction":
        return _mitigation(props)
    return {}
