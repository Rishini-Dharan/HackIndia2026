"""
Turns model-written widget props into the exact shapes the React widgets render.

The planner's tool schema leaves `props` open, so a model can send a string where a
widget expects a list. Everything here is coerced or dropped, never passed through.
"""

from typing import Any

from models import parse_ips

MAX_ITEMS = 50
MAX_TEXT = 2000
LAYOUTS = ("cards", "table", "form", "document")
BLOCK_TYPES = ("title", "section", "paragraph", "keyvalue", "list")
FIELD_TYPES = ("text", "number", "slider", "toggle")

# The only buttons a table may have. The label comes from here, so a model can't put a
# harmless name on another action. Each acts on the one address its row shows.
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


def _cards(props: dict) -> dict:
    data = props.get("data")
    if isinstance(data, dict):  # {"Blocked": 3} instead of [{"label": ..., "value": ...}]
        data = [{"label": k, "value": v} for k, v in data.items()]
    cards = []
    for card in _dicts(data):
        out = {"label": _text(card.get("label")), "value": _text(card.get("value"))}
        if card.get("trend"):
            out["trend"] = _text(card["trend"])
        if card.get("trendColor") in ("green", "red", "neutral"):
            out["trendColor"] = card["trendColor"]
        cards.append(out)
    return {"data": cards}


def _table(props: dict) -> dict:
    raw_rows = _items(props.get("rows") if props.get("rows") is not None else props.get("data"))
    columns = []
    for col in _items(props.get("columns")):
        if isinstance(col, dict):
            key = _text(col.get("key") or col.get("label"))
            columns.append({"key": key, "label": _text(col.get("label") or key)})
        else:
            columns.append({"key": _text(col), "label": _text(col)})
    if not columns:
        first = next((r for r in raw_rows if isinstance(r, dict)), {})
        columns = [{"key": _text(k), "label": _text(k)} for k in first]
    rows = []
    for row in raw_rows:
        if isinstance(row, dict):
            rows.append({_text(k): _text(v) for k, v in row.items()})
        else:
            rows.append({c["key"]: _text(v) for c, v in zip(columns, _items(row))})
    for row in rows:
        row.pop(ROW_ADDRESS, None)
        addresses, _ = parse_ips([row.get(c["key"]) for c in columns])
        if len(addresses) == 1:
            row[ROW_ADDRESS] = addresses[0]
    wanted = {_text(a.get("action")) for a in _dicts(props.get("actions"))}
    actions = [button for name, button in ROW_ACTIONS.items() if name in wanted]
    return {"columns": columns, "rows": rows, "actions": actions}


def _form(props: dict) -> dict:
    fields = []
    for i, f in enumerate(_dicts(props.get("fields"))):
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
    return {"fields": fields}


def _document(props: dict) -> dict:
    blocks = []
    for block in _items(props.get("blocks")):
        if not isinstance(block, dict):
            block = {"type": "paragraph", "content": block}
        kind, content = block.get("type"), block.get("content")
        if kind not in BLOCK_TYPES:
            kind = "paragraph"
        if kind == "list":
            content = [_text(v) for v in _items(content)]
        elif kind == "keyvalue":
            if isinstance(content, list):  # [{"key": "Status", "value": "Open"}]
                content = {_text(d.get("key") or d.get("label")): d.get("value") for d in _dicts(content)}
            if isinstance(content, dict):
                content = {_text(k): _text(v) for k, v in list(content.items())[:MAX_ITEMS]}
            else:
                kind, content = "paragraph", _text(content)
        else:
            content = _text(content)
        blocks.append({"type": kind, "content": content})
    return {"blocks": blocks}


def _dashboard(props: dict) -> dict:
    layout = props.get("layoutType")
    if layout not in LAYOUTS:
        layout = next((name for key, name in (("blocks", "document"), ("fields", "form"), ("rows", "table"),
                                              ("columns", "table")) if props.get(key)), "cards")
    build = {"cards": _cards, "table": _table, "form": _form, "document": _document}[layout]
    return {"layoutType": layout, **build(props)}


def _mitigation(props: dict) -> dict:
    return {
        "attackType": _text(props.get("attackType")) or "Active detections",
        "severity": props.get("severity") if props.get("severity") in ("low", "medium", "high", "critical") else "high",
        "blockDurationHours": int(min(72, max(1, _number(props.get("blockDurationHours"), 24)))),
        "scope": "local" if props.get("scope") == "local" else "global",
    }


def clean_props(component: str, props: Any) -> dict:
    """Render-safe props. Data the backend fills in itself (topology, incidents,
    containment targets) is dropped here."""
    props = props if isinstance(props, dict) else {}
    if component == "DynamicDashboard":
        return _dashboard(props)
    if component == "MitigationAction":
        return _mitigation(props)
    return {}
