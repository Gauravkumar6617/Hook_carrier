"""Per-endpoint filters and payload templates. Pure functions, no I/O.

Filter: a list of conditions that must ALL match the event, e.g.
    [{"path": "data.amount", "op": "gte", "value": 1000},
     {"path": "type", "op": "eq", "value": "order.paid"}]
Paths are dotted lookups into the webhook envelope {"type", "timestamp", "data"}.

Transform: any JSON value used as a template. A string that is exactly "{{path}}" becomes
the value at that path (type kept); "{{path}}" inside a longer string is filled in as text.
    {"text": "Order {{data.order_id}} paid: {{data.amount}}", "raw": "{{data}}"}
"""

import operator
import re
from typing import Any

_COMPARE = {
    "eq": operator.eq, "neq": operator.ne, "gt": operator.gt, "gte": operator.ge,
    "lt": operator.lt, "lte": operator.le, "contains": lambda got, want: want in got,
}
_MISSING = object()
_PLACEHOLDER = re.compile(r"\{\{\s*([\w.\-]+)\s*\}\}")


def lookup(doc: Any, path: str) -> Any:
    for part in path.split("."):
        if isinstance(doc, dict) and part in doc:
            doc = doc[part]
        elif isinstance(doc, list) and part.isdigit() and int(part) < len(doc):
            doc = doc[int(part)]
        else:
            return _MISSING
    return doc


def _check(cond: dict[str, Any], doc: Any) -> bool:
    got, op, want = lookup(doc, cond["path"]), cond["op"], cond.get("value")
    if op == "exists":
        return (got is not _MISSING) == (want is not False)
    if got is _MISSING:
        return op == "neq"
    try:
        return bool(_COMPARE[op](got, want))
    except TypeError:  # comparing e.g. a string with a number: not a match
        return False


def matches(rules: list[dict[str, Any]] | None, envelope: dict[str, Any]) -> bool:
    return not rules or all(_check(c, envelope) for c in rules)


def render(template: Any, envelope: dict[str, Any]) -> Any:
    if isinstance(template, dict):
        return {k: render(v, envelope) for k, v in template.items()}
    if isinstance(template, list):
        return [render(v, envelope) for v in template]
    if isinstance(template, str):
        whole = _PLACEHOLDER.fullmatch(template.strip())
        if whole:
            value = lookup(envelope, whole.group(1))
            return None if value is _MISSING else value
        def fill(m: re.Match) -> str:
            value = lookup(envelope, m.group(1))
            return "" if value is _MISSING or value is None else str(value)
        return _PLACEHOLDER.sub(fill, template)
    return template


def envelope(event_type: str, timestamp: str, data: dict[str, Any]) -> dict[str, Any]:
    """The default webhook body. Filters and templates see exactly this."""
    return {"type": event_type, "timestamp": timestamp, "data": data}


if __name__ == "__main__":  # tiny self-check: python -m app.rules
    env = envelope("order.paid", "t", {"amount": 1500, "tags": ["vip"], "user": {"id": 7}})
    assert matches([{"path": "data.amount", "op": "gte", "value": 1000}], env)
    assert not matches([{"path": "data.amount", "op": "lt", "value": 1000}], env)
    assert matches([{"path": "data.tags", "op": "contains", "value": "vip"}], env)
    assert not matches([{"path": "data.nope", "op": "eq", "value": 1}], env)
    assert matches([{"path": "data.nope", "op": "exists", "value": False}], env)
    assert not matches([{"path": "data.amount", "op": "gt", "value": "x"}], env)
    assert render({"t": "Paid {{data.amount}} by {{ data.user.id }}", "u": "{{data.user}}"}, env) \
        == {"t": "Paid 1500 by 7", "u": {"id": 7}}
    print("rules ok")
