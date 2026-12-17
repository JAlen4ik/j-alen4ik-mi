"""Strict JSON at boundaries. Reject ambiguity and values that cannot be safely exported."""
import json
import math


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON property")
        result[key] = value
    return result


def _constant(_):
    raise ValueError("Non-finite JSON number")


def check_tree(value, max_depth=40, max_nodes=250_000):
    """Bound nesting and reject non-finite numbers and isolated Unicode surrogates."""
    stack = [(value, 0)]
    seen = 0
    while stack:
        node, depth = stack.pop()
        seen += 1
        if depth > max_depth or seen > max_nodes:
            raise ValueError("JSON complexity limit exceeded")
        if isinstance(node, str):
            node.encode("utf-8", errors="strict")
        elif type(node) is float and not math.isfinite(node):
            raise ValueError("Non-finite JSON number")
        elif type(node) is int and node.bit_length() > 256:
            raise ValueError("JSON integer too large")
        elif isinstance(node, dict):
            stack.extend((key, depth+1) for key in node)
            stack.extend((child, depth+1) for child in node.values())
        elif isinstance(node, list):
            stack.extend((child, depth+1) for child in node)
    return value


def loads(data):
    try:
        return check_tree(json.loads(data, object_pairs_hook=_unique, parse_constant=_constant))
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("Invalid JSON structure or Unicode") from exc
