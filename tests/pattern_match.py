"""A small local implementation of Amazon EventBridge event-pattern matching.

Supports what the rules in this repo use: exact values, ``prefix``, ``suffix``,
``anything-but`` and ``exists``. It exists so detection rules can be unit tested
without deploying them. Always confirm in AWS with ``aws events test-event-pattern``.
"""

from __future__ import annotations


def _match_value(spec, value) -> bool:
    if isinstance(spec, dict):
        if "prefix" in spec:
            return isinstance(value, str) and value.startswith(spec["prefix"])
        if "suffix" in spec:
            return isinstance(value, str) and value.endswith(spec["suffix"])
        if "anything-but" in spec:
            banned = spec["anything-but"]
            banned = banned if isinstance(banned, list) else [banned]
            return value not in banned
        raise ValueError(f"unsupported matcher: {spec}")
    return spec == value


def matches(pattern: dict, event: dict) -> bool:
    for key, spec in pattern.items():
        present = isinstance(event, dict) and key in event
        if isinstance(spec, dict):
            if not (present and isinstance(event[key], dict) and matches(spec, event[key])):
                return False
            continue

        alternatives = spec
        exists_specs = [a for a in alternatives if isinstance(a, dict) and "exists" in a]
        if exists_specs:
            if any(a["exists"] == present for a in exists_specs):
                continue
            if not present:
                return False
        if not present:
            return False
        values = event[key] if isinstance(event[key], list) else [event[key]]
        if not any(
            _match_value(a, v)
            for a in alternatives
            for v in values
            if not (isinstance(a, dict) and "exists" in a)
        ):
            return False
    return True
