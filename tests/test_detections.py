import json
from pathlib import Path

import pytest
from pattern_match import matches

ROOT = Path(__file__).resolve().parents[1]
RULES = {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / "detections/eventbridge").glob("*.json"))}


def fixtures(rule: str, kind: str):
    return sorted((ROOT / "tests/events" / rule).glob(f"{kind}-*.json"))


@pytest.mark.parametrize("rule", RULES)
def test_rule_has_metadata(rule):
    meta = RULES[rule]
    assert meta["name"] == rule
    assert meta["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    assert meta["mitre_attack"] and meta["description"]


@pytest.mark.parametrize("rule", RULES)
def test_rule_has_positive_and_negative_fixtures(rule):
    assert fixtures(rule, "match"), f"{rule} needs at least one matching fixture"
    assert fixtures(rule, "nomatch"), f"{rule} needs at least one non-matching fixture"


@pytest.mark.parametrize("rule", RULES)
def test_positive_fixtures_match(rule):
    for path in fixtures(rule, "match"):
        assert matches(RULES[rule]["pattern"], json.loads(path.read_text())), path.name


@pytest.mark.parametrize("rule", RULES)
def test_negative_fixtures_do_not_match(rule):
    for path in fixtures(rule, "nomatch"):
        assert not matches(RULES[rule]["pattern"], json.loads(path.read_text())), path.name


def test_matcher_basics():
    assert matches({"a": ["x", "y"]}, {"a": "y"})
    assert not matches({"a": ["x"]}, {"a": "z"})
    assert matches({"a": [{"prefix": "ab"}]}, {"a": "abc"})
    assert matches({"a": [{"anything-but": ["x"]}]}, {"a": "y"})
    assert not matches({"a": ["x"]}, {})
    assert not matches({"a": {"b": ["x"]}}, {"a": "x"})
