"""The third sample on /verify: the robot-arm pack with a stated purpose (verify-pack-context
Z.3, Option 1, decided by Axel on 2026-11-24).

    python3 -m pytest tools/test_sample_purpose.py

The caption's purpose and counts are read from the pack's signed fields, never typed, and the
digest the page states is the served file's. Nothing in the other samples changes.
"""

from __future__ import annotations

import hashlib
import json
import re
from html import unescape
from pathlib import Path

_VERIFY = Path(__file__).resolve().parents[1] / "verify"
_PAGE = (_VERIFY / "index.html").read_text("utf-8")
_REL = "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-mapped-purpose.evidence-pack.json"
_FORBIDDEN = ("certified", "compliant", "approved", "passes", "safe")


def _section() -> str:
    found = re.search(r'<section id="sample-purpose">(.*?)</section>', _PAGE, re.S)
    assert found, "the third sample's section"
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", found.group(1))).split())


def _pack() -> dict:
    return json.loads((_VERIFY / _REL).read_text("utf-8"))


def test_the_file_is_served_with_the_digest_the_page_states():
    digest = hashlib.sha256((_VERIFY / _REL).read_bytes()).hexdigest()
    assert digest == "992de93f23c4ad2f5d14480bab52a999862684984eedd1d170f49869395a447e"
    assert f'href="{_REL}"' in _PAGE and digest in _section()


def test_the_caption_is_the_signed_fields():
    pack, text = _pack(), _section()
    assert pack["schemaVersion"] == "1.16" and "pack schema 1.16" in text
    purpose = pack["campaign"]["purpose"]
    assert purpose["author"] == "Certanix"
    assert purpose["statement"] in text
    results = pack["scenario_results"]
    passed = sum(1 for r in results if r["status"] == "passed")
    assert (len(results), passed) == (8, 5) and "8 scenarios, 5 passed and 3 failed" in text


def test_the_times_are_the_declared_ones():
    pack, text = _pack(), _section()
    declared, ran = pack["campaign"]["purpose"]["declared_at"], pack["provenance"]["ran_at"]
    assert (declared, ran) == ("2026-11-23T16:12:24Z", "2026-11-23T16:12:31Z")
    assert f"declares the purpose at {declared} and the run at {ran}" in text
    assert "before the tests ran" not in text


def test_nothing_is_replaced():
    for rel in ("sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-mapped.evidence-pack.json",
                "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8.evidence-pack.json",
                "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-release-a-v3.evidence-pack.json",
                "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-release-b-v3.evidence-pack.json",
                "sample/arm-compare-release-a-v3-vs-release-b-v3.delta-report.json"):
        assert (_VERIFY / rel).is_file() and f'"{rel}"' in _PAGE, rel
    assert 'data-sample-href="sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-mapped.evidence-pack.json"' in _PAGE


def test_the_wording_rule_holds_in_the_caption():
    text = _section().lower()
    purpose = _pack()["campaign"]["purpose"]["statement"].lower()
    own = text.replace(purpose, "")
    assert not [w for w in _FORBIDDEN if re.search(rf"\b{w}\b", own)]
