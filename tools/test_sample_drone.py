"""The fourth sample on /verify: a Drone Readiness acceptance pack, ArduPilot SITL, release B,
GNSS degradation battery (held-releases R1, released by Axel on 2026-12-08).

    python3 -m pytest tools/test_sample_drone.py

Every fact in the caption is read from the pack's signed fields, never typed, and the digest the
page states is the served file's. Nothing in the other samples changes.
"""

from __future__ import annotations

import hashlib
import json
import re
from html import unescape
from pathlib import Path

_VERIFY = Path(__file__).resolve().parents[1] / "verify"
_PAGE = (_VERIFY / "index.html").read_text("utf-8")
_REL = "sample/drone-readiness-release-b-gnss-jamming.evidence-pack.json"
_DIGEST = "3dcef48c3ecd71459ba24042613f469bf90b4be9dd55495e59097b0a94f768b9"
_FORBIDDEN = ("certified", "compliant", "approved", "passes", "safe")


def _section() -> str:
    found = re.search(r'<section id="sample-drone">(.*?)</section>', _PAGE, re.S)
    assert found, "the fourth sample's section"
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", found.group(1))).split())


def _pack() -> dict:
    return json.loads((_VERIFY / _REL).read_text("utf-8"))


def test_the_file_is_served_with_the_digest_the_page_states():
    assert hashlib.sha256((_VERIFY / _REL).read_bytes()).hexdigest() == _DIGEST
    assert f'href="{_REL}"' in _PAGE and _DIGEST in _section()


def test_the_caption_is_the_signed_fields():
    pack, text = _pack(), _section()
    assert pack["schemaVersion"] == "1.15" and "pack schema 1.15" in text
    assert pack["signature"]["key_source"] == "yubihsm-hardware"
    prov = pack["provenance"]
    assert prov["harness"]["provider"] == "ardupilot" and "ArduPilot SITL" in text
    assert prov["build_identity"]["source_commit"] in text
    assert prov["harness"]["reproducibility_claim"] == "not-claimed" and "reproducibility is not claimed" in text
    assert prov["ran_at"] in text
    assert pack["subject"]["tenant"] == "manufacturer-a-fictional" and "manufacturer-a-fictional" in text
    assert pack["campaign"]["assurance_target"] in text
    assert prov["vehicle"]["model"] in text
    results = pack["scenario_results"]
    passed = sum(1 for r in results if r["status"] == "passed")
    failed = sum(1 for r in results if r["status"] == "failed")
    assert (len(results), passed, failed) == (4, 4, 0)
    assert f"{len(results)} scenarios, {passed} passed and {failed} failed" in text


def test_nothing_is_replaced():
    for rel in ("sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-mapped.evidence-pack.json",
                "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8.evidence-pack.json",
                "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-release-a-v3.evidence-pack.json",
                "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-release-b-v3.evidence-pack.json",
                "sample/arm-compare-release-a-v3-vs-release-b-v3.delta-report.json",
                "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-mapped-purpose.evidence-pack.json"):
        assert (_VERIFY / rel).is_file() and f'"{rel}"' in _PAGE, rel


def test_the_wording_rule_holds_in_the_caption():
    own = _section().lower()
    assert not [w for w in _FORBIDDEN if re.search(rf"\b{w}\b", own)]
