"""The fifth sample on /verify: the voice pack with a stated purpose (held-releases R1,
released by Axel on 2026-12-08; signed on 2026-11-24, verify-pack-context Z.1).

    python3 -m pytest tools/test_sample_voice.py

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
_REL = "sample/audio-kws-speech-commands-v1-silence-stress-pergroup-s0-n80-k16-mapped-purpose.evidence-pack.json"
_DIGEST = "08fda28d56c2800cf01b4cb6e4daa40c90ec34d0a5a9a951fd3f923e886e6c9c"
_FORBIDDEN = ("certified", "compliant", "approved", "passes", "safe")


def _section() -> str:
    found = re.search(r'<section id="sample-voice">(.*?)</section>', _PAGE, re.S)
    assert found, "the fifth sample's section"
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", found.group(1))).split())


def _pack() -> dict:
    return json.loads((_VERIFY / _REL).read_text("utf-8"))


def test_the_file_is_served_with_the_digest_the_page_states():
    assert hashlib.sha256((_VERIFY / _REL).read_bytes()).hexdigest() == _DIGEST
    assert f'href="{_REL}"' in _PAGE and _DIGEST in _section()


def test_the_caption_is_the_signed_fields():
    pack, text = _pack(), _section()
    assert pack["schemaVersion"] == "1.16" and "pack schema 1.16" in text
    assert pack["signature"]["key_source"] == "yubihsm-hardware"
    purpose = pack["campaign"]["purpose"]
    assert purpose["author"] == "Certanix" and purpose["statement"] in text
    results = pack["scenario_results"]
    passed = sum(1 for r in results if r["status"] == "passed")
    assert (len(results), passed) == (16, 6)
    assert f"16 scenarios, 6 passed and {len(results) - passed} failed" in text


def test_the_times_are_the_declared_ones():
    pack, text = _pack(), _section()
    declared, ran = pack["campaign"]["purpose"]["declared_at"], pack["provenance"]["ran_at"]
    assert (declared, ran) == ("2026-11-24T13:17:11Z", "2026-11-24T13:17:12Z")
    assert f"declares the purpose at {declared} and the run at {ran}" in text
    assert "before the tests ran" not in text


def test_the_sources_are_named_with_their_licences():
    text = _section()
    assert "Speech Commands v0.02 (Warden 2018, CC BY 4.0)" in text
    assert "Arm ML-Zoo DS-CNN Small, Apache-2.0" in text


def test_nothing_is_replaced():
    for rel in ("sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-mapped.evidence-pack.json",
                "sample/wp2-aloha-transfer-cube-v1-act-pergroup-s0-n40-k8-mapped-purpose.evidence-pack.json",
                "sample/drone-readiness-release-b-gnss-jamming.evidence-pack.json"):
        assert (_VERIFY / rel).is_file() and f'"{rel}"' in _PAGE, rel


def test_the_wording_rule_holds_in_the_caption():
    text = _section().lower()
    own = text.replace(_pack()["campaign"]["purpose"]["statement"].lower(), "")
    assert not [w for w in _FORBIDDEN if re.search(rf"\b{w}\b", own)]
