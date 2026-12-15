"""The site at release 1.0 (plan M.2 R5): one key, the new samples only, no history section,
no signer's first name, the page and /try pinned to certanix-verify 1.0.0.

    python3 -m pytest tools/test_r5_release.py

Prepared before the key, the samples and the wheel exist: until tools/r5_fill.py has filled
the slots, the slot test and the tests that read the filled files fail, by design. The branch
is pushed only after the fill, with every test here passing.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

SITE = Path(__file__).resolve().parents[1]
VERIFY = (SITE / "verify" / "index.html").read_text("utf-8")
HOME = (SITE / "index.html").read_text("utf-8")
KEY = SITE / "verify" / "keys" / "certanix-signing-key.pub"
BUNDLE = SITE / "verify" / "runtime" / "verifier" / "bundle.json"
EARLIER = "Releases before 1.0.0 verified demonstration packs signed with ECDSA P-256; they remain on PyPI."


def test_no_slot_is_left():
    for rel in ("verify/index.html", "index.html", "try/requirements.txt"):
        assert "{{R5:" not in (SITE / rel).read_text("utf-8"), rel


def test_one_key():
    assert sorted(p.name for p in (SITE / "verify" / "keys").iterdir()) == ["certanix-signing-key.pub"]


def test_no_history_section_no_hardware_claim_no_signer_name():
    for text in (VERIFY, HOME):
        for phrase in ("YubiHSM", "certanix-hsm", "hardware key", "hardware-held", "4 September 2026",
                       "signed forward", "re-signed", "previous key", "CMVP"):
            assert phrase not in text, phrase
    # No sample says who signed it: no "signed ... by <name>" on the verify page.
    assert not re.search(r"signed[^.<]{0,60}\bby (?:Axel|Ferrazzini)\b", VERIFY)


def test_the_earlier_generation_is_named_once_and_not_denied():
    assert VERIFY.count(EARLIER) == 1


def test_the_samples_served_are_the_ones_the_page_names():
    served = sorted(p.name for p in (SITE / "verify" / "sample").iterdir())
    named = sorted(set(re.findall(r'href="sample/([^"]+)"', VERIFY)))
    assert served == named and served


def test_one_wheel_at_1_0_0_and_try_pins_it():
    bundle = json.loads(BUNDLE.read_text())
    assert bundle["certanix_verify_version"] == "1.0.0"
    assert [w["file"] for w in bundle["wheels"]] == ["certanix_verify-1.0.0-py3-none-any.whl"]
    requirements = (SITE / "try" / "requirements.txt").read_text()
    pins = [l for l in requirements.splitlines() if l and not l.startswith("#")]
    assert pins == [f"certanix-verify==1.0.0 --hash=sha256:{bundle['wheels'][0]['sha256']}"]


def test_every_sample_verifies_under_the_site_key_and_not_as_a_test_key():
    wheel = SITE / "verify" / "runtime" / "verifier" / "certanix_verify-1.0.0-py3-none-any.whl"
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from certanix_verify.cli import main; "
            "sys.exit(main(sys.argv[2:]))")
    # Extracted first: 1.0.0 reads descriptors.json as a file beside its code (not from a zip).
    tree = tempfile.mkdtemp()
    with zipfile.ZipFile(wheel) as archive:
        archive.extractall(tree)
    for sample in sorted((SITE / "verify" / "sample").iterdir()):
        document = json.loads(sample.read_bytes())
        argv = ["verify", str(sample), "--key", str(KEY)]
        if "artifact_type" in document:
            argv.append("--standalone")
        run = subprocess.run([sys.executable, "-I", "-c", code, tree, *argv], capture_output=True, text=True)
        assert run.returncode == 0, (sample.name, run.stdout, run.stderr)
        assert run.stdout.startswith("VERIFIED ") and "WITH A TEST KEY" not in run.stdout, sample.name


def test_the_page_loads_no_package_beside_the_wheel():
    engine = (SITE / "verify" / "engine.mjs").read_text("utf-8")
    assert "loadPackage" not in engine and "cryptography" not in engine
