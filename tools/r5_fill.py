#!/usr/bin/env python3
"""Fill the release-1.0 slots of the site (plan M.2 R5) from the signed files.

The site branch for certanix-verify 1.0.0 is prepared before the things it shows exist: the
signing key of generation 3 (made at sitting 1), the new samples (signed at sitting 2, R4) and
the 1.0.0 wheel (built at the release commit, R6). Every place that needs one of them carries a
slot, ``{{R5:NAME}}``. This tool fills every slot from those files, and refuses rather than
fill one wrongly:

* the key must be an SLH-DSA key (its SPKI names a FIPS 205 OID) and its SHA-256 fingerprint
  must be the one the sitting record states (``key_spki_sha256`` below, typed from the record);
* the wheel must be a public build with no requirement outside an extra
  (``tools/build-verifier.sh`` places it and writes ``bundle.json``);
* every sample must verify under that key with that wheel, exit 0, and must NOT print
  VERIFIED WITH A TEST KEY: a sample on the site is signed with the production key;
* when it is done no slot is left (``tools/test_r5_release.py`` holds that).

Input, a JSON file::

    {
      "key_pem": "/path/to/certanix-signing-key.pub",
      "key_spki_sha256": "<64 hex, from the sitting record>",
      "key_algorithm": "SLH-DSA-SHA2-256s",
      "wheel": "/path/to/certanix_verify-1.0.0-py3-none-any.whl",
      "parity_cases": 57, "parity_show": 39, "load_mb": 11,
      "samples": [
        {"file": "/path/to/x.evidence-pack.json", "title": "...", "caption": "...",
         "command": "verify" | "show", "standalone": false}
      ]
    }

The captions are Certanix's words about each sample, written for R5 and read by the ruler;
the numbers in them are checked against the signed fields by hand before the fill.

    python3 tools/r5_fill.py fill.json

The key slots alone can be filled first, from sitting 1's public files, before the samples and
the wheel exist (ruler, 14 December 2026, sixth, item 4). The record must be a production
record, and the key's fingerprint, set and OID must be the record's; only the KEY_ slots and
``verify/keys/certanix-signing-key.pub`` are written, every other slot is left as it is:

    python3 tools/r5_fill.py --key-only sitting-record.json signing-key.pub.pem
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SITE = Path(__file__).resolve().parents[1]
SLOT = re.compile(r"\{\{R5:([A-Z0-9_]+)\}\}")
SLOTTED = ("verify/index.html", "index.html", "try/requirements.txt")
KEY_NAME = "certanix-signing-key.pub"
#: id-slh-dsa-sha2-* (FIPS 205, NIST CSOR 2.16.840.1.101.3.4.3.20 to .31), DER-encoded prefix.
SLH_DSA_OID_PREFIX = bytes.fromhex("0609608648016503040314")[:-1]


def pem_der(pem: bytes) -> bytes:
    body = b"".join(l.strip() for l in pem.splitlines() if l.strip() and not l.startswith(b"-----"))
    return base64.b64decode(body)


def grouped(fingerprint: str) -> str:
    return ":".join(fingerprint[i:i + 4] for i in range(0, 64, 4)).upper()


def run_cli(wheel: Path, argv: list[str]) -> tuple[int, str]:
    """The wheel's own CLI, from the wheel's files (pure Python), with the standard library.

    The wheel is extracted to a temporary directory first: certanix-verify 1.0.0 reads its
    descriptors.json as a file beside the code, which a wheel on sys.path as a zip cannot give."""
    import tempfile
    import zipfile

    code = "import sys; sys.path.insert(0, sys.argv[1]); from certanix_verify.cli import main; sys.exit(main(sys.argv[2:]))"
    with tempfile.TemporaryDirectory() as tree:
        with zipfile.ZipFile(wheel) as archive:
            archive.extractall(tree)
        run = subprocess.run([sys.executable, "-I", "-c", code, tree, *argv], capture_output=True, text=True)
    return run.returncode, run.stdout + run.stderr


def samples_html(samples: list[dict], digests: dict[str, str]) -> str:
    """The samples section: the first is the slot the script reads (verify/app.mjs)."""
    parts = []
    for index, sample in enumerate(samples):
        name = Path(sample["file"]).name
        href = f"sample/{name}"
        flag = " --standalone" if sample.get("standalone") else ""
        command = f"certanix-verify {sample['command']} {name}{flag} --key {KEY_NAME}"
        caption = html.escape(sample["caption"], quote=False)
        schema = html.escape(str(sample["schema"]))
        if index == 0:
            parts.append(
                f'  <section id="sample"\n'
                f'           data-sample-href="{href}"\n'
                f'           data-sample-sha256="{digests[name]}"\n'
                f'           data-sample-schema="{schema}"\n'
                f'           data-sample-description="{html.escape(sample["caption"])}">\n'
                f'    <h2>{html.escape(sample["title"])}</h2>\n'
                f'    <p><span id="sample-description">{html.escape(sample["caption"])}</span></p>\n'
                f'    <p><a id="sample-link" href="{href}" download>Download the sample</a> (schema '
                f'<span id="sample-schema">{schema}</span>), then verify it above or on the command line:</p>\n'
                f'<pre id="sample-command">certanix-verify verify {name} --key {KEY_NAME}</pre>\n'
                f'    <span class="label">SHA-256 of the file</span>\n'
                f'    <div class="mono" id="sample-sha256">{digests[name]}</div>\n'
                f'  </section>'
            )
        else:
            parts.append(
                f'  <section id="sample-{index + 1}">\n'
                f'    <h2>{html.escape(sample["title"])}</h2>\n'
                f'    <p>{caption}</p>\n'
                f'    <p><a href="{href}" download>Download the sample</a> (schema {schema}), then verify it '
                f'above or on the command line:</p>\n'
                f'<pre>{html.escape(command)}</pre>\n'
                f'    <span class="label">SHA-256 of the file</span>\n'
                f'    <div class="mono">{digests[name]}</div>\n'
                f'  </section>'
            )
    return "\n\n".join(parts)


def fill(spec: dict) -> dict[str, str]:
    pem = Path(spec["key_pem"]).read_bytes()
    der = pem_der(pem)
    fingerprint = hashlib.sha256(der).hexdigest()
    if fingerprint != spec["key_spki_sha256"].lower():
        raise SystemExit(f"refusing: the key's fingerprint {fingerprint} is not the sitting record's {spec['key_spki_sha256']}")
    if SLH_DSA_OID_PREFIX not in der[:24]:
        raise SystemExit("refusing: the key is not an SLH-DSA (FIPS 205) key")
    wheel = Path(spec["wheel"])
    subprocess.run(["bash", str(SITE / "tools" / "build-verifier.sh"), str(wheel)], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        key_path = Path(tmp) / KEY_NAME
        key_path.write_bytes(pem)
        digests = {}
        for sample in spec["samples"]:
            path = Path(sample["file"])
            argv = ["verify", str(path), "--key", str(key_path)] + (["--standalone"] if sample.get("standalone") else [])
            code, out = run_cli(wheel, argv)
            if code != 0 or not out.startswith("VERIFIED ") or "WITH A TEST KEY" in out:
                raise SystemExit(f"refusing: {path.name} does not verify under the production key:\n{out}")
            digests[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    (SITE / "verify" / "keys").mkdir(exist_ok=True)
    (SITE / "verify" / "keys" / KEY_NAME).write_bytes(pem)
    (SITE / "verify" / "sample").mkdir(exist_ok=True)
    for sample in spec["samples"]:
        shutil.copy(sample["file"], SITE / "verify" / "sample" / Path(sample["file"]).name)
    values = {
        "KEY_ALGORITHM": spec["key_algorithm"],
        "KEY_PEM": pem.decode().strip(),
        "KEY_FINGERPRINT": fingerprint,
        "KEY_FINGERPRINT_GROUPED": grouped(fingerprint),
        "KEY_HINT": f"{fingerprint[:4].upper()}&hellip;{fingerprint[-4:].upper()}",
        "WHEEL_SHA256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
        "PARITY_CASES": str(spec["parity_cases"]),
        "PARITY_SHOW": str(spec["parity_show"]),
        "LOAD_MB": str(spec["load_mb"]),
        "SAMPLES_HTML": samples_html(spec["samples"], digests),
    }
    for rel in SLOTTED:
        path = SITE / rel
        text = path.read_text("utf-8")
        missing = sorted(set(SLOT.findall(text)) - set(values))
        if missing:
            raise SystemExit(f"refusing: {rel} has slots this tool does not fill: {missing}")
        path.write_text(SLOT.sub(lambda m: values[m.group(1)], text), "utf-8")
    return values


KEY_SLOTS = ("KEY_ALGORITHM", "KEY_PEM", "KEY_FINGERPRINT", "KEY_FINGERPRINT_GROUPED", "KEY_HINT")


def key_values(pem: bytes, algorithm: str) -> dict[str, str]:
    fingerprint = hashlib.sha256(pem_der(pem)).hexdigest()
    return {
        "KEY_ALGORITHM": algorithm,
        "KEY_PEM": pem.decode().strip(),
        "KEY_FINGERPRINT": fingerprint,
        "KEY_FINGERPRINT_GROUPED": grouped(fingerprint),
        "KEY_HINT": f"{fingerprint[:4].upper()}&hellip;{fingerprint[-4:].upper()}",
    }


def fill_key(record: dict, pem: bytes) -> dict[str, str]:
    """The KEY_ slots and the key file only, from sitting 1's record and public key."""
    if record.get("role") != "production key" or str(record.get("public_key", "")).startswith("TEST-"):
        raise SystemExit(f"refusing: the sitting record is not a production record (role {record.get('role')!r})")
    der = pem_der(pem)
    fingerprint = hashlib.sha256(der).hexdigest()
    if fingerprint != str(record.get("spki_sha256", "")).lower():
        raise SystemExit(f"refusing: the key's fingerprint {fingerprint} is not the sitting record's {record.get('spki_sha256')}")
    if SLH_DSA_OID_PREFIX not in der[:24]:
        raise SystemExit("refusing: the key is not an SLH-DSA (FIPS 205) key")
    oid_der = bytes([0x06, 0x09]) + bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, int(str(record["oid"]).split(".")[-1])])
    if oid_der not in der[:24]:
        raise SystemExit(f"refusing: the key's OID is not the record's {record.get('oid')}")
    values = key_values(pem, str(record["parameter_set"]))
    (SITE / "verify" / "keys").mkdir(exist_ok=True)
    (SITE / "verify" / "keys" / KEY_NAME).write_bytes(pem)
    for rel in SLOTTED:
        path = SITE / rel
        text = path.read_text("utf-8")
        path.write_text(SLOT.sub(lambda m: values[m.group(1)] if m.group(1) in KEY_SLOTS else m.group(0), text), "utf-8")
    return values


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "--key-only":
        values = fill_key(json.loads(Path(argv[1]).read_text("utf-8")), Path(argv[2]).read_bytes())
        print(f"filled the key slots: {values['KEY_ALGORITHM']}, fingerprint {values['KEY_FINGERPRINT']}; "
              "the sample, wheel and parity slots are left for the full fill")
        return 0
    if len(argv) != 1:
        print(__doc__)
        return 2
    values = fill(json.loads(Path(argv[0]).read_text("utf-8")))
    print(f"filled: key {values['KEY_FINGERPRINT']}, wheel {values['WHEEL_SHA256']}")
    print("next: regenerate /try in certanix-beta (tools/try_page.py) from the new samples, then run the site tests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
