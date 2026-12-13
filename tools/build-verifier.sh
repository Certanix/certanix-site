#!/usr/bin/env bash
# Put the PUBLIC certanix-verify wheel into verify/runtime/verifier/, with the licence files
# the page links to, and their HTML pages (tools/licence_pages.py). From 1.0.0 the verifier
# needs the standard library only, so the page loads no other wheel (asn1crypto left with
# 0.23.1; the vault command needs an extra and is not run in the page).
#
# The wheel is the public release artifact, built outside any repository by the
# certanix-verify release preparation. This script refuses a wheel that is not a public
# build: a version with a local suffix (anything after a "+"), or a licence other than
# BSD-3-Clause-Clear.
#
# Usage: tools/build-verifier.sh /path/to/certanix_verify-X.Y.Z-py3-none-any.whl
set -euo pipefail

WHEEL="${1:?path to the public certanix_verify wheel}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/verify/runtime/verifier"
LICENCE="$ROOT/verify/licence"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

rm -rf "$DEST" "$LICENCE" && mkdir -p "$DEST" "$LICENCE"
cp "$WHEEL" "$DEST/"
python3 - "$DEST" "$LICENCE" "$(basename "$WHEEL")" <<'PY'
import base64, hashlib, json, re, sys, zipfile
dest, licence, verifier = sys.argv[1:]
def sha(path):
    return hashlib.sha256(open(path, "rb").read()).digest()
with zipfile.ZipFile(f"{dest}/{verifier}") as w:
    [meta] = [n for n in w.namelist() if n.endswith(".dist-info/METADATA")]
    metadata = w.read(meta).decode()
    version = re.search(r"^Version: (.+)$", metadata, re.M).group(1).strip()
    if "+" in version:
        sys.exit(f"refusing {verifier}: version {version} is not a public build")
    if "License-Expression: BSD-3-Clause-Clear" not in metadata:
        sys.exit(f"refusing {verifier}: not licensed BSD-3-Clause-Clear")
    # The base install needs the standard library only: a wheel that requires a package
    # outside an extra would need it in the page too.
    required = [l for l in metadata.splitlines() if l.startswith("Requires-Dist:") and "extra ==" not in l]
    if required:
        sys.exit(f"refusing {verifier}: it requires {required} outside an extra")
    # The licence files the page links to: exactly those inside the wheel.
    for name in ("LICENSE", "NOTICE", "PATENTS-NOTICE.md"):
        data = w.read(f"{meta.rsplit('/', 1)[0]}/licenses/{name}")
        open(f"{licence}/{name if name != 'PATENTS-NOTICE.md' else name}", "wb").write(data)
wheels = []
for name in (verifier,):
    digest = sha(f"{dest}/{name}")
    wheels.append({
        "file": name,
        "sha256": digest.hex(),
        # Subresource Integrity: the page fetches each wheel with this value, so a wheel
        # that is not this one is refused by the browser before Python sees it.
        "integrity": "sha256-" + base64.b64encode(digest).decode(),
    })
bundle = {"certanix_verify_version": version, "wheels": wheels}
json.dump(bundle, open(f"{dest}/bundle.json", "w"), indent=2)
open(f"{dest}/bundle.json", "a").write("\n")
print(json.dumps(bundle, indent=2))
PY
# The readable pages of those licence files, and the plain-text copy of the notice.
python3 "$ROOT/tools/licence_pages.py"
