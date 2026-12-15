"""The first sample slot on /verify is visible without JavaScript, and its static text is the
same as the data-sample-* attributes the script reads (verify/app.mjs, showSampleIfConfigured).
The file it names is in verify/sample/ with the stated SHA-256."""

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "verify" / "index.html").read_text(encoding="utf-8")


def _section() -> tuple[dict, str]:
    m = re.search(r'<section id="sample"([^>]*)>(.*?)</section>', PAGE, re.S)
    assert m, "no first sample section"
    return dict(re.findall(r'data-sample-(\w+)="([^"]*)"', m.group(1))), m.group(1) + m.group(2)


def test_the_first_sample_slot_is_not_hidden() -> None:
    attrs, _ = _section()
    head = re.search(r'<section id="sample"([^>]*)>', PAGE, re.S).group(1)
    assert not re.search(r"\bhidden\b", head)
    assert attrs["href"] and attrs["sha256"]


def test_static_text_equals_the_attributes_the_script_reads() -> None:
    attrs, body = _section()
    name = attrs["href"].split("/")[-1]
    assert f'<span id="sample-description">{attrs["description"]}</span>' in body
    assert f'<a id="sample-link" href="{attrs["href"]}" download>' in body
    assert f'<span id="sample-schema">{attrs["schema"]}</span>' in body
    assert f'<pre id="sample-command">certanix-verify verify {name} --key certanix-signing-key.pub</pre>' in body
    assert f'<div class="mono" id="sample-sha256">{attrs["sha256"]}</div>' in body
    assert 'const HSM_KEY_NAME = "certanix-signing-key.pub";' in (ROOT / "verify" / "app.mjs").read_text(encoding="utf-8")


def test_the_named_file_is_in_the_site_with_that_digest() -> None:
    attrs, _ = _section()
    data = (ROOT / "verify" / attrs["href"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == attrs["sha256"]
