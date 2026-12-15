"""The key's custody, as ruled on 11 December 2026 (sentence 2), on the home page's key item
and in the key section of /verify. Passes before the R5 fill: the sentence holds no slot.

    python3 -m pytest tools/test_key_custody.py
"""

from __future__ import annotations

import re
from pathlib import Path

SITE = Path(__file__).resolve().parents[1]
CUSTODY = (
    "The signing key is held in software, encrypted, on a dedicated offline computer. "
    "It has never been on a networked machine. It is not in a hardware security module."
)


def _text(rel: str) -> str:
    # Collapse whitespace so a line break in the HTML source does not hide the sentence.
    return re.sub(r"\s+", " ", (SITE / rel).read_text("utf-8"))


def test_the_custody_sentence_is_on_the_home_key_item():
    home = _text("index.html")
    assert home.count(CUSTODY) == 1
    # In the key item: right after the sentence naming the offline signing host.
    assert home.index(CUSTODY) == home.index("offline signing host.") + len("offline signing host. ")


def test_the_custody_sentence_is_in_the_key_section_of_verify():
    verify = _text("verify/index.html")
    assert verify.count(CUSTODY) == 1
    section = verify[verify.index('id="key"') :]
    assert CUSTODY in section[: section.index("</section>")]
