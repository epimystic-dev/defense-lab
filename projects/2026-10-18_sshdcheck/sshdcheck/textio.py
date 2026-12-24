"""Read a saved text file, whatever byte-order mark it starts with."""

from __future__ import annotations

import codecs
from typing import Tuple


class UnreadableText(ValueError):
    """The bytes are not text that this tool can read."""


def read_text(path: str) -> Tuple[str, str]:
    """Return (text, note). note is "" or names the byte-order mark that was removed."""
    with open(path, "rb") as f:
        data = f.read()
    note = ""
    if data.startswith(codecs.BOM_UTF8):
        text = data[len(codecs.BOM_UTF8):].decode("utf-8", errors="replace")
        note = "UTF-8 byte-order mark removed"
    elif data.startswith(codecs.BOM_UTF16_LE):
        text = data[2:].decode("utf-16-le", errors="replace")
        note = "decoded as UTF-16"
    elif data.startswith(codecs.BOM_UTF16_BE):
        text = data[2:].decode("utf-16-be", errors="replace")
        note = "decoded as UTF-16"
    else:
        text = data.decode("utf-8", errors="replace")
    if "\0" in text:
        # For sshd a line ends there, so the rest could hide a setting.
        raise UnreadableText(
            "the file holds NUL bytes; it is binary or UTF-16 without a"
            " byte-order mark"
        )
    # A line feed ends a line, as in sshd. A carriage return in front of
    # it is dropped by the parser, and one inside a line changes nothing.
    return text, note


__all__ = ["UnreadableText", "read_text"]
