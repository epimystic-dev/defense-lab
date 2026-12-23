"""Read a file as text, or refuse it. Nothing is guessed and nothing is replaced."""

from __future__ import annotations

import codecs
import os

from .types import InputError

# UTF-32 comes first, because its little-endian mark begins like the one of UTF-16.
_MARKS = (
    (codecs.BOM_UTF32_LE, "UTF-32"),
    (codecs.BOM_UTF32_BE, "UTF-32"),
    (codecs.BOM_UTF8, "UTF-8"),
    (codecs.BOM_UTF16_LE, "UTF-16-LE"),
    (codecs.BOM_UTF16_BE, "UTF-16-BE"),
)


def read_text(path: str) -> str:
    """The text of a file with every line end as LF."""
    data = _read_bytes(path)
    mark, encoding = next((m for m in _MARKS if data.startswith(m[0])), (b"", "UTF-8"))
    if encoding == "UTF-32":
        raise InputError("is UTF-32 text; save it as UTF-8")
    try:
        text = data[len(mark):].decode(encoding, "strict")
    except UnicodeDecodeError as e:
        raise InputError("is not valid %s at byte %d; save it as UTF-8"
                         % (encoding, len(mark) + e.start))
    if "\x00" in text:
        raise InputError("contains NUL characters, so it is not a text file")
    if not text.strip():
        raise InputError("is empty; leave it out if there was nothing to save")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _read_bytes(path: str) -> bytes:
    if os.path.isdir(path):
        raise InputError("is a directory; name the files in it")
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        if set("*?") & set(path) and not os.path.exists(path):
            raise InputError("cannot be found; the shell did not expand the * or ? in it, so"
                             " name the files one by one")
        raise InputError("cannot be read: %s" % (e.strerror or "input error"))
    except ValueError:
        raise InputError("cannot be read: the path is not valid")
