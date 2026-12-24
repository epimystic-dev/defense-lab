"""os.walk() for a scan that must not miss a folder and must not judge one twice."""
from __future__ import annotations

import os


def walk(top, onerror):
    """Like ``os.walk(top, onerror=onerror)``, but every real folder is entered once.

    ``onerror`` gets the OSError of each folder that cannot be listed. None ignores these errors,
    as in os.walk(), so a caller that judges what it finds must give one. On Windows a junction
    can lead back to a folder above it, and os.walk() follows it until the path is too long. Only
    a junction to nowhere is no error: it holds nothing to judge.
    """
    onerror = onerror or (lambda error: None)

    def report(error):
        if error.filename == top or not (isinstance(error, FileNotFoundError)
                                         and _is_junction(error.filename)):
            onerror(error)

    real_paths = {top: os.path.realpath(top)}
    seen = set()
    for root, dirs, files in os.walk(top, onerror=report):
        real = real_paths.pop(root, root)
        if real in seen:
            del dirs[:]
            continue
        seen.add(real)
        for name in [name for name in dirs if _opens_another(name)]:
            dirs.remove(name)
            onerror(FileNotFoundError(2, "Windows cannot open this name", os.path.join(root, name)))
        yield root, dirs, files
        for name in dirs:
            path = os.path.join(root, name)
            real_paths[path] = (os.path.realpath(path) if _is_junction(path)
                                else os.path.join(real, name))


def _opens_another(name):
    """Windows drops a full stop or a space at the end of a name, and would open "a" for "a."."""
    return os.name == "nt" and name[-1:] in (".", " ")


def _is_junction(path):
    try:
        return bool(getattr(os.lstat(path), "st_reparse_tag", 0))
    except OSError:
        return False
