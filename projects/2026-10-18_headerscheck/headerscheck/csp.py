"""Content-Security-Policy evaluation for headerscheck.

A documented subset of W3C CSP Level 3: which list of sources applies
to a kind of content (section 6.8.3), whether that list allows inline
code (section 6.7.3.2), and what 'strict-dynamic' switches off
(section 8.2). Host sources are not matched against the page's own
address, and the randomness of a nonce is not judged.

A browser enforces every policy of a response at the same time, so a
weakness counts only when each policy that limits this kind of content
has it. A policy with ``sandbox`` and no ``allow-scripts`` blocks every
script, whatever its lists say.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional

from .parse import Response


Policy = Dict[str, List[str]]

# Fallback chains, most specific directive first.
SCRIPT_ELEMENTS = ("script-src-elem", "script-src", "default-src")
SCRIPT_ATTRIBUTES = ("script-src-attr", "script-src", "default-src")
SCRIPT_EVAL = ("script-src", "default-src")
STYLE_ELEMENTS = ("style-src-elem", "style-src", "default-src")
STYLE_ATTRIBUTES = ("style-src-attr", "style-src", "default-src")

_NONCE_OR_HASH = re.compile(
    r"'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'",
    re.IGNORECASE,
)
_BARE_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*:", re.IGNORECASE)
# A bare scheme that matches the address of any website. ``ws:`` also
# matches http and https, and ``wss:`` matches https.
_ANY_SITE = frozenset({"*", "http:", "https:", "ws:", "wss:"})


def policies(response: Response) -> List[Policy]:
    """Return every enforced policy as directive -> list of sources.

    Each Content-Security-Policy header can hold several policies,
    separated by commas. Within a policy the first occurrence of a
    directive wins. Content-Security-Policy-Report-Only blocks nothing
    and is ignored.
    """
    out: List[Policy] = []
    for value in response.get_all("Content-Security-Policy"):
        for text in value.split(","):
            policy: Policy = {}
            for part in text.split(";"):
                tokens = part.split()
                if tokens:
                    policy.setdefault(tokens[0].lower(), tokens[1:])
            if policy:
                out.append(policy)
    return out


def effective(policy: Policy, *names: str) -> Optional[List[str]]:
    """Return the sources of the first directive in ``names`` that the
    policy has, or None when it has none of them. An empty list means
    the same as 'none'.
    """
    for name in names:
        if name in policy:
            return policy[name]
    return None


def limiting(found: List[Policy], *names: str) -> List[List[str]]:
    """Return the effective list of each policy that limits this kind
    of content.
    """
    lists = [effective(policy, *names) for policy in found]
    return [sources for sources in lists if sources is not None]


def limiting_scripts(
    found: List[Policy], *names: str,
) -> List[List[str]]:
    """Like ``limiting``, for the script chains: a sandbox that blocks
    all scripts counts as an empty list.
    """
    return limiting(
        [{names[0]: []} if _sandbox_blocks_scripts(policy) else policy
         for policy in found],
        *names
    )


def _sandbox_blocks_scripts(policy: Policy) -> bool:
    flags = policy.get("sandbox")
    return flags is not None and not has_keyword(flags, "allow-scripts")


def all_match(
    lists: List[List[str]], test: Callable[[List[str]], bool],
) -> bool:
    """Return True when there is a list and every list passes ``test``."""
    return bool(lists) and all(test(sources) for sources in lists)


def has_keyword(sources: List[str], keyword: str) -> bool:
    return any(s.lower() == keyword for s in sources)


def has_nonce_or_hash(sources: List[str]) -> bool:
    return any(_NONCE_OR_HASH.fullmatch(s) for s in sources)


def allows_inline_style(sources: List[str]) -> bool:
    return (
        has_keyword(sources, "'unsafe-inline'")
        and not has_nonce_or_hash(sources)
    )


def allows_inline_script(sources: List[str]) -> bool:
    return (
        allows_inline_style(sources)
        and not has_keyword(sources, "'strict-dynamic'")
    )


def any_site_sources(sources: List[str]) -> List[str]:
    """Return the sources that accept any website: ``*`` and bare
    network schemes such as ``https:``.
    """
    return [s for s in sources if s.lower() in _ANY_SITE]


def wildcard_sources(sources: List[str]) -> List[str]:
    """Return ``*`` and every bare scheme, also those that name no
    website, such as ``blob:`` and ``data:``.
    """
    return [s for s in sources if s == "*" or _BARE_SCHEME.fullmatch(s)]


__all__ = [
    "Policy",
    "SCRIPT_ELEMENTS",
    "SCRIPT_ATTRIBUTES",
    "SCRIPT_EVAL",
    "STYLE_ELEMENTS",
    "STYLE_ATTRIBUTES",
    "policies",
    "effective",
    "limiting",
    "limiting_scripts",
    "all_match",
    "has_keyword",
    "has_nonce_or_hash",
    "allows_inline_style",
    "allows_inline_script",
    "any_site_sources",
    "wildcard_sources",
]
