"""TLS-version helpers, shared by feature extraction, the tag layer and the report.

A client's TLS use is a ``{version: request count}`` mix. Servers log the negotiated
protocol under different names and spellings; :func:`entry_tls_version` reads the
ones we know and normalises to a plain ``"1.0"`` .. ``"1.3"``, so everything
downstream speaks one vocabulary.
"""

from __future__ import annotations

from collections.abc import Mapping
from itertools import combinations

# Oldest first. SSLv2/v3 are not tracked: a log value outside this set is treated as
# unlogged, same as "none" / "unknown" / "-".
TLS_VERSIONS = ("1.0", "1.1", "1.2", "1.3")

# ``LogEntry.extra`` keys that carry the negotiated protocol: Apache's
# ``%{SSL_PROTOCOL}x`` and Cloudflare Logpush's ``ClientSSLProtocol``.
_EXTRA_KEYS = ("ssl:SSL_PROTOCOL", "ClientSSLProtocol")

_BY_LOGGED = {
    "tlsv1": "1.0",
    "tlsv1.0": "1.0",
    "tlsv1.1": "1.1",
    "tlsv1.2": "1.2",
    "tlsv1.3": "1.3",
}


def normalise_tls(raw: str | None) -> str | None:
    """A logged protocol string (``TLSv1.3``, ``TLSv1``...) -> ``"1.3"``, or None."""
    return _BY_LOGGED.get(raw.strip().lower()) if raw else None


def entry_tls_version(extra: Mapping[str, str]) -> str | None:
    """The TLS version a log entry's ``extra`` bag records, or None if it records none."""
    for key in _EXTRA_KEYS:
        version = normalise_tls(extra.get(key))
        if version is not None:
            return version
    return None


def _mixes() -> list[tuple[str, ...]]:
    """Every non-empty subset of the versions, oldest first."""
    return [
        subset
        for size in range(1, len(TLS_VERSIONS) + 1)
        for subset in combinations(TLS_VERSIONS, size)
    ]


def _tag_name(versions: tuple[str, ...]) -> str:
    if len(versions) == 1:
        return f"tls-{versions[0]}"
    return "tls-mixed-" + "-".join(versions)


# Every tag name the dimension can emit (``tls-1.3``, ``tls-mixed-1.2-1.3`` ...), so
# set-membership checks elsewhere need no prefix matching.
TLS_TAGS = frozenset(_tag_name(v) for v in _mixes())


def tls_tag(counts: Mapping[str, int]) -> str | None:
    """The one TLS tag for a version mix, or None when no request logged a version."""
    versions = tuple(v for v in TLS_VERSIONS if counts.get(v, 0) > 0)
    return _tag_name(versions) if versions else None


def tls_mix(counts: Mapping[str, int]) -> str:
    """The mix as a sentence, biggest share first: ``90% TLS 1.3, 10% TLS 1.2 by requests``.

    Shares are over the requests whose log line recorded a version. A share under
    half a percent shows as ``<1%`` rather than rounding to a misleading ``0%``.
    """
    total = sum(counts.get(v, 0) for v in TLS_VERSIONS)
    if total == 0:
        return ""
    # Newest first among equal shares.
    ordered = sorted(
        (v for v in TLS_VERSIONS if counts.get(v, 0) > 0),
        key=lambda v: (-counts[v], tuple(-int(p) for p in v.split("."))),
    )
    parts = []
    for version in ordered:
        pct = 100 * counts[version] / total
        whole = int(pct + 0.5)  # round() would send an exact .5 to the even neighbour
        share = f"{whole}%" if whole else "<1%"
        parts.append(f"{share} TLS {version}")
    return f"{', '.join(parts)} by requests"
