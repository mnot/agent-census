"""Per-client inspect data for the report overlay.

The HTML report can link each client row to an in-page inspect view. Rather than
render a full HTML page per client (which would re-inline the report's whole
stylesheet N times), analysis writes one small JSON file per *actor group* into a
``data/`` directory and the report's viewer script composes it client-side.

Each file holds display-ready strings built by the same :mod:`.format` helpers the
Markdown/HTML renderers use -- so the browser viewer stays dumb templating and the
values never drift from the rest of the report. A handful of shared visual
primitives (the kind badge, tag chips) are emitted as pre-rendered fragments so
the viewer needn't re-implement the kind/tag colour maps.

The trace here is the *bounded* first-N sample captured during the streaming pass
(``pipeline.analyze(inspect_trace=…)``), not a full re-read: peak memory stays
bounded however busy a client is. ``total`` is the true request count, so the view
can honestly say "showing N of M".
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from ..features import _is_static, _referer_path, _served_media
from ..model import ClientProfile, Kind
from ..tls import TLS_TAGS
from ._htmlutil import esc as _esc
from ._htmlutil import kind_badge as _kind_badge
from .aggregate import ActorGroup, by_kind, group_actors
from .format import (
    client_label,
    elide_ua,
    feature_rows,
    fmt_ts,
    human_bytes,
    human_duration,
    ordered_tags,
    rationale_rows,
    tag_title,
    wba_rows,
)
from .html import _EXPAND_LIMIT, tag_class


def _tag_chip(tag: str, title: str | None = None) -> str:
    """The report's tag chip as a self-contained fragment (colour from tag_class).

    ``title`` overrides the tag's static hover text, for per-client text (the TLS mix)."""
    description = title or tag_title(tag)
    title = f' title="{_esc(description)}"' if description else ""
    return f'<span class="{tag_class(tag)}"{title}>{_esc(tag)}</span>'


def _signals_view(profile: ClientProfile) -> list[dict[str, object]]:
    return [
        {
            "primary": row.primary,
            "badge": _kind_badge(row.kind),
            "confidence": f"{row.confidence:.0%}",
            "classifier": row.classifier,
            "evidence": list(row.evidence),
        }
        for row in rationale_rows(profile.classification)
    ]


def _tags_view(profile: ClientProfile) -> list[dict[str, object]]:
    cls = profile.classification
    evidence = dict(cls.tag_evidence)
    return [
        {
            "chip": _tag_chip(tag, evidence.get(tag) if tag in TLS_TAGS else None),
            "why": evidence.get(tag),
        }
        for tag in ordered_tags(cls.tags)
    ]


def _compliance_view(profile: ClientProfile) -> dict[str, object] | None:
    report = profile.compliance
    if report is None:
        return None
    return {
        "verdict": report.verdict.value,
        "matched_group": report.matched_group or "–",
        "disallowed_hits": report.disallowed_hits,
        "fetched_robots_first": report.fetched_robots_first,
        "sample": list(report.sample_disallowed),
    }


def _rel_time(base: datetime, ts: datetime) -> str:
    """A compact ``+elapsed`` from ``base`` -- less visual noise than a column of
    near-identical absolute timestamps."""
    delta = (ts - base).total_seconds()
    if delta < 0:  # out-of-order line; fall back to absolute rather than "-2s"
        return fmt_ts(ts)
    if delta < 10:
        return f"+{delta:.1f}s"
    if delta < 60:
        return f"+{delta:.0f}s"
    minutes, seconds = divmod(int(delta), 60)
    if minutes < 60:
        return f"+{minutes}m{seconds:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"+{hours}h{minutes:02d}m"


def _referer_host(referer: str | None) -> str | None:
    """The lowercased host of a Referer, or ``None`` for an absent/blank one."""
    if not referer or referer == "-":
        return None
    return (urlsplit(referer).hostname or "").lower() or None


def _bare_host(value: str | None) -> str | None:
    """The lowercased hostname of a ``host[:port]`` (or ``[ipv6]:port``) value, port
    and brackets stripped -- for comparing a request's Host / the site to a referer
    host. ``None`` when blank."""
    if not value:
        return None
    return (urlsplit("//" + value).hostname or "").lower() or None


def _site_key(host: str | None) -> str | None:
    """A same-site comparison key: a single leading ``www.`` dropped so ``www`` and
    the apex read as one site. Only ``www.`` -- other subdomains are genuinely
    different hosts, and different registrable domains stay distinct."""
    if host and host.startswith("www."):
        return host[4:] or host
    return host


def _referer_display(referer: str | None, host: str | None, site: str | None) -> str:
    """A Referer for display: same-site referers drop the scheme and authority and
    show just the path, since the host repeats the client's own site. Off-site ones
    keep the full URL. Same-site means the referer host matches the request's Host
    header or the analysed site's host, with ``www.`` and the apex treated as one."""
    if not referer or referer == "-":
        return "–"
    ref_host = _site_key(_referer_host(referer))
    known = {k for k in (_site_key(_bare_host(host)), _site_key(_bare_host(site))) if k}
    if ref_host and ref_host in known:
        parts = urlsplit(referer)
        shown = parts.path or "/"
        if parts.query:
            shown += "?" + parts.query
        return shown[:60]
    return referer[:60]


def _trace_view(
    profile: ClientProfile, *, limit: int, site: str | None = None
) -> dict[str, object]:
    entries = sorted(profile.entries, key=lambda e: (e.timestamp is None, e.timestamp or e.line_no))
    shown = entries[:limit]
    first_ts = next((e.timestamp for e in shown if e.timestamp is not None), None)
    # Page-relative offsets and asset nesting only make sense for one client's own
    # sequential requests. A folded entry (a verified-bot merge, an egress/subnet/ASN
    # cluster) interleaves several IPs into one trace, so a "page" and its "assets"
    # could come from different clients -- there, keep a flat list: offsets from the
    # first request, nothing nested.
    folded = bool(profile.member_ips) or profile.is_aggregate
    # A nested asset reads as its delay after the page that pulled it; every other
    # request is top-level and reads as the gap since the previous top-level request.
    #   ``base``    -- the previous top-level request, for a top-level offset. It re-bases
    #                  at every top-level request (a page, or a bare no-page asset fetch).
    #                  Keying this off non-child (not merely non-asset) is the fix for an
    #                  all-assets client: with no page, is_asset would never re-base and
    #                  every offset would read cumulatively from the first request.
    #   ``page_ts`` -- the last page, for a child's offset; all cascade members read from
    #                  the page that opened them.
    #   ``cascade`` -- the paths in the current page's cascade: the page plus every
    #                  sub-resource that hung off it, transitively. An asset nests when its
    #                  Referer names anything already in the cascade -- not only the page --
    #                  so a stylesheet's @font-face fonts (Referer: the .css) nest as a
    #                  second level rather than as stray top-level requests. Only a new page
    #                  resets it; a no-Referer favicon (an asset) leaves it intact.
    base = first_ts
    page_ts = first_ts
    cascade: set[str] = set()
    rows: list[dict[str, object]] = []
    for entry in shown:
        request = (entry.path + ("?" + entry.query if entry.query else "")) or entry.raw_request
        is_asset = _is_static(entry.path, _served_media(entry))
        ref = entry.referer
        ref_path = _referer_path(ref) if ref and ref != "-" else None
        child = bool(not folded and is_asset and ref_path is not None and ref_path in cascade)
        ts = entry.timestamp
        origin = page_ts if child else base
        when = _rel_time(origin, ts) if (ts is not None and origin is not None) else "–"
        if child:
            if entry.path:
                cascade.add(entry.path)  # its own sub-resources can nest under it in turn
        elif not folded:
            if ts is not None:
                base = ts  # this top-level request is the origin for the next one
            if not is_asset:  # a new top-level document: start a fresh cascade
                cascade = {entry.path} if entry.path else set()
                if ts is not None:
                    page_ts = ts
        rows.append(
            {
                "time": when,
                "method": entry.method or "–",
                "path": request[:90] or "–",
                "status": entry.status,
                "bytes": entry.bytes_sent,
                "referer": _referer_display(entry.referer, entry.host_header, site),
                "child": child,
            }
        )
    return {
        # The true total, so the view can say "N of M"; a capped sample shows fewer.
        "total": profile.features.request_count,
        "shown": len(rows),
        # The absolute first-request time, shown once above the table so the offset
        # column can stay narrow.
        "first_time": fmt_ts(first_ts),
        "rows": rows,
    }


def build_member_view(
    profile: ClientProfile, *, limit: int, site: str | None = None
) -> dict[str, object]:
    """One client's inspect view as display-ready JSON (the same values the
    Markdown renderer prints, so the two never drift). ``site`` is the analysed
    site's host, used to shorten same-site referers in the trace."""
    cls = profile.classification
    feats = profile.features
    return {
        "label": client_label(profile),
        "kind_badge": _kind_badge(cls.primary),
        "confidence": f"{cls.confidence:.0%}",
        "ip": profile.client_id.ip,
        "network": profile.network,
        "user_agent": elide_ua(feats.user_agent, is_browser=cls.primary is Kind.BROWSER) or "–",
        "requests": f"{feats.request_count:,}",
        "bandwidth": human_bytes(feats.total_bytes),
        "span": human_duration(feats.duration_seconds),
        "seen": f"{fmt_ts(feats.first_seen)} → {fmt_ts(feats.last_seen)}",
        "signals": _signals_view(profile),
        "tags": _tags_view(profile),
        "compliance": _compliance_view(profile),
        "wba": [list(row) for row in wba_rows(profile)],
        "features": [list(row) for row in feature_rows(feats)],
        "trace": _trace_view(profile, limit=limit, site=site),
    }


def build_group_view(
    group: ActorGroup, *, limit: int, site: str | None = None
) -> dict[str, object]:
    """An actor group as JSON: one card per member, biggest first.

    Members of a group share a User-Agent (that is the folding key), differing only
    by IP/ASN -- one actor spread across addresses -- so each gets a full card, the
    way ``inspect --actor`` shows them. (A same-IP User-Agent rotation is not one
    group here: each UA is its own row/file.)
    """
    members = sorted(group.members, key=lambda p: p.features.request_count, reverse=True)
    return {
        "slug": group.slug,
        "kind_badge": _kind_badge(group.lead.classification.primary),
        "count": len(members),
        "members": [build_member_view(m, limit=limit, site=site) for m in members],
    }


def _infer_site_host(profiles: Sequence[ClientProfile]) -> str | None:
    """Guess the analysed site's host from the sampled traces, for shortening
    same-site referers when the log itself carries no host (no ``%v`` / Host).

    A site's own access log is dominated by same-site navigation, so the most
    common Referer host across the retained traces is almost always the site
    itself. To avoid crowning an off-site host on a small or referral-heavy sample
    (which would invert the shortening -- off-site referers shown as bare paths),
    only accept a host that is an outright majority of the hosted referers; when no
    host dominates, return ``None`` and leave referers full. For an authoritative
    answer, log ``%v`` (server name) so ``result.site`` is set and this isn't used.
    """
    hosts: Counter[str] = Counter()
    for profile in profiles:
        for entry in profile.entries:
            host = _referer_host(entry.referer)
            if host:
                hosts[host] += 1
    if not hosts:
        return None
    top, count = hosts.most_common(1)[0]
    return top if count * 2 > sum(hosts.values()) else None


def rendered_groups(profiles: Sequence[ClientProfile], *, top: int) -> list[ActorGroup]:
    """Exactly the actor groups the HTML report renders as rows, per kind -- the
    only ones a row can link to. Mirrors ``_kind_section``: the ``top`` shown plus
    the ``_EXPAND_LIMIT`` "Show more" tail (whichever reaches further)."""
    cap = max(top, _EXPAND_LIMIT)
    groups: list[ActorGroup] = []
    for kind_profiles in by_kind(tuple(profiles)).values():
        groups.extend(group_actors(kind_profiles)[:cap])
    return groups


def write_inspect_bundle(
    profiles: Sequence[ClientProfile],
    data_dir: Path,
    *,
    limit: int,
    top: int,
    site: str | None = None,
) -> tuple[int, str]:
    """Write one ``<slug>.json`` per rendered actor group into ``data_dir``.

    Returns ``(count, digest)``: the number of files written and a short content
    digest over all of them. The digest is the report's cache-busting token -- the
    viewer appends it as ``?v=<digest>`` when fetching a client's data file, so a
    republished report re-fetches only when the data actually changed (new log data
    *or* a code change to what the files contain), not on every publish. Derived from
    the file bodies, sorted by slug, so it is deterministic and independent of write
    order.

    The slugs match the ``data-inspect`` attributes the report emits, so every linkable
    row resolves to a file. The report references this directory by a fixed relative
    name, so ``data_dir`` is named after the report (``<report-stem>.inspect``) and
    belongs to this report alone: existing ``*.json`` in it are cleared first, pruning
    files from clients that have since vanished (or an earlier, larger run). ``site`` is
    the analysed site's host, used to shorten same-site referers; when unset (the log
    carries no host) it is inferred from the traces.
    """
    site = site or _infer_site_host(profiles)
    data_dir.mkdir(parents=True, exist_ok=True)
    for stale in data_dir.glob("*.json"):
        stale.unlink()
    blobs: list[tuple[str, str]] = []
    for group in rendered_groups(profiles, top=top):
        view = build_group_view(group, limit=limit, site=site)
        blob = json.dumps(view, ensure_ascii=False)
        (data_dir / f"{group.slug}.json").write_text(blob, encoding="utf-8")
        blobs.append((group.slug, blob))
    fingerprint = "\0".join(f"{slug}\0{blob}" for slug, blob in sorted(blobs))
    digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:12]
    return len(blobs), digest
