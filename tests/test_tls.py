"""Tests for the TLS-version tag: parsing, the mix, the tag, folded rows and the hover."""

from __future__ import annotations

import json

import pytest

from agent_census.classify.tags import OBSERVATIONAL_DISPLAY_TAGS, derive_tag_evidence
from agent_census.features import extract_features
from agent_census.model import Classification, ClientFeatures, ClientId, ClientProfile, Kind
from agent_census.parsing.apache import ApacheParser
from agent_census.parsing import resolve
from agent_census.pipeline import KindRollup
from agent_census.report.aggregate import group_actors
from agent_census.report.format import tag_title
from agent_census.report.html import _kind_section as html_section
from agent_census.report.inspect_data import _tags_view
from agent_census.report.markdown import _kind_section as md_section
from agent_census.tls import TLS_TAGS, entry_tls_version, normalise_tls, tls_mix, tls_tag

from .factories import entry


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("TLSv1.3", "1.3"),
        ("TLSv1.2", "1.2"),
        ("TLSv1.1", "1.1"),
        ("TLSv1", "1.0"),
        ("tlsv1.3", "1.3"),
        ("SSLv3", None),  # not tracked
        ("none", None),  # Cloudflare: plaintext request
        ("unknown", None),
        ("-", None),  # Apache: no SSL on the connection
        ("", None),
        (None, None),
    ],
)
def test_normalise_tls(raw: str | None, expected: str | None) -> None:
    assert normalise_tls(raw) == expected


def test_entry_tls_version_reads_both_sources() -> None:
    assert entry_tls_version({"ssl:SSL_PROTOCOL": "TLSv1.2"}) == "1.2"
    assert entry_tls_version({"ClientSSLProtocol": "TLSv1.3"}) == "1.3"
    assert entry_tls_version({"ClientASN": "1"}) is None


def test_tag_names() -> None:
    assert tls_tag({"1.3": 10}) == "tls-1.3"
    assert tls_tag({"1.1": 4}) == "tls-1.1"
    assert tls_tag({"1.3": 9, "1.2": 1}) == "tls-mixed-1.2-1.3"  # oldest first, whatever the share
    assert tls_tag({"1.3": 1, "1.2": 1, "1.1": 1}) == "tls-mixed-1.1-1.2-1.3"
    assert tls_tag({"1.2": 0}) is None
    assert tls_tag({}) is None
    assert tls_tag({"1.3": 1, "1.0": 1}) in TLS_TAGS


def test_tag_set_covers_every_mix() -> None:
    # four singles + every mix of two, three and four versions
    assert len(TLS_TAGS) == 4 + 6 + 4 + 1


def test_mix_sentence() -> None:
    assert tls_mix({"1.3": 90, "1.2": 10}) == "90% TLS 1.3, 10% TLS 1.2 by requests"
    assert tls_mix({"1.2": 1, "1.3": 3}) == "75% TLS 1.3, 25% TLS 1.2 by requests"
    assert tls_mix({"1.3": 10}) == "100% TLS 1.3 by requests"
    assert tls_mix({"1.3": 1000, "1.2": 1}) == "100% TLS 1.3, <1% TLS 1.2 by requests"
    assert tls_mix({"1.2": 1, "1.3": 1}) == "50% TLS 1.3, 50% TLS 1.2 by requests"  # tie: newest first
    assert tls_mix({}) == ""


def test_mix_half_percent_is_not_rounded_to_zero() -> None:
    # exactly 0.5% -- round() would give the even neighbour, 0
    assert tls_mix({"1.3": 199, "1.2": 1}) == "100% TLS 1.3, 1% TLS 1.2 by requests"
    assert tls_mix({"1.3": 1000, "1.2": 1}).endswith("<1% TLS 1.2 by requests")


def test_features_count_versions_and_ignore_unlogged() -> None:
    entries = [
        entry("/a", extra={"ssl:SSL_PROTOCOL": "TLSv1.3"}),
        entry("/b", extra={"ssl:SSL_PROTOCOL": "TLSv1.3"}),
        entry("/c", extra={"ssl:SSL_PROTOCOL": "TLSv1.2"}),
        entry("/d", extra={"ssl:SSL_PROTOCOL": "-"}),
        entry("/e"),
    ]
    assert extract_features(entries).tls_counts == {"1.3": 2, "1.2": 1}


def test_features_without_tls_data_have_no_counts() -> None:
    assert extract_features([entry("/a"), entry("/b")]).tls_counts == {}


def test_cloudflare_parser_carries_the_protocol() -> None:
    line = json.dumps({"ClientIP": "203.0.113.5", "ClientSSLProtocol": "TLSv1.3"})
    out = list(resolve("cloudflare", {}).parse_lines([line]))[0]
    assert out.entry is not None
    assert entry_tls_version(out.entry.extra) == "1.3"
    plain = json.dumps({"ClientIP": "203.0.113.5", "ClientSSLProtocol": "none"})
    out = list(resolve("cloudflare", {}).parse_lines([plain]))[0]
    assert out.entry is not None
    assert entry_tls_version(out.entry.extra) is None


def _tags(counts: dict[str, int], *, aggregate: bool = False) -> dict[str, str]:
    features = ClientFeatures(request_count=sum(counts.values()) or 1, tls_counts=counts)
    return derive_tag_evidence(features, None, None, aggregate=aggregate)


def test_tag_carries_the_mix_as_evidence() -> None:
    tags = _tags({"1.3": 9, "1.2": 1})
    assert tags["tls-mixed-1.2-1.3"] == "90% TLS 1.3, 10% TLS 1.2 by requests"
    assert not (set(tags) & TLS_TAGS) - {"tls-mixed-1.2-1.3"}


def test_uniform_client_gets_a_single_version_tag() -> None:
    assert "tls-1.3" in _tags({"1.3": 5})


def test_no_tag_without_logged_versions() -> None:
    assert not set(_tags({})) & TLS_TAGS


def test_no_tag_on_a_display_aggregate() -> None:
    assert not set(_tags({"1.3": 5}, aggregate=True)) & TLS_TAGS


def test_tls_tags_are_not_unioned_on_folded_rows() -> None:
    assert not TLS_TAGS & OBSERVATIONAL_DISPLAY_TAGS


def test_tag_title_has_a_generic_fallback() -> None:
    assert "TLS" in tag_title("tls-1.3")
    assert tag_title("tls-mixed-1.2-1.3")


def _profile(ip: str, counts: dict[str, int]) -> ClientProfile:
    tag = tls_tag(counts)
    return ClientProfile(
        client_id=ClientId(ip=ip, user_agent="bot/1"),
        entries=(),
        features=ClientFeatures(request_count=sum(counts.values()), tls_counts=counts),
        classification=Classification(
            primary=Kind.SCRAPER,
            confidence=0.7,
            evidence=("x",),
            tags=frozenset({tag}) if tag else frozenset(),
        ),
    )


def _rollup(clients: int, requests: int) -> KindRollup:
    return KindRollup(clients=clients, requests=requests)


def test_members_with_different_versions_still_fold_into_one_actor() -> None:
    groups = group_actors([_profile("1.1.1.1", {"1.3": 5}), _profile("2.2.2.2", {"1.2": 5})])
    assert len(groups) == 1 and groups[0].collapsed


def test_folded_actor_gets_one_tag_from_the_summed_mix() -> None:
    (group,) = group_actors([_profile("1.1.1.1", {"1.3": 80}), _profile("2.2.2.2", {"1.2": 20})])
    assert group.tls_counts == {"1.3": 80, "1.2": 20}
    assert group.observational_tags == frozenset({"tls-mixed-1.2-1.3"})


def test_html_hover_shows_the_mix_on_client_and_folded_rows() -> None:
    single = html_section(
        Kind.SCRAPER, [_profile("1.1.1.1", {"1.3": 9, "1.2": 1})], _rollup(1, 10), top=5
    )
    assert 'title="90% TLS 1.3, 10% TLS 1.2 by requests">tls-mixed-1.2-1.3<' in single

    folded = html_section(
        Kind.SCRAPER,
        [_profile("1.1.1.1", {"1.3": 80}), _profile("2.2.2.2", {"1.2": 20})],
        _rollup(2, 100),
        top=5,
    )
    # The summary row carries the fold's mix, and only that tag (member rows show none).
    assert 'title="80% TLS 1.3, 20% TLS 1.2 by requests">tls-mixed-1.2-1.3<' in folded
    assert ">tls-1.3<" not in folded and ">tls-1.2<" not in folded


def test_apache_parser_yields_a_countable_version() -> None:
    # The real %{SSL_PROTOCOL}x directive, not a hand-typed extra key.
    fmt = '%h %t "%r" %>s %b "%{User-Agent}i" "%{SSL_PROTOCOL}x"'
    lines = [
        f'192.0.2.1 [10/Oct/2026:13:55:3{i} +0000] "GET /{i} HTTP/1.1" 200 1 "bot/1" "{v}"'
        for i, v in enumerate(["TLSv1.3", "TLSv1.3", "TLSv1.2", "-"])
    ]
    entries = [o.entry for o in ApacheParser(fmt).parse_lines(iter(lines)) if o.entry]
    assert extract_features(entries).tls_counts == {"1.3": 2, "1.2": 1}


def test_markdown_folded_row_shows_one_tls_tag() -> None:
    profiles = [_profile("1.1.1.1", {"1.3": 80}), _profile("2.2.2.2", {"1.2": 20})]
    text = "\n".join(md_section(Kind.SCRAPER, profiles, _rollup(2, 100), top=5))
    assert "tls-mixed-1.2-1.3" in text
    assert "tls-1.3" not in text and "tls-1.2" not in text


def test_html_cluster_row_hover_shows_its_merged_mix() -> None:
    # A many-IP fold (member_ips) is one merged profile, rendered by _folded_tbody.
    prof = ClientProfile(
        client_id=ClientId(ip="Acme", user_agent=None),
        entries=(),
        features=ClientFeatures(request_count=100, tls_counts={"1.3": 70, "1.2": 30}),
        classification=Classification(
            primary=Kind.AI_CRAWLER,
            confidence=0.6,
            evidence=("ASN",),
            tags=frozenset({"tls-mixed-1.2-1.3"}),
        ),
        member_ips=("5.188.0.1", "5.188.7.2"),
        network="Acme",
    )
    html = html_section(Kind.AI_CRAWLER, [prof], _rollup(1, 100), top=5)
    assert 'title="70% TLS 1.3, 30% TLS 1.2 by requests">tls-mixed-1.2-1.3<' in html


def test_inspect_chip_hover_is_the_clients_mix() -> None:
    prof = ClientProfile(
        client_id=ClientId(ip="1.1.1.1", user_agent="bot/1"),
        entries=(),
        features=ClientFeatures(request_count=10, tls_counts={"1.3": 9, "1.2": 1}),
        classification=Classification(
            primary=Kind.SCRAPER,
            confidence=0.7,
            evidence=("x",),
            tags=frozenset({"tls-mixed-1.2-1.3"}),
            tag_evidence=(("tls-mixed-1.2-1.3", "90% TLS 1.3, 10% TLS 1.2 by requests"),),
        ),
    )
    (view,) = _tags_view(prof)
    assert 'title="90% TLS 1.3, 10% TLS 1.2 by requests"' in str(view["chip"])
