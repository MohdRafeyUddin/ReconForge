"""Katana single-process crawl options and flag construction."""

from app.providers.katana_provider import (
    KATANA_EXCLUDED_EXTENSIONS,
    build_katana_flags,
    normalize_katana_options,
    select_katana_targets,
)


def test_katana_options_defaults_and_clamping():
    defaults = normalize_katana_options(None)
    assert defaults == {
        "depth": 2,
        "concurrency": 10,
        "timeout": 10,
        "max_duration_seconds": 0,
        "crawl_scope": "all",
        "max_hosts": 50,
    }

    clamped = normalize_katana_options({
        "depth": 99,
        "concurrency": 0,
        "timeout": -5,
        "max_duration_seconds": 999999,
        "crawl_scope": "nonsense",
        "max_hosts": 99999,
    })
    assert clamped["depth"] == 5
    assert clamped["concurrency"] == 1
    assert clamped["timeout"] == 1
    assert clamped["max_duration_seconds"] == 7200
    assert clamped["crawl_scope"] == "all"
    assert clamped["max_hosts"] == 1000

    invalid = normalize_katana_options({
        "depth": "not-a-number",
        "concurrency": None,
        "timeout": "",
        "max_duration_seconds": "bad",
        "max_hosts": "bad",
    })
    assert invalid == defaults


def test_select_katana_targets_scope_modes():
    urls = [
        "https://a.example.com",
        "https://b.example.com",
        "https://c.example.com",
        "https://other.test",
    ]

    assert select_katana_targets(urls, ["a.example.com"], {"crawl_scope": "all"}) == urls

    reps = select_katana_targets(
        urls,
        ["a.example.com", "c.example.com"],
        {"crawl_scope": "representatives"},
    )
    assert reps == ["https://a.example.com", "https://c.example.com"]

    top = select_katana_targets(urls, [], {"crawl_scope": "top_n", "max_hosts": 2})
    assert top == ["https://a.example.com", "https://b.example.com"]

    # Unknown scope falls back to all.
    fallback = select_katana_targets(urls, [], {"crawl_scope": "weird"})
    assert fallback == urls


def test_build_katana_flags_uses_list_mode_and_options():
    flags = build_katana_flags(
        "/mnt/c/temp/targets.txt",
        rate_limit=42,
        options=normalize_katana_options({
            "depth": 3,
            "concurrency": 25,
            "timeout": 15,
        }),
        custom_headers={"X-Bug-Bounty": "researcher"},
        scope={
            "in_scope": ["*.example.com"],
            "out_of_scope": ["admin.example.com"],
        },
    )

    assert flags[flags.index("-list") + 1] == "/mnt/c/temp/targets.txt"
    assert "-u" not in flags  # single batch crawl, not one process per host
    assert flags[flags.index("-d") + 1] == "3"
    assert flags[flags.index("-c") + 1] == "25"
    assert flags[flags.index("-rl") + 1] == "42"
    assert flags[flags.index("-timeout") + 1] == "15"
    assert flags[flags.index("-ef") + 1] == KATANA_EXCLUDED_EXTENSIONS

    header_idx = flags.index("-H")
    assert flags[header_idx + 1] == "X-Bug-Bounty: researcher"
    assert "-cs" in flags
    assert "-cos" in flags
    assert flags[flags.index("-fs") + 1] == "dn"


def test_build_katana_flags_without_optional_flags():
    flags = build_katana_flags(
        "/tmp/targets.txt",
        rate_limit=None,
        options=normalize_katana_options({}),
    )
    assert flags[flags.index("-rl") + 1] == "100"
    assert "-H" not in flags
    assert "-cs" not in flags
    assert "-cos" not in flags
    assert "-fs" not in flags
