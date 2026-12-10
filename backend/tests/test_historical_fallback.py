"""Historical fallback URL extraction helpers."""

import json

from app.providers.historical_fallback_provider import (
    extract_cdx_urls,
    extract_commoncrawl_urls,
    extract_urlscan_result_urls,
    extract_urlscan_urls,
    is_noisy_candidate,
    normalize_candidate,
)


def test_is_noisy_candidate_rejects_malformed_archive_urls():
    assert is_noisy_candidate('http://www.example.com/%22class=%22kk')
    assert is_noisy_candidate('http://www.example.com/"class="sitemap_link')
    assert is_noisy_candidate("http://www.example.com/a%5Cb")
    assert not is_noisy_candidate("https://www.example.com/travel/home/public")
    assert not is_noisy_candidate("https://www.example.com/search?q=hello%20world")


def test_normalize_candidate():
    assert normalize_candidate("https://www.example.com/a#frag") == "https://www.example.com/a"
    assert normalize_candidate("ftp://example.com/file") == ""
    assert normalize_candidate("not-a-url") == ""
    assert normalize_candidate("https://example.com") == "https://example.com"


def test_extract_urlscan_urls_filters_to_requested_hosts():
    payload = {
        "results": [
            {
                "page": {"url": "https://www.example.com/travel/home/public"},
                "task": {"url": "https://www.example.com/travel/home/public"},
            },
            {
                "page": {"url": "https://accounts.example.com/login"},
                "task": {"url": "https://accounts.example.com/login"},
            },
            {
                "page": {"url": "https://www.example.com/content/info#section"},
                "task": {"url": "https://www.example.com/"},
            },
        ]
    }
    urls = extract_urlscan_urls(payload, {"www.example.com"})
    assert urls == [
        "https://www.example.com/travel/home/public",
        "https://www.example.com/travel/home/public",
        "https://www.example.com/content/info",
        "https://www.example.com/",
    ]


def test_extract_commoncrawl_urls_parses_json_lines():
    body = "\n".join(
        [
            json.dumps({"url": "https://www.example.com/a", "status": "200"}),
            json.dumps({"url": "https://other.example.com/b"}),
            "not json",
            json.dumps({"url": "http://www.example.com/c#x"}),
        ]
    )
    urls = extract_commoncrawl_urls(body, {"www.example.com"})
    assert urls == ["https://www.example.com/a", "http://www.example.com/c"]


def test_extract_cdx_urls_parses_rows_and_filters_hosts():
    body = json.dumps(
        [
            ["original"],
            ["http://www.example.com:80/"],
            ["https://www.example.com/travel/home/public"],
            ["https://accounts.example.com/login"],
            ["https://www.example.com/content/info#frag"],
        ]
    )
    urls = extract_cdx_urls(body, {"www.example.com"})
    assert urls == [
        "http://www.example.com:80/",
        "https://www.example.com/travel/home/public",
        "https://www.example.com/content/info",
    ]
    assert extract_cdx_urls("not json", {"www.example.com"}) == []


def test_extract_urlscan_result_urls_walks_request_list():
    payload = {
        "data": {
            "requests": [
                {"request": {"request": {"url": "https://www.example.com/api/v1/x"}}},
                {"request": {"url": "https://www.example.com/js/app.js"}},
                {"url": "https://accounts.example.com/login"},
                {"request": {"request": {"url": "https://cdn.example.net/lib.js"}}},
            ]
        }
    }
    urls = extract_urlscan_result_urls(payload, {"www.example.com"})
    assert urls == [
        "https://www.example.com/api/v1/x",
        "https://www.example.com/js/app.js",
    ]
