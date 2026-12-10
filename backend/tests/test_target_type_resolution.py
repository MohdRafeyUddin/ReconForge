"""Target-type resolution: URL seeds stay single-host scans after normalization."""

from app.providers.unified_discovery_provider import (
    detect_target_type,
    resolve_target_type,
)


def test_url_seed_keeps_stored_url_type_after_normalization():
    # The pipeline normalizes "https://www.example.com" to "www.example.com"
    # before detection, which would classify it as a DOMAIN. The stored type
    # (detected from the raw seed) must win so no passive discovery runs.
    assert detect_target_type("https://www.example.com") == "URL"
    assert detect_target_type("www.example.com") == "DOMAIN"
    assert resolve_target_type("www.example.com", "URL") == "URL"
    assert resolve_target_type("www.example.com", "url") == "URL"


def test_falls_back_to_detection_without_stored_url_type():
    assert resolve_target_type("www.example.com") == "DOMAIN"
    assert resolve_target_type("www.example.com", None) == "DOMAIN"
    assert resolve_target_type("www.example.com", "") == "DOMAIN"
    assert resolve_target_type("www.example.com", "DOMAIN") == "DOMAIN"
    assert resolve_target_type("1.2.3.4") == "IP"
    assert resolve_target_type("example.com:8080") == "HOST_PORT"
