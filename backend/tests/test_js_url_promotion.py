"""JS URL detection used to promote archived JS into the JS pipeline."""

from app.providers.js_analysis_provider import looks_like_html_document
from app.providers.unified_discovery_provider import looks_like_js_url


def test_looks_like_js_url():
    assert looks_like_js_url(
        "https://www.example.com/travel/global/public/en_gb/js/modernizr.js"
    )
    assert looks_like_js_url("https://www.example.com/app.js?ver=1")
    assert looks_like_js_url("http://www.example.com/app.mjs")
    assert not looks_like_js_url("https://www.example.com/app.css")
    assert not looks_like_js_url("https://www.example.com/page?file=app.js")
    assert not looks_like_js_url("ftp://www.example.com/app.js")
    assert not looks_like_js_url("")


def test_looks_like_html_document_detects_waf_pages():
    assert looks_like_html_document(
        b"<!DOCTYPE html><html><head><title>British Airways</title></head></html>",
        "text/html; charset=UTF-8",
    )
    assert looks_like_html_document(b"<html><head></head></html>", "")
    assert looks_like_html_document(b"  \xef\xbb\xbf<!doctype html><html></html>", "")
    assert looks_like_html_document(b"<meta charset='utf-8'>", "")
    assert not looks_like_html_document(
        b"function foo(){return '<html>';}", "application/javascript"
    )
    assert not looks_like_html_document(b"const a=1;", "text/plain")
