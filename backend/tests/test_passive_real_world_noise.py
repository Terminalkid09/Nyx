"""Passive checks must not turn ordinary CMS HTML into high-severity findings.

The 2026-12 photosamo passive run exposed several checks that fell back to the
response body as if it were a request. These tests lock the request-side
contract and keep the positive cases working.
"""
import json

import pytest

from modules.scanner.passive.checks.auth_default_creds import AuthDefaultCredsCheck
from modules.scanner.passive.checks.biz_captcha_direct import BizCaptchaDirectCheck
from modules.scanner.passive.checks.cache_poisoning import CachePoisoningCheck
from modules.scanner.passive.checks.cache_static_dynamic import CacheStaticDynamicCheck
from modules.scanner.passive.checks.dom_clobbering import DomClobberingCheck
from modules.scanner.passive.checks.graphql_aliases import GraphqlAliasesCheck
from modules.scanner.passive.checks.misc_head_enabled import MiscHeadEnabledCheck
from modules.scanner.passive.checks.misc_mass_assignment import MiscMassAssignmentCheck
from modules.scanner.passive.checks.open_redirect import OpenRedirectCheck
from modules.scanner.passive.checks.open_redirect_passive import OpenRedirectPassiveCheck
from modules.scanner.passive.checks.passive_tech_fingerprint import PassiveTechFingerprintCheck
from modules.scanner.passive.checks.sqli_boolean_indicators import SqliBooleanIndicatorsCheck
from modules.scanner.passive.checks.ssti_jade import SstiJadeCheck
from modules.scanner.passive.checks.xss_more_variants import XssMoreVariantsCheck


WORDPRESS_HTML = """
<!DOCTYPE html><html><head><script src="/wp-includes/js/jquery.js"></script></head>
<body><a id="config" href="/">menu</a>
<p>true and false are words in this article; role is a normal word.</p>
<form name="search"><input name="s"></form>
<script>var existing = 1;</script>
</body></html>
"""


def _response(url: str = "https://www.photosamo.com/", body: str = WORDPRESS_HTML) -> dict:
    return {
        "method": "GET",
        "url": url,
        "status": 200,
        "headers": {"content-type": "text/html"},
        "request_headers": {"accept": "text/html"},
        "body": body,
        "response_body": body,
        "request_body": "",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "check",
    [
        SqliBooleanIndicatorsCheck(),
        SstiJadeCheck(),
        XssMoreVariantsCheck(),
        AuthDefaultCredsCheck(),
        MiscMassAssignmentCheck(),
        BizCaptchaDirectCheck(),
        DomClobberingCheck(),
        GraphqlAliasesCheck(),
        MiscHeadEnabledCheck(),
    ],
)
async def test_wordpress_html_is_not_a_vulnerability(check):
    results = await check.run(_response(), {})
    assert results == [], check.name


@pytest.mark.asyncio
async def test_robots_admin_path_is_not_default_credentials():
    robots = "User-agent: *\nDisallow: /wp-admin/\nSitemap: https://www.photosamo.com/sitemap.xml\n"
    results = await AuthDefaultCredsCheck().run(
        _response("https://www.photosamo.com/robots.txt", robots), {}
    )
    assert results == []


@pytest.mark.asyncio
async def test_sqli_boolean_indicator_still_fires_on_a_real_reflection():
    event = _response(
        "https://target.test/item?id=1",
        "query: 1=1 returns rows; query: 1=2 returns none",
    )
    results = await SqliBooleanIndicatorsCheck().run(event, {})
    assert len(results) == 1
    assert results[0].cwe == "CWE-89"


@pytest.mark.asyncio
async def test_ssti_jade_still_fires_on_a_reflected_expression():
    event = _response("https://target.test/?q=x")
    event["request_body"] = "#{7*7}"
    event["body"] = event["response_body"] = "<html>#{7*7}</html>"
    results = await SstiJadeCheck().run(event, {})
    assert len(results) == 1


@pytest.mark.asyncio
async def test_xss_variant_still_fires_when_the_request_value_is_reflected():
    event = _response(
        "https://target.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "<html><script>alert(1)</script></html>",
    )
    results = await XssMoreVariantsCheck().run(event, {})
    assert len(results) == 1


@pytest.mark.asyncio
async def test_mass_assignment_still_fires_on_a_json_request():
    event = _response("https://target.test/api")
    event["request_headers"] = {"content-type": "application/json"}
    event["request_body"] = json.dumps({"name": "a", "role": "admin"})
    results = await MiscMassAssignmentCheck().run(event, {})
    assert len(results) == 1


@pytest.mark.asyncio
async def test_graphql_alias_check_still_fires_on_a_graphql_request():
    event = _response("https://target.test/graphql")
    event["request_headers"] = {"content-type": "application/json"}
    event["request_body"] = json.dumps({
        "query": "{a: user(id:1){id} b: user(id:2){id} c: user(id:3){id} d: user(id:4){id} e: user(id:5){id}}"
    })
    results = await GraphqlAliasesCheck().run(event, {})
    assert len(results) == 1


@pytest.mark.asyncio
async def test_dom_clobbering_still_fires_when_script_uses_the_global():
    body = '<a id="config"></a><script>window.config = {debug: true};</script>'
    results = await DomClobberingCheck().run(_response(body=body), {})
    assert len(results) == 1


@pytest.mark.asyncio
async def test_head_check_only_runs_on_a_head_request():
    event = _response()
    event["method"] = "HEAD"
    results = await MiscHeadEnabledCheck().run(event, {})
    assert len(results) == 1


@pytest.mark.asyncio
async def test_same_origin_redirect_is_not_an_open_redirect():
    event = _response("https://www.photosamo.com/visione-laterale/")
    event["status"] = 301
    event["headers"] = {"location": "https://www.photosamo.com/"}
    assert await OpenRedirectCheck().run(event, {}) == []
    assert await OpenRedirectPassiveCheck().run(event, {}) == []


@pytest.mark.asyncio
async def test_external_redirect_is_still_an_open_redirect():
    event = _response("https://www.photosamo.com/go")
    event["status"] = 302
    event["headers"] = {"location": "https://evil.example/"}
    assert len(await OpenRedirectCheck().run(event, {})) == 1
    assert len(await OpenRedirectPassiveCheck().run(event, {})) == 1


@pytest.mark.asyncio
async def test_missing_cache_control_is_not_cache_poisoning():
    assert await CachePoisoningCheck().run(_response(), {}) == []


@pytest.mark.asyncio
async def test_public_cache_control_is_still_reported():
    event = _response()
    event["headers"] = {
        "content-type": "text/html",
        "cache-control": "public, max-age=600",
    }
    results = await CachePoisoningCheck().run(event, {})
    assert any(result.title == "Dynamic response marked as publicly cacheable" for result in results)


@pytest.mark.asyncio
async def test_cache_busting_assets_are_informational():
    event = _response(body='<script src="/app.js?ver=1712345678901"></script>')
    results = await CacheStaticDynamicCheck().run(event, {})
    assert len(results) == 1
    assert results[0].severity == "info"


@pytest.mark.asyncio
async def test_tech_fingerprint_keeps_generator_versions_and_plugin_slugs():
    body = (
        '<meta name="generator" content="WordPress 7.2"/>'
        '<meta name="generator" content="All in One SEO (AIOSEO) 5.0.4"/>'
        '<link href="/wp-content/plugins/wpforms-lite/assets/x.css">'
    )
    results = await PassiveTechFingerprintCheck().run({"body": body, "headers": {}}, {})
    assert len(results) == 1
    assert "WordPress 7.2" in results[0].title
    assert "AIOSEO" in results[0].title
    assert "wpforms-lite" in results[0].title
