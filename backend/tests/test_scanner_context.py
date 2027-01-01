"""Multi-location context and active matrix regression tests."""
import json
from urllib.parse import parse_qsl

import httpx
import pytest

from modules.scanner.active.matrix import MatrixScanner
from modules.scanner.context import RequestContext
from modules.scanner.finding_metadata import derive_finding_metadata
from modules.scanner.base_check import CheckResult


def _form_event() -> dict:
    return {
        "method": "POST",
        "url": "https://target.test/a/42?q=1&q=2",
        "request_headers": {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Api-Key": "abc",
            "Cookie": "sid=xyz",
        },
        "request_body": "user=alice&user=bob",
    }


def test_context_discovers_every_location():
    context = RequestContext.from_event(_form_event())
    locations = {ref.location for ref in context.parameters()}
    assert {"query", "form", "cookie", "header", "path"} <= locations
    assert len([ref for ref in context.parameters({"query"})]) == 2


def test_context_mutates_query_duplicate_form_cookie_header_and_path():
    context = RequestContext.from_event(_form_event())

    query = next(ref for ref in context.parameters({"query"}) if ref.index == 1)
    assert context.mutate(query, "X")["url"].endswith("?q=1&q=X")

    form = next(ref for ref in context.parameters({"form"}) if ref.index == 0)
    assert parse_qsl(context.mutate(form, "X")["content"]) == [("user", "X"), ("user", "bob")]

    cookie = next(ref for ref in context.parameters({"cookie"}))
    assert "sid=X" in context.mutate(cookie, "X")["headers"]["Cookie"]

    header = next(ref for ref in context.parameters({"header"}) if ref.name == "X-Api-Key")
    assert context.mutate(header, "X")["headers"]["X-Api-Key"] == "X"

    path = next(ref for ref in context.parameters({"path"}) if ref.pointer == "/1")
    mutated = context.mutate(path, "../../etc/passwd")["url"]
    assert "/a/..%2F..%2Fetc%2Fpasswd" in mutated


def test_context_rejects_xml_entity_expansion():
    bomb = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE lolz [<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">'
        '<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">'
        '<!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">'
        '<!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">'
        '<!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">'
        '<!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">'
        '<!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">'
        ']>'
        '<root><value>&lol9;</value></root>'
    )
    context = RequestContext.from_event({
        "method": "POST",
        "url": "https://target.test/api",
        "request_headers": {"Content-Type": "application/xml"},
        "request_body": bomb,
    })
    assert context.parameters({"xml"}) == []


def test_context_mutates_json_pointer():
    event = {
        "method": "POST",
        "url": "https://target.test/api",
        "request_headers": {"Content-Type": "application/json"},
        "request_body": json.dumps({"user": {"name": "alice"}, "items": [1]}),
    }
    context = RequestContext.from_event(event)
    ref = next(ref for ref in context.parameters({"json"}) if ref.pointer == "/user/name")
    assert json.loads(context.mutate(ref, "bob")["content"])["user"]["name"] == "bob"


def test_derive_metadata_from_evidence():
    result = CheckResult(
        triggered=True,
        title="Header problem",
        description="The header 'X-Frame-Options' is missing.",
        evidence="Header 'X-Frame-Options' missing on the response",
    )
    derive_finding_metadata(
        result,
        {"url": "https://target.test/", "response_status": 200},
    )
    assert result.location == "header"
    assert result.param == "X-Frame-Options"
    assert result.confidence in {"firm", "tentative"}


@pytest.mark.asyncio
async def test_matrix_finds_form_xss_with_control():
    def handler(request: httpx.Request) -> httpx.Response:
        values = dict(parse_qsl(request.content.decode()))
        value = values.get("user", "")
        if value.startswith("<svg/onload="):
            return httpx.Response(
                200, headers={"content-type": "text/html"}, text=f"<html>{value}</html>"
            )
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>ok</html>")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "POST",
            "url": "https://target.test/login",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": "user=alice&pass=x",
        },
        checks_filter=["xss"],
        locations={"form"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].location == "form"
    assert results[0].param == "/user/name" or results[0].param in {"user", "pass"}
    assert results[0].confidence == "firm"


@pytest.mark.asyncio
async def test_matrix_confirms_json_ssti_and_cookie_sqli():
    def ssti_handler(request: httpx.Request) -> httpx.Response:
        document = json.loads(request.content.decode())
        value = document.get("name", "")
        text = "2481" if value == "{{827*3}}" else "none"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=text)

    client = httpx.AsyncClient(transport=httpx.MockTransport(ssti_handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "POST",
            "url": "https://target.test/api",
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"name": "alice"}),
        },
        checks_filter=["ssti"],
        locations={"json"},
    )
    assert len(results) == 1
    assert results[0].location == "json"
    assert results[0].confidence == "confirmed"

    def sqli_handler(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        text = "SQLSTATE[42000] syntax error" if "'" in cookie else "ok"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=text)

    client = httpx.AsyncClient(transport=httpx.MockTransport(sqli_handler))
    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "GET",
            "url": "https://target.test/account",
            "headers": {"Cookie": "sid=abc"},
        },
        checks_filter=["sqli"],
        locations={"cookie"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].location == "cookie"


@pytest.mark.asyncio
async def test_matrix_does_not_flag_html_escaped_reflection():
    import html as html_module

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=f"<html>{html_module.escape(value)}</html>",
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/search?q=hello"},
        checks_filter=["xss"],
        locations={"query"},
    )
    await client.aclose()
    assert results == []


@pytest.mark.asyncio
async def test_matrix_flags_a_truncated_xss_tag_reflection():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        if value.startswith("<svg"):
            # Some handlers replace the last character or reformat the value.
            # The executable tag and the unique token are still raw HTML.
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=f"<html>{value[:-1]}Z</html>",
            )
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<html>ok</html>"
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/search?q=hello"},
        checks_filter=["xss"],
        locations={"query"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].cwe == "CWE-79"
    assert "truncation" in results[0].evidence.lower()


@pytest.mark.asyncio
async def test_matrix_uses_paired_sqli_truth_values_without_an_error_page():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        if "1=2" in value:
            body = "<html><p>no rows</p></html>"
        else:
            body = "<html><table>" + "<tr><td>row</td></tr>" * 20 + "</table></html>"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/search?q=benchmark"},
        checks_filter=["sqli"],
        locations={"query"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].cwe == "CWE-89"
    assert "TRUE/FALSE" in results[0].evidence


@pytest.mark.asyncio
async def test_matrix_rejects_a_longer_false_sqli_branch():
    """A safe search field that renders a longer validation page is not SQLi.

    OWASP Benchmark 02366 is a parameter-enumeration safe case: the value
    ``1 AND 1=2`` produces a longer validation page, while a real boolean
    FALSE branch returns fewer rows. Accepting any length split produced one
    false positive; only a shorter FALSE page is a boolean signal.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        if "1=2" in value:
            body = "<html><p>invalid search value, please retry</p></html>"
        else:
            body = "<html><p>Your results are:</p></html>"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/search?q=benchmark"},
        checks_filter=["sqli"],
        locations={"query"},
    )
    await client.aclose()
    assert results == []


@pytest.mark.asyncio
async def test_blind_sqli_requires_a_calibrated_true_false_pair():
    from unittest.mock import patch

    from modules.scanner.active.checks.active_sqli_blind import ActiveSqliBlindCheck

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        if "1=2" in value:
            body = "<html><p>no rows</p></html>"
        else:
            body = "<html><table>" + "<tr><td>row</td></tr>" * 20 + "</table></html>"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with patch(
        "modules.scanner.active.checks.active_sqli_blind.httpx.AsyncClient",
        return_value=client,
    ):
        results = await ActiveSqliBlindCheck().run(
            {"method": "GET", "url": "https://target.test/search?q=alice"},
            ["q"],
        )
    assert len(results) == 1
    assert results[0].cwe == "CWE-89"
    assert "TRUE/FALSE" in results[0].evidence


@pytest.mark.asyncio
async def test_blind_sqli_ignores_a_status_only_split():
    from unittest.mock import patch

    from modules.scanner.active.checks.active_sqli_blind import ActiveSqliBlindCheck

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        if "1=2" in value:
            return httpx.Response(500, text="error")
        return httpx.Response(200, text="<html>ok</html>")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with patch(
        "modules.scanner.active.checks.active_sqli_blind.httpx.AsyncClient",
        return_value=client,
    ):
        results = await ActiveSqliBlindCheck().run(
            {"method": "GET", "url": "https://target.test/search?q=alice"},
            ["q"],
        )
    assert results == []


@pytest.mark.asyncio
async def test_xpath_check_detects_a_parser_error_absent_from_baseline():
    from unittest.mock import patch

    from modules.scanner.active.checks.active_xpath_injection_ext import (
        ActiveXpathInjectionExtCheck,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        if "'" in value:
            return httpx.Response(200, text="Error parsing XPath input: invalid expression")
        return httpx.Response(200, text="<html><p>one result</p></html>")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with patch(
        "modules.scanner.active.checks.active_xpath_injection_ext.httpx.AsyncClient",
        return_value=client,
    ):
        results = await ActiveXpathInjectionExtCheck().run(
            {"method": "GET", "url": "https://target.test/items?q=alice"}, ["q"]
        )
    assert len(results) == 1
    assert results[0].cwe == "CWE-643"


@pytest.mark.asyncio
async def test_xpath_check_detects_a_header_input():
    from unittest.mock import patch

    from modules.scanner.active.checks.active_xpath_injection_ext import (
        ActiveXpathInjectionExtCheck,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.headers.get("x-query", "")
        if "'" in value:
            return httpx.Response(200, text="XPathException: invalid expression")
        return httpx.Response(200, text="<html><p>one result</p></html>")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with patch(
        "modules.scanner.active.checks.active_xpath_injection_ext.httpx.AsyncClient",
        return_value=client,
    ):
        results = await ActiveXpathInjectionExtCheck().run(
            {
                "method": "GET",
                "url": "https://target.test/items",
                "headers": {"X-Query": "alice"},
            },
            ["X-Query"],
        )
    assert len(results) == 1
    assert results[0].cwe == "CWE-643"


@pytest.mark.asyncio
async def test_xpath_check_does_not_treat_a_timeout_as_injection():
    from unittest.mock import patch

    from modules.scanner.active.checks.active_xpath_injection_ext import (
        ActiveXpathInjectionExtCheck,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with patch(
        "modules.scanner.active.checks.active_xpath_injection_ext.httpx.AsyncClient",
        return_value=client,
    ):
        results = await ActiveXpathInjectionExtCheck().run(
            {"method": "GET", "url": "https://target.test/items?q=alice"}, ["q"]
        )
    assert results == []


@pytest.mark.asyncio
async def test_ldap_check_detects_a_calibrated_wildcard_pair():
    from unittest.mock import patch

    from modules.scanner.active.checks.active_ldap_form_fields import (
        ActiveLdapFormFieldsCheck,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("user", "")
        if "nyxnosuchidentity" in value:
            body = "<html><p>no results</p></html>"
        else:
            body = "<html><table>" + "<tr><td>user</td></tr>" * 20 + "</table></html>"
        return httpx.Response(200, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with patch(
        "modules.scanner.active.checks.active_ldap_form_fields.httpx.AsyncClient",
        return_value=client,
    ):
        results = await ActiveLdapFormFieldsCheck().run(
            {"method": "GET", "url": "https://target.test/lookup?user=alice"}, ["user"]
        )
    assert len(results) == 1
    assert results[0].cwe == "CWE-90"
    assert "TRUE/FALSE" in results[0].evidence


@pytest.mark.asyncio
async def test_matrix_uses_paired_xpath_truth_values():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.headers.get("x-query", "")
        if "1'='2" in value or "1 or 1=2" in value:
            body = "<html><p>not found</p></html>"
        else:
            body = "<html><table>" + "<tr><td>row</td></tr>" * 20 + "</table></html>"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "GET",
            "url": "https://target.test/items",
            "headers": {"X-Query": "alice"},
        },
        checks_filter=["xpath"],
        locations={"header"},
        target_params=["X-Query"],
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].cwe == "CWE-643"
    assert "TRUE/FALSE" in results[0].evidence


@pytest.mark.asyncio
async def test_matrix_uses_paired_ldap_wildcard_values():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("user", "")
        if "nyxnosuchidentity" in value:
            body = "<html><p>no results</p></html>"
        else:
            body = "<html><table>" + "<tr><td>user</td></tr>" * 20 + "</table></html>"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/lookup?user=alice"},
        checks_filter=["ldap"],
        locations={"query"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].cwe == "CWE-90"
    assert "TRUE/FALSE" in results[0].evidence


@pytest.mark.asyncio
async def test_matrix_does_not_flag_safe_boolean_shaped_xpath_input():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=f"<html>results for {value}</html>",
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/items?q=alice"},
        checks_filter=["xpath"],
        locations={"query"},
    )
    await client.aclose()
    assert results == []


@pytest.mark.asyncio
async def test_matrix_does_not_flag_safe_search_result_variation_as_sqli():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=f"<html>results for {value}</html>",
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/search?q=benchmark"},
        checks_filter=["sqli"],
        locations={"query"},
    )
    await client.aclose()
    assert results == []


@pytest.mark.asyncio
async def test_matrix_reads_a_windows_file_with_traversal():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("file", "")
        body = "[fonts]\n[extensions]\n" if "windows" in value else "not found"
        return httpx.Response(200, headers={"content-type": "text/plain"}, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/file?file=readme.txt"},
        checks_filter=["lfi"],
        locations={"query"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].cwe == "CWE-22"


@pytest.mark.asyncio
async def test_matrix_uses_a_traversal_deep_enough_for_a_packaged_workdir():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("file", "")
        deep = value.count("../") >= 10 and "windows" in value
        body = "[fonts]\n[extensions]\n" if deep else "not found"
        return httpx.Response(200, headers={"content-type": "text/plain"}, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    # The default payload budget (4) must already contain a deep probe.
    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/file?file=readme.txt"},
        checks_filter=["lfi"],
        locations={"query"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].cwe == "CWE-22"


@pytest.mark.asyncio
async def test_matrix_uses_a_unix_command_marker():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("cmd", "")
        body = "uid=1000(nyx)" if ("id" in value and ";" in value) else "ok"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {"method": "GET", "url": "https://target.test/run?cmd=ping"},
        checks_filter=["cmdi"],
        locations={"query"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].cwe == "CWE-78"


@pytest.mark.asyncio
async def test_matrix_scans_an_explicit_non_standard_header_and_cmdi():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.headers.get("X-Benchmark", "")
        if "where cmd" in value:
            return httpx.Response(200, headers={"content-type": "text/html"}, text="cmd.exe")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="ok")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "GET",
            "url": "https://target.test/a/42",
            "headers": {"X-Benchmark": "benchmark"},
        },
        checks_filter=["cmdi"],
        locations={"header", "path"},
        target_params=["X-Benchmark"],
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].location == "header"
    assert results[0].cwe == "CWE-78"
    assert results[0].payload == "& where cmd"
