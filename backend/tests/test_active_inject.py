from modules.scanner.active.inject import inject_param, inject_param_name


def test_name_injection_renames_query_parameter():
    request, location = inject_param_name(
        {"method": "GET", "url": "http://example.com/?foo=bar&x=1", "headers": {}},
        "foo",
        "nyxcanary",
    )
    assert location == "query"
    assert "nyxcanary=bar" in request["url"]
    assert "foo=" not in request["url"]
    assert "x=1" in request["url"]


def test_name_injection_renames_form_field():
    request, location = inject_param_name(
        {
            "method": "POST",
            "url": "http://example.com/",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": "foo=bar&x=1",
        },
        "foo",
        "nyxcanary",
    )
    assert location == "form"
    assert request["body"] == "nyxcanary=bar&x=1"
    assert request["request_body"] == "nyxcanary=bar&x=1"


def test_name_injection_renames_header():
    request, location = inject_param_name(
        {
            "method": "GET",
            "url": "http://example.com/",
            "headers": {"X-Test": "value"},
        },
        "X-Test",
        "X-NyxCanary",
    )
    assert location == "header"
    assert request["headers"] == {"X-NyxCanary": "value"}


def test_name_injection_renames_cookie():
    request, location = inject_param_name(
        {
            "method": "GET",
            "url": "http://example.com/",
            "headers": {"Cookie": "session=1; foo=bar"},
        },
        "foo",
        "nyxcanary",
    )
    assert location == "cookie"
    assert request["headers"]["Cookie"] == "session=1; nyxcanary=bar"


def test_name_injection_returns_empty_location_when_absent():
    request, location = inject_param_name(
        {"method": "GET", "url": "http://example.com/?x=1", "headers": {}},
        "missing",
        "nyxcanary",
    )
    assert location == ""
    assert request["url"] == "http://example.com/?x=1"


def test_value_injection_still_works_after_name_helper():
    request, location = inject_param(
        {"method": "GET", "url": "http://example.com/?foo=bar", "headers": {}},
        "foo",
        "payload",
    )
    assert location == "query"
    assert "foo=payload" in request["url"]
