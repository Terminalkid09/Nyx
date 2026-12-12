from modules.clickbandit.service import ClickbanditService


def test_poc_escapes_labels_and_target_in_text_and_attributes():
    service = ClickbanditService()
    poc = service.generate_poc(
        "https://example.test/<script>alert(1)</script>",
        [{
            "url": "https://example.test/frame",
            "opacity": 0.5,
            "position": {"x": 1, "y": 2},
            "size": {"width": 300, "height": 200},
            "label": "<img src=x onerror=alert(1)>",
        }],
        {},
    )

    assert "<script>alert(1)</script>" not in poc
    assert "<img src=x onerror=alert(1)>" not in poc
    assert "&lt;script&gt;" in poc
    assert "&lt;img src=x" in poc


def test_poc_rejects_non_http_frame_schemes():
    service = ClickbanditService()
    poc = service.generate_poc(
        "https://example.test/",
        [{
            "url": "javascript:alert(1)",
            "position": {"x": "0", "y": "0"},
            "size": {"width": "100", "height": "100"},
            "label": "frame",
        }],
        {},
    )

    assert "javascript:" not in poc
    assert 'src="about:blank"' in poc
