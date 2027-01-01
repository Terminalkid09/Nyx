from modules.wordlists import catalog


def test_catalog_describes_bundled_lists_without_duplicates():
    items = catalog.list_catalog()
    assert items
    paths = [item["path"] for item in items]
    assert len(paths) == len(set(paths))
    for item in items:
        assert item["name"].endswith(".txt")
        assert item["lines"] >= 0
        assert len(item["sha256"]) == 64
        assert item["category"]
        assert item["license"]


def test_preview_and_estimate_are_consistent():
    path = str((catalog._backend_root() / "wordlists" / "api.txt").resolve())
    preview = catalog.preview(path, limit=5)
    assert preview is not None
    assert preview["lines"] >= len(preview["preview"])
    assert preview["preview"][0]["line"] == 1

    lines = preview["lines"]
    one = catalog.estimate([path], positions=1, attack_type="sniper")
    assert one["total_requests"] == lines

    two = catalog.estimate([path, path], positions=2, attack_type="clusterbomb")
    assert two["total_requests"] == lines * lines

    repeated = catalog.estimate([path], positions=2, attack_type="clusterbomb")
    assert repeated["total_requests"] == lines * lines


def test_catalog_rejects_traversal_and_unknown_paths():
    assert catalog.preview("../secrets.txt") is None
    assert catalog.compose(["../secrets.txt"])["lines"] == 0


def test_compose_deduplicates_in_order():
    path = str((catalog._backend_root() / "wordlists" / "api.txt").resolve())
    result = catalog.compose([path, path])
    assert result["sources"]
    assert result["lines"] <= sum(source["lines"] for source in result["sources"])


def test_custom_lists_use_writable_home(monkeypatch, tmp_path):
    monkeypatch.setenv("NYX_HOME", str(tmp_path))
    saved = catalog.save_custom("custom-test.txt", "alpha\nalpha\nbeta\n")
    assert saved["path"].startswith(str(tmp_path))
    assert saved["lines"] == 2
    assert saved["bundled"] is False
    assert any(item["name"] == "custom-test.txt" for item in catalog.list_catalog())

    preview = catalog.preview(saved["path"])
    assert preview is not None
    assert preview["preview"][:2] == [
        {"line": 1, "value": "alpha"},
        {"line": 2, "value": "beta"},
    ]
    assert catalog.delete_custom(saved["path"]) == {"deleted": "custom-test.txt"}
