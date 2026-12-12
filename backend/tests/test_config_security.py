import pytest
from pydantic import ValidationError

from core.config import Settings


def test_proxy_defaults_to_loopback():
    assert Settings().PROXY_HOST == "127.0.0.1"
    assert Settings().API_HOST == "127.0.0.1"


def test_example_secret_key_is_rejected():
    with pytest.raises(ValidationError):
        Settings(SECRET_KEY="change-me")


def test_empty_secret_key_still_allows_the_desktop_generated_secret():
    assert Settings(SECRET_KEY="").SECRET_KEY == ""
