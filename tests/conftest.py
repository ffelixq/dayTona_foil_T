import pytest

from saferun import analyst


@pytest.fixture(autouse=True)
def fresh_ai_memory():
    """Each test starts with no reused AI answers and no model marked as out of requests."""
    analyst.CACHE.clear()
    analyst.OUT_UNTIL.clear()
    yield
