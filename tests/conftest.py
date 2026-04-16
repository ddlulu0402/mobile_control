import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: tests that require live LLM (Claude SDK)")
