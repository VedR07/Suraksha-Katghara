"""Demo test support: a freshly reset demo directory with the trusted service running over it,
as angler-demo builds it. The fixtures are registered by tests/conftest.py."""

import sqlite3
import sys

import pytest

from anglers_guardrail.clock import SystemClock
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.service.server import Service
from demo import launch
from demo.reset import reset
from demo.session import CONFIG_ENV


@pytest.fixture
def demo_dbs(tmp_path):
    return reset(tmp_path / "demo")


@pytest.fixture
def demo_config(demo_dbs):
    asec, unprotected = demo_dbs
    with Service(Pipeline(asec, clock=SystemClock())) as service:
        yield launch.open_config(service, asec, unprotected)


def headless(monkeypatch):
    """The app, run once. Streamlit installs the script as sys.modules["__main__"]; that is put
    back after the test, or a later multiprocessing spawn would re-run the app."""
    from streamlit.testing.v1 import AppTest

    monkeypatch.setitem(sys.modules, "__main__", sys.modules["__main__"])
    return AppTest.from_file(str(launch.APP), default_timeout=90).run()


@pytest.fixture
def demo_app(demo_config, monkeypatch):
    monkeypatch.setenv(CONFIG_ENV, demo_config.to_json())
    return headless(monkeypatch)


def query(db, sql, *args):
    """Read for assertions only."""
    conn = sqlite3.connect(db)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()
