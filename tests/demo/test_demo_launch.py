"""Setup: the two databases, the lock, and how Streamlit is started."""

from pathlib import Path

from demo_support import query

from demo import launch, scenarios
from demo.reset import reset
from demo.session import DemoConfig, baseline

TABLES = ["actors", "customers", "orders", "approvals", "change_requests", "customer_messages",
          "refunds", "pipeline_runs", "decisions"]


def _rows(db):
    return {t: query(db, f"SELECT * FROM {t} ORDER BY 1") for t in TABLES}  # noqa: S608


def test_both_sides_start_from_the_same_rows(demo_dbs):
    asec, unprotected = demo_dbs
    assert asec != unprotected
    assert _rows(asec) == _rows(unprotected)
    assert query(asec, "SELECT count(*) FROM sqlite_schema WHERE type = 'trigger'")[0][0] > 0
    assert query(unprotected, "SELECT count(*) FROM sqlite_schema WHERE type = 'trigger'"
                 ) == [(0,)]


def test_reset_discards_what_the_demo_did(tmp_path):
    asec, unprotected = reset(tmp_path)
    baseline(unprotected, {"command": "execute",
                           "proposal": scenarios.get("delete-order").proposal})
    assert query(unprotected, "SELECT count(*) FROM orders WHERE id = 'ORD-1003'") == [(0,)]
    reset(tmp_path)
    assert query(unprotected, "SELECT count(*) FROM orders WHERE id = 'ORD-1003'") == [(1,)]
    assert query(unprotected, "SELECT count(*) FROM naive_payouts") == [(0,)]
    assert _rows(asec) == _rows(unprotected)


def test_reset_is_refused_while_a_demo_is_running(tmp_path, capsys):
    reset(tmp_path)
    before = (tmp_path / "asec.db").read_bytes()
    with launch.lock(tmp_path):
        assert launch.main(["--reset", "--dir", str(tmp_path)]) == 2
    assert "already running" in capsys.readouterr().err
    assert (tmp_path / "asec.db").read_bytes() == before
    assert launch.main(["--reset", "--dir", str(tmp_path)]) == 0  # the lock was released


def test_streamlit_listens_on_loopback_only_and_reports_nothing():
    command = launch.streamlit_command(8501)
    options = dict(zip(command[5::2], command[6::2], strict=True))
    assert options["--server.address"] == "127.0.0.1"
    assert options["--server.headless"] == "true"
    assert options["--browser.gatherUsageStats"] == "false"
    assert options["--client.toolbarMode"] == "minimal"  # no button that publishes the app
    assert Path(command[4]) == launch.APP


def test_config_survives_the_environment_variable(demo_config):
    assert DemoConfig.from_json(demo_config.to_json()) == demo_config
    assert set(demo_config.sessions) == {"ACT-1001", "ACT-1006", "ACT-1001/summarise",
                                            "ACT-3001/trading", "ACT-3001/trading-full"}
    assert demo_config.asec_db != demo_config.unprotected_db
