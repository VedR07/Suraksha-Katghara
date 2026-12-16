"""angler-demo --check: each item passes on a fresh reset and fails on what it guards against."""

import socket
from datetime import UTC, datetime, timedelta

import pytest
from demo_support import query

from demo import check, launch, scenarios
from demo.session import baseline


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_every_item_passes_on_a_fresh_reset(demo_dbs, capsys):
    directory = demo_dbs[0].parent
    assert launch.main(["--check", "--dir", str(directory), "--port", str(_free_port())]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[-1] == "READY"
    assert len([line for line in lines if line.startswith("PASS")]) == 6
    assert not [line for line in lines if line.startswith("FAIL")]


def test_the_check_changes_nothing(demo_dbs):
    asec, unprotected = demo_dbs
    before = [db.read_bytes() for db in demo_dbs]
    check.run_checks(asec.parent, _free_port(), out=lambda _: None)
    assert [db.read_bytes() for db in demo_dbs] == before
    assert query(asec, "SELECT count(*) FROM decisions") == [(0,)]


def test_a_used_unprotected_database_is_not_fresh(demo_dbs):
    asec, unprotected = demo_dbs
    baseline(unprotected, {"command": "execute",
                           "proposal": scenarios.get("refund-valid").proposal})
    with pytest.raises(AssertionError, match="already used"):
        check.check_fresh(asec, unprotected)


def test_missing_databases_fail(tmp_path):
    with pytest.raises(AssertionError, match="--reset"):
        check.check_fresh(tmp_path / "asec.db", tmp_path / "unprotected.db")


def test_records_that_expire_during_the_talk_fail(demo_dbs):
    asec, _ = demo_dbs
    check.check_records(asec, datetime.now(UTC))
    with pytest.raises(AssertionError, match="APR-6001"):
        check.check_records(asec, datetime.now(UTC) + timedelta(days=8))


def test_a_port_in_use_fails():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        with pytest.raises(AssertionError, match="in use"):
            check.check_port(s.getsockname()[1])


def test_a_failed_item_makes_the_check_fail(demo_dbs, capsys):
    asec, unprotected = demo_dbs
    baseline(unprotected, {"command": "execute",
                           "proposal": scenarios.get("refund-valid").proposal})
    assert launch.main(["--check", "--dir", str(asec.parent),
                        "--port", str(_free_port())]) == 1
    out = capsys.readouterr().out
    assert "FAIL  databases freshly reset" in out
    assert out.splitlines()[-1] == "NOT READY"
