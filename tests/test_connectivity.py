"""Tests for read-only TCP connectivity diagnostics."""

from app.services import connectivity


class FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def test_check_tcp_target_reports_reachable(monkeypatch) -> None:
    monkeypatch.setattr(
        connectivity.socket,
        "create_connection",
        lambda *_args, **_kwargs: FakeSocket(),
    )

    result = connectivity.check_tcp_target("192.0.2.1", 443)

    assert result["host"] == "192.0.2.1"
    assert result["port"] == 443
    assert result["reachable"] is True
    assert result["error"] is None


def test_check_tcp_target_reports_unreachable(monkeypatch) -> None:
    def fail_connection(*_args, **_kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr(connectivity.socket, "create_connection", fail_connection)

    result = connectivity.check_tcp_target("192.0.2.1", 443)

    assert result["reachable"] is False
    assert result["latency_ms"] is None
    assert result["error"] == "connection refused"
