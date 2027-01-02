"""Tests for offline IEEE MAC address block lookups."""

from app.services.oui_registry import load_oui_registry, lookup_mac_vendor


def test_registry_loader_accepts_ieee_csv_headers_and_prefix_sizes(tmp_path):
    registry_file = tmp_path / "registry.csv"
    registry_file.write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        "MA-L,001122,Large Example,Address A\n"
        "MA-M,0011223,Medium Example,Address B\n"
        "MA-S,001122334,Small Example,Address C\n",
        encoding="utf-8",
    )

    registry = load_oui_registry(registry_file)

    assert registry == {
        "001122": "Large Example",
        "0011223": "Medium Example",
        "001122334": "Small Example",
    }


def test_lookup_uses_longest_matching_assignment_prefix():
    registry = {
        "001122": "Large Example",
        "0011223": "Medium Example",
        "001122334": "Small Example",
    }

    result = lookup_mac_vendor("00:11:22:33:44:55", registry)

    assert result == {
        "vendor": "Small Example",
        "status": "resolved",
        "assignment": "001122334",
    }


def test_lookup_supports_hyphen_and_dot_mac_notation():
    registry = {"001122": "Example Systems"}

    assert lookup_mac_vendor("00-11-22-33-44-55", registry)["vendor"] == "Example Systems"
    assert lookup_mac_vendor("0011.2233.4455", registry)["vendor"] == "Example Systems"


def test_lookup_does_not_assign_vendor_to_local_or_multicast_addresses():
    registry = {"001122": "Example Systems"}

    assert lookup_mac_vendor("02:11:22:33:44:55", registry)["status"] == "locally_administered"
    assert lookup_mac_vendor("01:11:22:33:44:55", registry)["status"] == "multicast"


def test_lookup_reports_invalid_and_unconfigured_inputs():
    assert lookup_mac_vendor("not-a-mac", {})["status"] == "invalid_mac"
    assert lookup_mac_vendor("00:11:22:33:44:55", {})["status"] == "not_configured"


def test_missing_registry_file_returns_empty_registry(tmp_path):
    assert load_oui_registry(tmp_path / "missing.csv") == {}
