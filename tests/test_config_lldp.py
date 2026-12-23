import pytest
from click.testing import CliRunner
from unittest.mock import patch

from utilities_common.db import Db

import config.lldp as lldp_config


@pytest.fixture
def db():
    return Db()


@pytest.fixture(autouse=True)
def skip_yang_validation():
    """The YANG model is exercised by sonic-yang-models tests; only the CLI is tested here"""
    with patch.object(lldp_config, "validate_config_or_raise"):
        yield


def test_normalize_oui():
    assert lldp_config.normalize_oui("00:90:69") == "00:90:69"
    assert lldp_config.normalize_oui("AA-BB-CC") == "aa:bb:cc"
    assert lldp_config.normalize_oui("009069") == "00:90:69"


@pytest.mark.parametrize("oui", ["0090", "00:90:69:01", "zz:90:69"])
def test_normalize_oui_invalid(oui):
    with pytest.raises(ValueError):
        lldp_config.normalize_oui(oui)


def test_normalize_hex_value():
    assert lldp_config.normalize_hex_value(None) == ""
    assert lldp_config.normalize_hex_value("") == ""
    assert lldp_config.normalize_hex_value("AA:bb") == "aabb"


@pytest.mark.parametrize("value", ["abc", "zz"])
def test_normalize_hex_value_invalid(value):
    with pytest.raises(ValueError):
        lldp_config.normalize_hex_value(value)


def test_lldp_custom_tlv_add_and_delete(db):
    runner = CliRunner()
    result = runner.invoke(lldp_config.lldp_custom_tlv_add,
                           ["vendor-serial", "00:90:69", "1", "AABB"], obj=db)
    assert result.exit_code == 0
    assert db.cfgdb.get_entry("LLDP_CUSTOM_TLV", "vendor-serial") == {
        "type": "127",
        "oui": "00:90:69",
        "oui_subtype": "1",
        "value": "aabb",
    }

    result = runner.invoke(lldp_config.lldp_custom_tlv_delete, ["vendor-serial"], obj=db)
    assert result.exit_code == 0
    assert not db.cfgdb.get_entry("LLDP_CUSTOM_TLV", "vendor-serial")


def test_lldp_custom_tlv_add_without_value_replaces_entry(db):
    runner = CliRunner()
    runner.invoke(lldp_config.lldp_custom_tlv_add, ["tlv1", "00:90:69", "1", "aabb"], obj=db)
    result = runner.invoke(lldp_config.lldp_custom_tlv_add, ["tlv1", "00:11:22", "2"], obj=db)
    assert result.exit_code == 0
    assert db.cfgdb.get_entry("LLDP_CUSTOM_TLV", "tlv1") == {
        "type": "127",
        "oui": "00:11:22",
        "oui_subtype": "2",
    }


def test_lldp_custom_tlv_add_invalid_oui(db):
    runner = CliRunner()
    result = runner.invoke(lldp_config.lldp_custom_tlv_add, ["bad", "0090", "1"], obj=db)
    assert result.exit_code != 0
    assert "OUI must be 3 bytes" in result.output
    assert not db.cfgdb.get_table("LLDP_CUSTOM_TLV")


def test_lldp_custom_tlv_add_invalid_value(db):
    runner = CliRunner()
    result = runner.invoke(lldp_config.lldp_custom_tlv_add, ["bad", "00:90:69", "1", "abc"], obj=db)
    assert result.exit_code != 0
    assert "even number of hex digits" in result.output
    assert not db.cfgdb.get_table("LLDP_CUSTOM_TLV")


def test_lldp_custom_tlv_add_invalid_subtype(db):
    runner = CliRunner()
    result = runner.invoke(lldp_config.lldp_custom_tlv_add, ["bad", "00:90:69", "256"], obj=db)
    assert result.exit_code != 0
    assert not db.cfgdb.get_table("LLDP_CUSTOM_TLV")


def test_lldp_custom_tlv_delete_unknown(db):
    runner = CliRunner()
    result = runner.invoke(lldp_config.lldp_custom_tlv_delete, ["nosuch"], obj=db)
    assert result.exit_code != 0
    assert "does not exist" in result.output


def test_lldp_custom_tlv_yang_validation_failure(db):
    runner = CliRunner()
    with patch.object(lldp_config, "validate_config_or_raise", side_effect=Exception("invalid")):
        result = runner.invoke(lldp_config.lldp_custom_tlv_add,
                               ["tlv1", "00:90:69", "1"], obj=db)
    assert result.exit_code != 0
    assert "invalid" in result.output
    assert not db.cfgdb.get_table("LLDP_CUSTOM_TLV")


def _global_custom_tlv(db, action, *names):
    return CliRunner().invoke(lldp_config.lldp, ["global", "custom-tlv", action, *names], obj=db)


def _port_custom_tlv(db, action, ifname, *names):
    return CliRunner().invoke(lldp_config.lldp, ["port", "custom-tlv", action, ifname, *names], obj=db)


@pytest.fixture
def tlv_db(db):
    for subtype, name in enumerate(("tlv1", "tlv2")):
        db.cfgdb.set_entry("LLDP_CUSTOM_TLV", name, {"oui": "00:90:69", "oui_subtype": str(subtype)})
    return db


def test_lldp_global_custom_tlv(tlv_db):
    tlv_db.cfgdb.set_entry("LLDP", "GLOBAL", {"hello_time": "20"})
    assert _global_custom_tlv(tlv_db, "add", "tlv1", "tlv2").exit_code == 0
    assert tlv_db.cfgdb.get_entry("LLDP", "GLOBAL") == {"hello_time": "20", "custom_tlvs": ["tlv1", "tlv2"]}

    assert _global_custom_tlv(tlv_db, "delete", "tlv1", "tlv2").exit_code == 0
    assert tlv_db.cfgdb.get_entry("LLDP", "GLOBAL") == {"hello_time": "20"}


def test_lldp_port_custom_tlv(tlv_db):
    assert _port_custom_tlv(tlv_db, "add", "Ethernet0", "tlv1").exit_code == 0
    assert _port_custom_tlv(tlv_db, "add", "Ethernet0", "tlv2", "tlv1").exit_code == 0
    assert tlv_db.cfgdb.get_entry("LLDP_PORT", "Ethernet0") == {"custom_tlvs": ["tlv1", "tlv2"]}

    assert _port_custom_tlv(tlv_db, "delete", "Ethernet0", "tlv1").exit_code == 0
    assert tlv_db.cfgdb.get_entry("LLDP_PORT", "Ethernet0") == {"custom_tlvs": ["tlv2"]}
    assert _port_custom_tlv(tlv_db, "delete", "Ethernet0", "tlv2").exit_code == 0
    assert "Ethernet0" not in tlv_db.cfgdb.get_table("LLDP_PORT")


def test_lldp_port_custom_tlv_keeps_other_fields(tlv_db):
    tlv_db.cfgdb.set_entry("LLDP_PORT", "Ethernet0", {"mode": "TRANSMIT"})
    assert _port_custom_tlv(tlv_db, "add", "Ethernet0", "tlv1").exit_code == 0
    assert tlv_db.cfgdb.get_entry("LLDP_PORT", "Ethernet0") == {"mode": "TRANSMIT", "custom_tlvs": ["tlv1"]}


def test_lldp_custom_tlv_select_unknown(tlv_db):
    for result in (_global_custom_tlv(tlv_db, "add", "nosuch"),
                   _port_custom_tlv(tlv_db, "add", "Ethernet0", "tlv1", "nosuch")):
        assert result.exit_code != 0
        assert "nosuch does not exist" in result.output
    assert not tlv_db.cfgdb.get_entry("LLDP_PORT", "Ethernet0")


def test_lldp_custom_tlv_deselect_not_selected(tlv_db):
    result = _port_custom_tlv(tlv_db, "delete", "Ethernet0", "tlv1")
    assert result.exit_code != 0
    assert "tlv1 is not configured on Ethernet0" in result.output


def test_lldp_custom_tlv_delete_in_use(tlv_db):
    _global_custom_tlv(tlv_db, "add", "tlv1")
    _port_custom_tlv(tlv_db, "add", "Ethernet0", "tlv1")
    result = CliRunner().invoke(lldp_config.lldp_custom_tlv_delete, ["tlv1"], obj=tlv_db)
    assert result.exit_code != 0
    assert "in use by: global, Ethernet0" in result.output
    assert tlv_db.cfgdb.get_entry("LLDP_CUSTOM_TLV", "tlv1")
