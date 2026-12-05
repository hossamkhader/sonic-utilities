import os

from click.testing import CliRunner

import config.main as config
from utilities_common.db import Db

PROFILE = "PAC_IPV6_PROFILE"
PROPERTY = "PAC_IPV6_PROFILE_PROPERTY"
BINDING = "PAC_PORT_IPV6_PROFILE"


def ipv6_profile():
    return config.config.commands["pac"].commands["ipv6-profile"]


def run(db, *args):
    return CliRunner().invoke(ipv6_profile(), list(args), obj=db)


def add_lab_profile(db, port_id_length="16"):
    """ TENANT-A: 2001:db8::/32, tenant ID in bits 32-47, port ID summarized out. """
    assert run(db, "add", "TENANT-A", "--route-tag", "911").exit_code == 0
    for args in (["PREFIX", "--type", "literal", "--offset", "0", "--length", "32", "--value", "0x20010db8"],
                 ["TENANT-ID", "--type", "tenant-id", "--offset", "32", "--length", "16"],
                 ["PORT-ID", "--type", "port-id", "--offset", "48", "--length", port_id_length, "--summarize"]):
        result = run(db, "property", "add", "TENANT-A", *args)
        assert result.exit_code == 0, result.output


class TestPacIpv6Profile(object):
    @classmethod
    def setup_class(cls):
        os.environ["UTILITIES_UNIT_TESTING"] = "1"

    @classmethod
    def teardown_class(cls):
        os.environ["UTILITIES_UNIT_TESTING"] = "0"

    def test_add_profile_with_route_tag(self):
        db = Db()
        result = run(db, "add", "TENANT-A", "--route-tag", "911")
        assert result.exit_code == 0, result.output
        assert db.cfgdb.get_entry(PROFILE, "TENANT-A") == {"route_tag": "911"}

    def test_add_profile_rejects_reserved_and_out_of_range_tags(self):
        db = Db()
        for tag in ("1", "2", "4294967296"):
            result = run(db, "add", "TENANT-A", "--route-tag", tag)
            assert result.exit_code != 0
        assert db.cfgdb.get_entry(PROFILE, "TENANT-A") == {}

    def test_add_existing_profile_fails(self):
        db = Db()
        assert run(db, "add", "TENANT-A").exit_code == 0
        result = run(db, "add", "TENANT-A")
        assert result.exit_code != 0
        assert "already exists" in result.output

    def test_set_and_remove_route_tag(self):
        db = Db()
        assert run(db, "add", "TENANT-A").exit_code == 0
        assert run(db, "set", "TENANT-A", "--route-tag", "4294967295").exit_code == 0
        assert db.cfgdb.get_entry(PROFILE, "TENANT-A")["route_tag"] == "4294967295"
        assert run(db, "set", "TENANT-A", "--no-route-tag").exit_code == 0
        assert "route_tag" not in db.cfgdb.get_entry(PROFILE, "TENANT-A")

    def test_set_requires_exactly_one_option(self):
        db = Db()
        assert run(db, "add", "TENANT-A").exit_code == 0
        assert "Specify --route-tag or --no-route-tag" in run(db, "set", "TENANT-A").output
        result = run(db, "set", "TENANT-A", "--route-tag", "5", "--no-route-tag")
        assert "cannot be combined" in result.output

    def test_property_fields_and_isolation_defaults(self):
        db = Db()
        add_lab_profile(db)
        assert db.cfgdb.get_entry(PROPERTY, ("TENANT-A", "PREFIX")) == {
            "type": "literal", "offset": "0", "length": "32", "value": str(0x20010db8),
            "isolation": "false", "summarize": "false"}
        assert db.cfgdb.get_entry(PROPERTY, ("TENANT-A", "TENANT-ID"))["isolation"] == "true"
        assert db.cfgdb.get_entry(PROPERTY, ("TENANT-A", "PORT-ID"))["summarize"] == "true"

    def test_property_validation(self):
        db = Db()
        add_lab_profile(db)
        cases = [
            (["OVERLAP", "--type", "literal", "--offset", "40", "--length", "8", "--value", "1"], "overlaps"),
            (["BIG", "--type", "literal", "--offset", "64", "--length", "33", "--value", "1"], "at most 32 bits"),
            (["WIDE", "--type", "literal", "--offset", "64", "--length", "4", "--value", "16"], "value must be between"),
            (["NOVAL", "--type", "literal", "--offset", "64", "--length", "8"], "--value is required"),
            (["VAL", "--type", "port-id", "--offset", "64", "--length", "8", "--value", "1"], "only valid for a literal"),
            (["TEN", "--type", "tenant-id", "--offset", "64", "--length", "40"], "at most 32 bits"),
            (["SUM2", "--type", "literal", "--offset", "112", "--length", "16", "--value", "1", "--summarize"],
             "already summarizes"),
        ]
        for args, message in cases:
            result = run(db, "property", "add", "TENANT-A", *args)
            assert result.exit_code != 0, args
            assert message in result.output, (args, result.output)

    def test_summarize_at_offset_zero_rejected(self):
        db = Db()
        assert run(db, "add", "TENANT-A").exit_code == 0
        result = run(db, "property", "add", "TENANT-A", "PREFIX", "--type", "literal",
                     "--offset", "0", "--length", "32", "--value", "1", "--summarize")
        assert "cannot start at offset 0" in result.output

    def test_bind_requires_l2_access_port(self):
        db = Db()
        add_lab_profile(db)
        # Ethernet0 (routed in the mock config) and Ethernet20 are not VLAN members.
        assert "must be a VLAN member" in run(db, "bind", "Ethernet0", "TENANT-A").output
        assert "must be a VLAN member" in run(db, "bind", "Ethernet20", "TENANT-A").output
        # A VLAN member that also has a router interface is not an access port.
        db.cfgdb.set_entry("INTERFACE", "Ethernet8", {"NULL": "NULL"})
        assert "has a router interface" in run(db, "bind", "Ethernet8", "TENANT-A").output
        result = run(db, "bind", "Ethernet4", "TENANT-A")
        assert result.exit_code == 0, result.output
        assert db.cfgdb.get_entry(BINDING, "Ethernet4") == {"profile": "TENANT-A", "port_id": "auto"}

    def test_bind_requires_tenant_id_property(self):
        db = Db()
        assert run(db, "add", "TENANT-B").exit_code == 0
        assert "needs a tenant-id property" in run(db, "bind", "Ethernet4", "TENANT-B").output

    def test_bind_port_id_fit_and_uniqueness(self):
        db = Db()
        add_lab_profile(db, port_id_length="3")
        # auto port ID is the interface number: Ethernet4 -> 4 fits 3 bits, Ethernet8 -> 8 does not.
        assert run(db, "bind", "Ethernet4", "TENANT-A").exit_code == 0
        assert "does not fit" in run(db, "bind", "Ethernet8", "TENANT-A").output
        assert "already used by Ethernet4" in run(db, "bind", "Ethernet8", "TENANT-A", "--port-id", "4").output
        result = run(db, "bind", "Ethernet8", "TENANT-A", "--port-id", "0x5")
        assert result.exit_code == 0, result.output
        assert db.cfgdb.get_entry(BINDING, "Ethernet8")["port_id"] == "5"
        # Rebinding a port to its own ID is not a conflict.
        assert run(db, "bind", "Ethernet4", "TENANT-A", "--port-id", "4").exit_code == 0

    def test_explicit_port_id_needs_port_id_property(self):
        db = Db()
        assert run(db, "add", "TENANT-B").exit_code == 0
        assert run(db, "property", "add", "TENANT-B", "TENANT-ID", "--type", "tenant-id",
                   "--offset", "32", "--length", "16").exit_code == 0
        assert "has no port-id property" in run(db, "bind", "Ethernet4", "TENANT-B", "--port-id", "1").output

    def test_delete_profile_requires_no_properties_or_bindings(self):
        db = Db()
        add_lab_profile(db)
        assert run(db, "bind", "Ethernet4", "TENANT-A").exit_code == 0
        assert "Delete the profile's properties" in run(db, "delete", "TENANT-A").output
        for name in ("PREFIX", "TENANT-ID", "PORT-ID"):
            assert run(db, "property", "delete", "TENANT-A", name).exit_code == 0
        assert "Unbind interfaces" in run(db, "delete", "TENANT-A").output
        assert run(db, "unbind", "Ethernet4").exit_code == 0
        assert db.cfgdb.get_entry(BINDING, "Ethernet4") == {}
        assert run(db, "delete", "TENANT-A").exit_code == 0
        assert db.cfgdb.get_entry(PROFILE, "TENANT-A") == {}
