import json
from pathlib import Path

import pytest

from posture.controls import (
    CONTROLS,
    no_open_admin_ports,
    not_privileged_at_subscription,
    subnets_have_nsg,
)
from posture.model import Finding, Status
from posture.scanner import scan, summarise


def nsg(**rule):
    base = {"direction": "Inbound", "access": "Allow", "protocol": "Tcp"}
    return {"properties": {"securityRules": [{"properties": base | rule}]}}


def finding(status):
    return Finding("X", "x", "x", "low", "x", status, "x")


def test_there_are_fourteen_unique_controls():
    assert len({c.id for c in CONTROLS}) == len(CONTROLS) == 14


@pytest.mark.parametrize(("rule", "expected"), [
    ({"sourceAddressPrefix": "*", "destinationPortRange": "22"}, False),
    ({"sourceAddressPrefix": "Internet", "destinationPortRange": "3000-4000"}, False),
    ({"sourceAddressPrefixes": ["0.0.0.0/0"], "destinationPortRanges": ["443", "3389"]}, False),
    ({"sourceAddressPrefix": "203.0.113.10/32", "destinationPortRange": "22"}, True),
    ({"sourceAddressPrefix": "*", "destinationPortRange": "443"}, True),
    ({"sourceAddressPrefix": "*", "destinationPortRange": "22", "access": "Deny"}, True),
])
def test_admin_port_rule(rule, expected):
    assert no_open_admin_ports(nsg(**rule)) is expected


def test_service_principal_scope():
    base = {"principalType": "ServicePrincipal", "roleName": "Contributor"}
    assert not_privileged_at_subscription(base | {"scope": "/subscriptions/x"}) is False
    assert not_privileged_at_subscription(
        base | {"scope": "/subscriptions/x/resourceGroups/y"}) is True


def test_platform_subnets_are_exempt():
    assert subnets_have_nsg({"properties": {"subnets": [
        {"name": "GatewaySubnet", "properties": {}}]}}) is True
    assert subnets_have_nsg({"properties": {"subnets": [
        {"name": "app", "properties": {}}]}}) is False


@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: c.id)
def test_missing_data_is_unknown_never_pass(control):
    assert control.check({"type": control.resource_type, "name": "x"}) is None


def test_pass_rate_excludes_unknown_but_reports_it():
    findings = ([finding(Status.PASS)] * 30 + [finding(Status.FAIL)]
                + [finding(Status.UNKNOWN)] * 2)
    assert summarise(findings) == {
        "checks": 33, "passed": 30, "failed": 1, "unknown": 2, "pass_rate_percent": 96.77}


def test_empty_scan_has_no_pass_rate():
    assert summarise([])["pass_rate_percent"] is None


def test_example_inventory():
    result = summarise(scan(json.loads(Path("examples/inventory.json").read_text())))
    assert (result["failed"], result["unknown"]) == (3, 1)
