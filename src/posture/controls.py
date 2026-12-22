"""Fourteen controls. A check returns True, False, or None when data is missing.

None becomes "unknown". It is never counted as a pass.
"""

from typing import Any

from .model import Control

ADMIN_PORTS = (22, 3389)
ANY_SOURCE = {"*", "0.0.0.0/0", "internet", "any"}
PRIVILEGED = {"Owner", "Contributor", "User Access Administrator"}


def prop(resource: dict, path: str) -> Any:
    value: Any = resource
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def equals(path: str, expected: Any):
    def check(resource: dict) -> bool | None:
        value = prop(resource, path)
        return None if value is None else value == expected
    return check


def _port_in(spec: str, port: int) -> bool:
    if spec == "*":
        return True
    low, _, high = spec.partition("-")
    return int(low) <= port <= int(high or low)


def no_open_admin_ports(nsg: dict) -> bool | None:
    rules = prop(nsg, "properties.securityRules")
    if rules is None:
        return None
    for rule in (r["properties"] for r in rules):
        if rule["direction"] != "Inbound" or rule["access"] != "Allow":
            continue
        if rule.get("protocol", "*").lower() not in {"*", "tcp"}:
            continue
        sources = [rule.get("sourceAddressPrefix"), *rule.get("sourceAddressPrefixes", [])]
        ports = [rule.get("destinationPortRange"), *rule.get("destinationPortRanges", [])]
        if any(s and s.lower() in ANY_SOURCE for s in sources) and any(
            p and _port_in(p, admin) for p in ports for admin in ADMIN_PORTS
        ):
            return False
    return True


def subnets_have_nsg(vnet: dict) -> bool | None:
    subnets = prop(vnet, "properties.subnets")
    if subnets is None:
        return None
    # Azure does not support an NSG on some platform subnets.
    exempt = {"GatewaySubnet", "AzureFirewallSubnet"}
    return all(prop(s, "properties.networkSecurityGroup.id")
               for s in subnets if s["name"] not in exempt)


def not_privileged_at_subscription(assignment: dict) -> bool | None:
    role, scope = prop(assignment, "roleName"), prop(assignment, "scope")
    kind = prop(assignment, "principalType")
    if None in (role, scope, kind):
        return None
    is_subscription = len(scope.strip("/").split("/")) == 2
    return not (kind == "ServicePrincipal" and is_subscription and role in PRIVILEGED)


def has_owner_tag(resource: dict) -> bool | None:
    if "tags" not in resource:
        return None
    return bool((resource["tags"] or {}).get("owner"))


STORAGE = "microsoft.storage/storageaccounts"
VAULT = "microsoft.keyvault/vaults"
AI = "microsoft.cognitiveservices/accounts"

CONTROLS = (
    Control("IAM-01", "Service principals are not privileged at subscription scope", "Identity",
            "high", "roleassignment", not_privileged_at_subscription,
            "Reassign the role at resource or resource-group scope."),
    Control("STO-01", "Anonymous blob access is disabled", "Storage", "high", STORAGE,
            equals("properties.allowBlobPublicAccess", False),
            "Set allowBlobPublicAccess to false."),
    Control("STO-02", "Shared key authorisation is disabled", "Storage", "medium", STORAGE,
            equals("properties.allowSharedKeyAccess", False),
            "Move clients to Entra ID, then set allowSharedKeyAccess to false."),
    Control("STO-03", "Only HTTPS traffic is accepted", "Storage", "high", STORAGE,
            equals("properties.supportsHttpsTrafficOnly", True), "Require secure transfer."),
    Control("STO-04", "Minimum TLS version is 1.2", "Storage", "medium", STORAGE,
            equals("properties.minimumTlsVersion", "TLS1_2"), "Set minimumTlsVersion to TLS1_2."),
    Control("STO-05", "Default network action is deny", "Storage", "high", STORAGE,
            equals("properties.networkAcls.defaultAction", "Deny"),
            "Set the default action to Deny and add a private endpoint."),
    Control("NET-01", "SSH and RDP are not open to the internet", "Network", "high",
            "microsoft.network/networksecuritygroups", no_open_admin_ports,
            "Restrict the source to a known range or use Bastion."),
    Control("NET-02", "Every subnet has a network security group", "Network", "medium",
            "microsoft.network/virtualnetworks", subnets_have_nsg, "Attach an NSG."),
    Control("KEY-01", "Public network access is disabled", "Key Vault", "high", VAULT,
            equals("properties.publicNetworkAccess", "Disabled"),
            "Add a private endpoint and DNS zone, test it, then disable public access."),
    Control("KEY-02", "Azure RBAC authorises the data plane", "Key Vault", "medium", VAULT,
            equals("properties.enableRbacAuthorization", True), "Enable RBAC authorisation."),
    Control("KEY-03", "Purge protection is enabled", "Key Vault", "medium", VAULT,
            equals("properties.enablePurgeProtection", True),
            "Enable purge protection. This cannot be undone."),
    Control("AIS-01", "Local key authentication is disabled", "AI services", "medium", AI,
            equals("properties.disableLocalAuth", True),
            "Move clients to managed identity, then set disableLocalAuth to true."),
    Control("AIS-02", "Public network access is disabled", "AI services", "medium", AI,
            equals("properties.publicNetworkAccess", "Disabled"), "Use a private endpoint."),
    Control("GOV-01", "Resource group has an owner tag", "Governance", "low",
            "microsoft.resources/subscriptions/resourcegroups", has_owner_tag,
            "Add an 'owner' tag."),
)
