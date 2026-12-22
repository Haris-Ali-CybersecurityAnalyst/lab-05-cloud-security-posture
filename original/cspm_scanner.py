import json
import csv
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

BASE = Path("lab05-defender-cloud")
OUT = Path("evidence")
OUT.mkdir(exist_ok=True)

findings = []

def load(name):
    return json.loads((BASE / name).read_text())

def props(resource):
    return resource.get("properties", resource)

def check(control, resource, title, passed,
          severity, domain, observed, remediation):

    status = (
        "UNKNOWN" if passed is None
        else "PASS" if passed
        else "FAIL"
    )

    findings.append({
        "ControlID": control,
        "Resource": resource,
        "Control": title,
        "Status": status,
        "Severity": severity,
        "Domain": domain,
        "Observed": observed,
        "Remediation": remediation
    })

def equal(value, expected):
    return None if value is None else value == expected

# =========================================
# 1. AZURE STORAGE SECURITY
# =========================================

for account in load("storage.json"):
    p = props(account)
    name = account["name"]

    controls = [
        ("ST-01", "Anonymous blob access disabled",
         "allowBlobPublicAccess", False,
         "HIGH", "DP", "Disable anonymous blob access"),

        ("ST-02", "Shared Key authentication disabled",
         "allowSharedKeyAccess", False,
         "HIGH", "IM", "Enforce Entra authentication"),

        ("ST-03", "HTTPS enforced",
         "enableHttpsTrafficOnly", True,
         "HIGH", "DP", "Require HTTPS"),

        ("ST-05", "Public network disabled",
         "publicNetworkAccess", "Disabled",
         "HIGH", "NS", "Use verified private connectivity")
    ]

    for cid, title, field, expected, sev, domain, fix in controls:
        value = p.get(field)
        check(cid, name, title, equal(value, expected),
              sev, domain, value, fix)

    tls = p.get("minimumTlsVersion")

    check(
        "ST-04", name, "Minimum TLS 1.2",
        None if tls is None else tls in ("TLS1_2", "TLS1_3"),
        "MEDIUM", "DP", tls,
        "Require TLS 1.2 or later"
    )

# =========================================
# 2. KEY VAULT SECURITY
# =========================================

vault = load("keyvault.json")
p = props(vault)
name = vault["name"]

check(
    "KV-01", name, "RBAC authorization enabled",
    equal(p.get("enableRbacAuthorization"), True),
    "MEDIUM", "IM", p.get("enableRbacAuthorization"),
    "Use Azure RBAC for secret authorization"
)

check(
    "KV-02", name, "Public network disabled",
    equal(p.get("publicNetworkAccess"), "Disabled"),
    "HIGH", "NS", p.get("publicNetworkAccess"),
    "Configure private connectivity before lockdown"
)

check(
    "KV-03", name, "Purge protection enabled",
    equal(p.get("enablePurgeProtection"), True),
    "MEDIUM", "DP", p.get("enablePurgeProtection"),
    "Evaluate purge protection and retention requirements"
)

# =========================================
# 3. VIRTUAL MACHINE SECURITY
# =========================================

vm = load("vm.json")
p = props(vm)
name = vm["name"]

identity = vm.get("identity") or {}

check(
    "VM-01", name, "Managed identity enabled",
    bool(identity.get("principalId")
         or identity.get("userAssignedIdentities")),
    "MEDIUM", "IM", identity.get("type"),
    "Configure a least-privilege managed identity"
)

linux = (p.get("osProfile") or {}).get(
    "linuxConfiguration"
) or {}

password_disabled = linux.get(
    "disablePasswordAuthentication"
)

check(
    "VM-02", name, "SSH password authentication disabled",
    equal(password_disabled, True),
    "HIGH", "IM", password_disabled,
    "Use SSH keys and disable password authentication"
)

# =========================================
# 4. NETWORK SECURITY
# =========================================

def management_port(value):
    if value == "*":
        return True

    try:
        bounds = str(value).split("-")
        start = int(bounds[0])
        end = int(bounds[-1])
        return any(start <= port <= end
                   for port in (22, 3389))
    except ValueError:
        return False

for nsg in load("nsg.json"):

    risky_rules = []

    for raw_rule in props(nsg).get("securityRules", []):
        rule = props(raw_rule)

        if rule.get("direction") != "Inbound":
            continue

        if rule.get("access") != "Allow":
            continue

        if rule.get("protocol", "").lower() not in ("tcp", "*"):
            continue

        sources = rule.get("sourceAddressPrefixes") or [
            rule.get("sourceAddressPrefix")
        ]

        ports = rule.get("destinationPortRanges") or [
            rule.get("destinationPortRange")
        ]

        broad = any(
            source in ("*", "Internet", "0.0.0.0/0", "::/0")
            for source in sources
        )

        if broad and any(management_port(port)
                         for port in ports):

            risky_rules.append(raw_rule.get("name"))

    check(
        "NET-01", nsg["name"],
        "No broad inbound SSH/RDP allow rules",
        not risky_rules,
        "HIGH", "NS", risky_rules,
        "Review rule priority and restrict management access"
    )

# =========================================
# 5. AI SECURITY POSTURE
# =========================================

ai = load("ai-service.json")
p = props(ai)
name = ai["name"]

check(
    "AI-01", name, "Local API authentication disabled",
    equal(p.get("disableLocalAuth"), True),
    "HIGH", "IM", p.get("disableLocalAuth"),
    "Migrate to Entra authentication before disabling keys"
)

check(
    "AI-02", name, "Public network disabled",
    equal(p.get("publicNetworkAccess"), "Disabled"),
    "MEDIUM", "NS", p.get("publicNetworkAccess"),
    "Evaluate private access and application dependencies"
)

# =========================================
# 6. GOVERNANCE AND ASSET MANAGEMENT
# =========================================

resources = load("resources.json")

for resource in resources:
    tags = resource.get("tags") or {}

    check(
        "GOV-01", resource["name"],
        "Required governance tags present",
        bool(tags.get("Project")
             and tags.get("Environment")),
        "LOW", "AM", sorted(tags.keys()),
        "Apply Project and Environment tags where supported"
    )

# =========================================
# 7. SECURITY ASSESSMENT REPORT
# =========================================

counts = Counter(f["Status"] for f in findings)

failed = [
    f for f in findings
    if f["Status"] == "FAIL"
]

severity_order = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3
}

failed.sort(
    key=lambda f: severity_order[f["Severity"]]
)

risk_counts = Counter(
    f["Severity"] for f in failed
)

evaluated = counts["PASS"] + counts["FAIL"]

score = (
    round(counts["PASS"] / evaluated * 100, 2)
    if evaluated else None
)

summary = {
    "Timestamp": datetime.now(timezone.utc).isoformat(),
    "ResourcesInventoried": len(resources),
    "Checks": len(findings),
    "Passed": counts["PASS"],
    "Failed": counts["FAIL"],
    "Unknown": counts["UNKNOWN"],
    "CustomPassRatePercent": score,
    "FailedBySeverity": dict(risk_counts)
}

print("=" * 65)
print("ENTERPRISE CLOUD SECURITY POSTURE ASSESSMENT")
print("=" * 65)

for key, value in summary.items():
    print(f"{key}: {value}")

print("\nPRIORITIZED RISK REGISTER")
print("=" * 65)

for f in failed:
    print(
        f"[{f['Severity']}] "
        f"{f['ControlID']} | "
        f"{f['Resource']} | "
        f"{f['Control']}"
    )
    print("  Remediation:", f["Remediation"])

print("\nCONTROLS REQUIRING MANUAL VERIFICATION")

for f in findings:
    if f["Status"] == "UNKNOWN":
        print(f["ControlID"], "|", f["Resource"],
              "|", f["Control"])

with open(OUT / "cspm-findings.json", "w") as f:
    json.dump(findings, f, indent=2)

with open(OUT / "cspm-summary.json", "w") as f:
    json.dump(summary, f, indent=2)

with open(OUT / "cspm-risk-register.csv", "w",
          newline="") as f:

    fields = [
        "ControlID", "Resource", "Control",
        "Status", "Severity", "Domain",
        "Observed", "Remediation"
    ]

    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(failed)

print("\nSecurity evidence exported successfully.")
