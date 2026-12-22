![Cloud Security Posture Management](assets/banner.png)

# Cloud Security Posture Management

![Status](https://img.shields.io/badge/status-completed-2ea44f)
[![Checks](https://github.com/Haris-Ali-CybersecurityAnalyst/lab-05-cloud-security-posture/actions/workflows/checks.yml/badge.svg)](https://github.com/Haris-Ali-CybersecurityAnalyst/lab-05-cloud-security-posture/actions/workflows/checks.yml)

A read-only Python scanner that checks Azure resources against 14 custom controls, reports what it could not verify, and measures the effect of each fix.

> [!NOTE]
> **How to read this repository.** The results are the ones recorded in the original lab. The code is a clean reference version of the design, prepared for publication with example names and addresses. It is not an export of the original environment. Lab evidence is listed in [`evidence/`](evidence/) and is added only after it has been sanitised.

## Architecture

![Scan, fix and scan again](assets/architecture.png)

## Recorded results

![Pass rate before and after remediation](assets/results.png)

| Measure | First scan | Final scan |
|---|---:|---:|
| Custom control pass rate | 37.04% | **96.77%** |

The final scan covered 20 resources and 33 checks: 30 passed, 1 failed and 2 unknown.

The main fix closed public access to **Key Vault** with Private Link and private DNS. Four internal tests confirmed that the application path still worked, and an external request was denied.

### How the score is calculated

```text
pass rate = passed / (passed + failed) = 30 / (30 + 1) = 96.77%
```

Unknown checks are left out of the rate and always shown beside it. If they were counted against it, the rate would be 90.91%. This is a custom score. It is **not Microsoft Secure Score**, and the two cannot be compared.

## Try it without Azure

```bash
PYTHONPATH=src python -m posture --inventory examples/inventory.json
```

```text
FAIL     high    KEY-01  example-vault        Public network access is disabled
                 Fix: Add a private endpoint and DNS zone, test it, then disable public access.
UNKNOWN  medium  KEY-03  example-vault        Purge protection is enabled
PASS     high    NET-01  example-nsg          SSH and RDP are not open to the internet
...
checks=10  passed=6  failed=3  unknown=1  pass_rate_percent=66.67
```

To scan the subscription that the Azure CLI is signed in to:

```bash
PYTHONPATH=src python -m posture --live --json report.json
```

The Reader role is enough. The exit status is 1 when a control fails, so the scanner can stop a pipeline. A live report names your resources, so do not commit it.

## Controls

| ID | Control | Severity |
|---|---|---|
| IAM-01 | Service principals are not privileged at subscription scope | High |
| STO-01 | Anonymous blob access is disabled | High |
| STO-02 | Shared key authorisation is disabled | Medium |
| STO-03 | Only HTTPS traffic is accepted | High |
| STO-04 | Minimum TLS version is 1.2 | Medium |
| STO-05 | Default network action is deny | High |
| NET-01 | SSH and RDP are not open to the internet | High |
| NET-02 | Every subnet has a network security group | Medium |
| KEY-01 | Key Vault public access is disabled | High |
| KEY-02 | Azure RBAC authorises Key Vault data | Medium |
| KEY-03 | Purge protection is enabled | Medium |
| AIS-01 | AI services local keys are disabled | Medium |
| AIS-02 | AI services public access is disabled | Medium |
| GOV-01 | Resource group has an owner tag | Low |

## Design decisions

- **Missing data is unknown, never a pass.** A test checks this for every control.
- **The scanner never changes anything.** Fixes need a person, because closing a public endpoint before the private one works causes an outage.
- **Rules are separate from collection.** Every rule can be tested offline with a small dictionary.

## Repository map

| Path | Purpose |
|---|---|
| [`src/posture/controls.py`](src/posture/controls.py) | The 14 controls |
| [`src/posture/scanner.py`](src/posture/scanner.py) | Evaluation and scoring |
| [`src/posture/collect.py`](src/posture/collect.py) | Read-only Azure CLI collection |
| [`tests/`](tests/) | Unit tests, including the recorded score |
| [`docs/key-vault-remediation.md`](docs/key-vault-remediation.md) | How to close public access without an outage |

## Limits

- The controls here follow the recorded domains and count. They may not match the original set one for one.
- The rules and scoring are tested offline. Live collection has not been tested with this version.
- `NET-01` reads each allow rule alone. It does not work out whether a higher-priority deny rule already blocks the traffic, so it can report a false alarm.

## Related labs

- [Lab 02: Zero Trust and IAM](https://github.com/Haris-Ali-CybersecurityAnalyst/lab-02-zero-trust-iam) builds the private access pattern used in the fix.
- [Lab 01: Enterprise Cloud SOC](https://github.com/Haris-Ali-CybersecurityAnalyst/lab-01-enterprise-cloud-soc) watches for abuse of what remains.

---

**Haris Ali** · [GitHub](https://github.com/Haris-Ali-CybersecurityAnalyst) · [LinkedIn](https://www.linkedin.com/in/harisali-infosec) · [All labs](https://github.com/Haris-Ali-CybersecurityAnalyst/cybersecurity-labs-portfolio)
