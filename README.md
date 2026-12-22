![Cloud Security Posture Management](assets/banner.png)

# Cloud Security Posture Management

![Status](https://img.shields.io/badge/status-completed-2ea44f)
[![Checks](https://github.com/Haris-Ali-CybersecurityAnalyst/lab-05-cloud-security-posture/actions/workflows/checks.yml/badge.svg)](https://github.com/Haris-Ali-CybersecurityAnalyst/lab-05-cloud-security-posture/actions/workflows/checks.yml)

A read-only Python scanner that checks Azure resources against 14 custom controls, reports what it could not verify, and measures the effect of each fix.

> [!NOTE]
> **How to read this repository.** [`original/cspm_scanner.py`](original/cspm_scanner.py) is the scanner used in the lab. [`evidence/`](evidence/) holds what the lab recorded. Account names, IDs and addresses were removed or replaced before publication, and [`evidence/README.md`](evidence/README.md) says how. The rest of the code is a separate reference version, prepared for publication after the lab.

## Architecture

![Scan, fix and scan again](assets/architecture.png)

## Recorded results

![Pass rate before and after remediation](assets/results.png)

| Stage | Resources | Checks | Passed | Failed | Unknown | Pass rate |
|---|---:|---:|---:|---:|---:|---:|
| [Baseline](evidence/baseline/) | 16 | 29 | 10 | 17 | 2 | 37.04% |
| [After the first fixes](evidence/remediated/) | 20 | 33 | 26 | 5 | 2 | 83.87% |
| [Final](evidence/final/) | 20 | 33 | 30 | 1 | 2 | **96.77%** |

**Read the jump with care.** 15 of the 17 baseline failures were missing tags. They were quick to fix and carry little risk. The fix that mattered for security was one high-severity finding: **Key Vault was open to the public network.** Without the tag checks, the pass rate went from 81.82% to 90.91%.

**The one remaining failure** is public access to the AI service. Two settings could not be confirmed: local keys on the AI service, and purge protection on Key Vault.

### Proof that the Key Vault fix worked

| Check after the change | Result |
|---|---|
| Vault name resolves inside the network | Private address |
| Read an approved secret from the VM | 200, allowed |
| Read a restricted secret, or list all secrets | 403, denied |
| Administrator reads a secret from outside | `ForbiddenByConnection` |

The [audit log](evidence/data/key-vault-audit.csv) agrees. For the last request it records that the *role* allowed the read and the *network* refused it, so both layers work separately.

![The first scan](evidence/screenshots/01-baseline-scan.png)

*The first scan*

![A request from outside the network, refused after the change](evidence/screenshots/04-external-request-denied.png)

*A request from outside the network, refused after the change*

### How the score is calculated

```text
pass rate = passed / (passed + failed) = 30 / (30 + 1) = 96.77%
```

Unknown checks are left out of the rate and always shown beside it. If they were counted against it, the rate would be 90.91%. This is a custom score. It is **not Microsoft Secure Score**, and the two cannot be compared.

## Repeat the original scan

The three sets of Azure settings are included with IDs replaced, so anyone can run the original scanner on them and get the same findings:

```bash
pip install pytest
pytest -q tests/test_original_scan.py
```

The same test runs on every change to this repository.

## Try the reference scanner

The reference version is split into modules, reads Azure directly, and has unit tests. Its control list differs from the original one.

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

## The 14 original controls

| ID | Control | Severity |
|---|---|---|
| ST-01 | Anonymous blob access is disabled | High |
| ST-02 | Shared key authentication is disabled | High |
| ST-03 | HTTPS is enforced | High |
| ST-04 | Minimum TLS version is 1.2 | Medium |
| ST-05 | Storage public network access is disabled | High |
| KV-01 | Key Vault uses Azure RBAC | Medium |
| KV-02 | Key Vault public network access is disabled | High |
| KV-03 | Purge protection is enabled | Medium |
| VM-01 | VM has a managed identity | Medium |
| VM-02 | SSH password authentication is disabled | High |
| NET-01 | No broad inbound rule for SSH or RDP | High |
| AI-01 | AI service local keys are disabled | High |
| AI-02 | AI service public network access is disabled | Medium |
| GOV-01 | Project and Environment tags are present, checked on every resource | Low |

<details>
<summary>Controls in the reference version</summary>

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

</details>

## Design decisions

- **Missing data is unknown, never a pass.** A test checks this for every control.
- **The scanner never changes anything.** Fixes need a person, because closing a public endpoint before the private one works causes an outage.
- **Rules are separate from collection.** Every rule can be tested offline with a small dictionary.

## Repository map

| Path | Purpose |
|---|---|
| [`original/cspm_scanner.py`](original/cspm_scanner.py) | **The scanner used in the lab** |
| [`evidence/`](evidence/) | Input settings, findings and reports for all three stages |
| [`src/posture/controls.py`](src/posture/controls.py) | Reference version: 14 controls |
| [`src/posture/scanner.py`](src/posture/scanner.py) | Evaluation and scoring |
| [`src/posture/collect.py`](src/posture/collect.py) | Read-only Azure CLI collection |
| [`tests/`](tests/) | Unit tests, including the recorded score |
| [`docs/key-vault-remediation.md`](docs/key-vault-remediation.md) | How to close public access without an outage |

## Limits

- Severity and pass rate are the lab's own scale. A higher rate does not mean that a subscription is secure.
- Microsoft Defender for Cloud returned no secure score for this subscription, so there is nothing to compare with.
- In the reference version, the rules and scoring are tested offline. Its live collection has not been tested.
- `NET-01` reads each allow rule alone. It does not work out whether a higher-priority deny rule already blocks the traffic, so it can report a false alarm.

## Related labs

- [Lab 02: Zero Trust and IAM](https://github.com/Haris-Ali-CybersecurityAnalyst/lab-02-zero-trust-iam) builds the private access pattern used in the fix.
- [Lab 01: Enterprise Cloud SOC](https://github.com/Haris-Ali-CybersecurityAnalyst/lab-01-enterprise-cloud-soc) watches for abuse of what remains.

---

**Haris Ali** · [GitHub](https://github.com/Haris-Ali-CybersecurityAnalyst) · [LinkedIn](https://www.linkedin.com/in/harisali-infosec) · [All labs](https://github.com/Haris-Ali-CybersecurityAnalyst/cybersecurity-labs-portfolio)
