# Evidence

Recorded on 25 November 2026. Each stage folder holds the six exported settings files that the scanner read, and the four reports that it wrote.

| Result | File |
|---|---|
| Baseline, 37.04% | [`baseline/`](baseline/), [`01-baseline-scan.png`](screenshots/01-baseline-scan.png) |
| After the first fixes, 83.87% | [`remediated/`](remediated/), [`05-before-and-after.png`](screenshots/05-before-and-after.png) |
| Final, 96.77% | [`final/`](final/) |
| Private endpoint and DNS work | [`02-private-endpoint-and-dns.png`](screenshots/02-private-endpoint-and-dns.png) |
| 4/4 internal tests after the change | [`01-key-vault-tests-after-lockdown.txt`](logs/01-key-vault-tests-after-lockdown.txt), [`03-key-vault-tests-after-lockdown.png`](screenshots/03-key-vault-tests-after-lockdown.png) |
| External request denied | [`02-external-request-denied.txt`](logs/02-external-request-denied.txt), [`04-external-request-denied.png`](screenshots/04-external-request-denied.png) |
| Azure's own record of both | [`key-vault-audit.csv`](data/key-vault-audit.csv) |
| Tags added | [`03-tag-remediation.txt`](logs/03-tag-remediation.txt) |

## What was changed before publication

- Personal names, email addresses, subscription, tenant, object and resource IDs were replaced. The same original value always gets the same placeholder within a repository, so records can still be matched.
- Public addresses became `203.0.113.x`, and the lab's home network became `192.0.2.x`. Both ranges are reserved for documentation.
- In screenshots, private details are covered with solid boxes.
- Results, times, status codes and counts were not changed.
- Azure resource names and the `10.10.x.x` addresses of the lab network are kept. They are not secrets, and they make the records readable.
- Creation dates, version tags and SSH public keys were removed from the settings files. The scanner does not read them.
