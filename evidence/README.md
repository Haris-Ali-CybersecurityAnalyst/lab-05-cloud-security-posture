# Evidence

Each row links a recorded result to the file that proves it. **Pending** means that the result was recorded in the lab, but the file has not been sanitised and added here yet.

| Result | File to add | Status |
|---|---|---|
| 37.04% first scan | `01-baseline-report.json` | Pending |
| 96.77% final scan | `02-final-report.json` | Pending |
| Four internal Key Vault tests | `03-internal-access.txt` | Pending |
| External access denied | `04-external-denial.txt` | Pending |
| Private endpoint and DNS | `05-private-endpoint.png` | Pending |

## Before a file is added

1. Remove subscription, tenant, object and workspace IDs, public IP addresses, email addresses, user names, tokens and keys. Cover them with a solid box. Blur can be reversed.
2. Check the browser address bar, the tabs and the account menu in every screenshot.
3. Remove image metadata: `exiftool -all= image.png`.
4. Give the date and the tool version in the file or beside it.
