# Close public access to Key Vault without an outage

**Control:** KEY-01. **Risk of the change:** applications lose their secrets if the private path is not ready.

## Order of work

| Step | Action | Continue only if |
|---|---|---|
| 1 | List the clients from the vault's `AuditEvent` logs | Every caller is known |
| 2 | Create the private endpoint | Connection state is *Approved* |
| 3 | Create `privatelink.vaultcore.azure.net` and link it to each VNet | The zone holds an A record for the vault |
| 4 | Resolve the vault name from each client | The answer is a private address |
| 5 | Read a secret from each client | It succeeds, and the log shows a private source address |
| 6 | Set `publicNetworkAccess` to `Disabled` | |
| 7 | Read a secret from each client again | It still succeeds |
| 8 | Try from the internet | It is refused |
| 9 | Scan again | KEY-01 passes |

Steps 1 to 5 change nothing for existing clients. Step 6 is the only risky one.

## Roll back

Set `publicNetworkAccess` to `Enabled` and allow only the affected client addresses. Then fix DNS, which is the usual cause.

## Often forgotten

- Pipelines on hosted runners lose access. They need a runner inside the network.
- On-premises DNS needs a conditional forwarder.
- Portal users outside the network can no longer view secrets. That is the intended result.
