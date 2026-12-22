"""Collect an inventory with the signed-in Azure CLI. Only read commands are used."""

import json
import subprocess

SHOW = {
    "microsoft.storage/storageaccounts": "2024-01-01",
    "microsoft.keyvault/vaults": "2023-07-01",
    "microsoft.network/networksecuritygroups": "2024-05-01",
    "microsoft.network/virtualnetworks": "2024-05-01",
    "microsoft.cognitiveservices/accounts": "2024-10-01",
}


def az(*args: str) -> list | dict:
    done = subprocess.run(["az", *args, "--output", "json"], check=True,
                          capture_output=True, text=True)
    return json.loads(done.stdout)


def collect() -> list[dict]:
    inventory = []
    for item in az("resource", "list"):
        version = SHOW.get(item["type"].lower())
        if version:
            item = az("rest", "--method", "get", "--url", f"{item['id']}?api-version={version}")
        inventory.append(item)
    inventory += [{**group, "type": "Microsoft.Resources/subscriptions/resourceGroups"}
                  for group in az("group", "list")]
    inventory += [
        {"type": "roleAssignment", "name": a["name"], "roleName": a["roleDefinitionName"],
         "scope": a["scope"], "principalType": a["principalType"]}
        for a in az("role", "assignment", "list", "--all")
    ]
    return inventory
