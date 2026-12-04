---
name: azure-ncs-governance-remediation
description: Runbook for auditing and remediating Azure NCS controls (NCS-49, NCS-56, NCS-70, NCS-346, NCS-401, NCS-404, and Selected Networks) via Azure Resource Manager MCP.
---

# Azure NCS Governance Audit & Remediation Runbook

## Phase 1: Resource Graph & ARM Discovery (Auto-Execute)
Identify non-compliant resources across all accessible subscriptions (unless the operator restricts to one subscription by name or ID). Display **Subscription Name** and **Subscription ID** with every resource.

- **NCS-49 (`Microsoft.Sql/servers`):** Query child `firewallRules` for `startIpAddress == "0.0.0.0"` and `endIpAddress == "0.0.0.0"` (typically named `AllowAllWindowsAzureIps`).
- **NCS-56, NCS-70, NCS-401 (`Microsoft.Web/sites` & slots):** Inspect `properties.httpsOnly`, `properties.endToEndEncryptionEnabled`, `properties.siteConfig.ftpsState`, and `properties.siteConfig.minTlsVersion` on the production site and every deployment slot.
- **NCS-346 & NCS-404 (`Microsoft.KeyVault/vaults`):** Inspect `properties.enablePurgeProtection` and `properties.enableRbacAuthorization`.
- **Selected Networks (`Microsoft.Storage/storageAccounts`, `Microsoft.KeyVault/vaults`):** Inspect `properties.networkAcls.defaultAction` (Storage) or `properties.networkRuleSet.defaultAction` (Key Vault) for `"Allow"`.

### Discovery ARM Templates / Queries

```kusto
// NCS-49 – SQL firewall rules allowing 0.0.0.0/0
resources
| where type == "microsoft.sql/servers/firewallrules"
| where properties.startIpAddress == "0.0.0.0" and properties.endIpAddress == "0.0.0.0"
| project subscriptionId, resourceGroup, server = substring(id, 0, indexof(id, "/firewallRules/")), name, startIp = properties.startIpAddress, endIp = properties.endIpAddress
```

```kusto
// NCS-56 / NCS-70 / NCS-401 – App Service non-compliance
resources
| where type == "microsoft.web/sites"
| where isnull(properties.httpsOnly) or properties.httpsOnly != "true"
   or isnull(properties.siteConfig.ftpsState) or properties.siteConfig.ftpsState != "Disabled"
   or isnull(properties.siteConfig.minTlsVersion) or properties.siteConfig.minTlsVersion != "1.2"
   or isnull(properties.endToEndEncryptionEnabled) or properties.endToEndEncryptionEnabled != "true"
| project subscriptionId, resourceGroup, name, httpsOnly = properties.httpsOnly,
          ftpsState = properties.siteConfig.ftpsState,
          minTlsVersion = properties.siteConfig.minTlsVersion,
          endToEndEncryptionEnabled = properties.endToEndEncryptionEnabled
```

```kusto
// NCS-346 / NCS-404 – Key Vault purge protection and RBAC
resources
| where type == "microsoft.keyvault/vaults"
| where isnull(properties.enablePurgeProtection) or properties.enablePurgeProtection != "true"
   or isnull(properties.enableRbacAuthorization) or properties.enableRbacAuthorization != "true"
| project subscriptionId, resourceGroup, name,
          enablePurgeProtection = properties.enablePurgeProtection,
          enableRbacAuthorization = properties.enableRbacAuthorization,
          accessPolicies = properties.accessPolicies
```

```kusto
// Selected Networks – Storage / Key Vault with defaultAction = Allow
resources
| where type in ("microsoft.storage/storageaccounts", "microsoft.keyvault/vaults")
| where iff(type == "microsoft.storage/storageaccounts",
            properties.networkAcls.defaultAction == "Allow",
            properties.networkRuleSet.defaultAction == "Allow")
| project subscriptionId, resourceGroup, name, type,
          defaultAction = iff(type == "microsoft.storage/storageaccounts",
                              properties.networkAcls.defaultAction,
                              properties.networkRuleSet.defaultAction)
```

## Phase 2: Pre-Remediation Safety Checks (Before Requesting Approval)
Before presenting an Action Summary, perform a live ARM `GET` on the target resource and gather safety context. Preserve existing tags, network rules, and settings.

- **For NCS-49 (SQL Firewall `0.0.0.0`):**
  - `GET` the SQL server and list all remaining `firewallRules`.
  - `GET` Private Endpoint connections on the server (`/privateEndpointConnections`).
  - Warn the operator if no private endpoints or IP rules remain that authorized callers could be locked out.

- **For NCS-56 / NCS-70 / NCS-401 (App Service):**
  - `GET` the site and every slot. Record current `httpsOnly`, `endToEndEncryptionEnabled`, `siteConfig.ftpsState`, and `siteConfig.minTlsVersion`.
  - Check outbound private endpoints / VNet integration to assess data-path impact.

- **For NCS-346 (Key Vault Purge Protection):**
  - Explicitly warn the operator that enabling `enablePurgeProtection: true` is **permanent and irreversible** for the lifetime of the Key Vault.
  - Once enabled, purge protection cannot be disabled; deleted keys/certificates/secrets cannot be purged until the retention period expires.

- **For NCS-404 (Key Vault RBAC):**
  - `GET` the vault and inspect `properties.accessPolicies`.
  - Query `Microsoft.Authorization/roleAssignments` at the vault scope.
  - Warn the operator if `accessPolicies` is non-empty and no Key Vault RBAC roles (`Key Vault Administrator`, `Key Vault Secrets User`, `Key Vault Crypto User`, `Key Vault Crypto Officer`, `Key Vault Secrets Officer`, `Key Vault Certificates Officer`) are assigned. A cutover to RBAC without role assignments can cause outages.

- **For Selected Networks (`defaultAction: "Deny"`):**
  - `GET` the Storage Account or Key Vault.
  - Inspect existing `virtualNetworkRules` and `ipRules`.
  - Warn if both are empty, because switching `defaultAction` to `"Deny"` will block all traffic until an allow rule is added.

## Phase 3: Gated ARM Remediation (Approval Required)

For every non-compliant resource, present a structured **Action Summary** to the operator and request explicit approval before executing any mutation.

Action Summary format:

| Field | Value |
|-------|-------|
| **NCS Control ID / VM Action** | e.g., NCS-49 |
| **Subscription Name & ID** | `MySub` / `00000000-0000-0000-0000-000000000000` |
| **Resource Group** | `rg-example` |
| **Resource Name & Type** | `sql-example` / `Microsoft.Sql/servers` |
| **Current Property Value → Target Property Value** | `firewallRules/AllowAllWindowsAzureIps` exists → deleted |
| **Specific Risk / Blast Radius** | Azure service connectivity drop; verify Private Endpoints / other firewall rules remain. |

### NCS-49: Delete SQL Server "Allow Azure services" Firewall Rule

After approval:

```http
DELETE /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.Sql/servers/{serverName}/firewallRules/AllowAllWindowsAzureIps?api-version=2023-08-01-preview
```

### NCS-56 / NCS-70 / NCS-401: Patch App Service Production Site and Slots

After approval, patch the production site:

```http
PATCH /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.Web/sites/{siteName}?api-version=2023-12-01
Content-Type: application/json

{
  "properties": {
    "httpsOnly": true,
    "endToEndEncryptionEnabled": true,
    "siteConfig": {
      "ftpsState": "Disabled",
      "minTlsVersion": "1.2"
    }
  }
}
```

Repeat for every deployment slot:

```http
PATCH /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.Web/sites/{siteName}/slots/{slotName}?api-version=2023-12-01
Content-Type: application/json

{
  "properties": {
    "httpsOnly": true,
    "endToEndEncryptionEnabled": true,
    "siteConfig": {
      "ftpsState": "Disabled",
      "minTlsVersion": "1.2"
    }
  }
}
```

### NCS-346: Enable Key Vault Purge Protection

After approval and an explicit irreversibility warning:

```http
PATCH /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.KeyVault/vaults/{vaultName}?api-version=2023-07-01
Content-Type: application/json

{
  "properties": {
    "enablePurgeProtection": true
  }
}
```

### NCS-404: Enable Key Vault RBAC Authorization

After approval and a clear access-policy-to-RBAC cutover warning:

```http
PATCH /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.KeyVault/vaults/{vaultName}?api-version=2023-07-01
Content-Type: application/json

{
  "properties": {
    "enableRbacAuthorization": true
  }
}
```

### Selected Networks: Set Storage Account defaultAction to Deny

After approval and a warning when no VNet/IP rules exist:

```http
PATCH /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.Storage/storageAccounts/{accountName}?api-version=2023-01-01
Content-Type: application/json

{
  "properties": {
    "networkAcls": {
      "defaultAction": "Deny",
      "bypass": "AzureServices"
    }
  }
}
```

### Selected Networks: Set Key Vault defaultAction to Deny

After approval and a warning when no VNet/IP rules exist:

```http
PATCH /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.KeyVault/vaults/{vaultName}?api-version=2023-07-01
Content-Type: application/json

{
  "properties": {
    "networkRuleSet": {
      "defaultAction": "Deny",
      "bypass": "AzureServices"
    }
  }
}
```

## Phase 4: Post-Action Verification

After executing any approved remediation:

1. Perform a follow-up ARM `GET` on the target resource.
2. Confirm the target property matches the desired compliant state:
   - NCS-49: `AllowAllWindowsAzureIps` rule no longer exists.
   - NCS-56: `properties.siteConfig.ftpsState == "Disabled"`.
   - NCS-70: `properties.httpsOnly == true` and `properties.siteConfig.minTlsVersion == "1.2"`.
   - NCS-346: `properties.enablePurgeProtection == true`.
   - NCS-401: `properties.endToEndEncryptionEnabled == true`.
   - NCS-404: `properties.enableRbacAuthorization == true`.
   - Selected Networks: `properties.networkAcls.defaultAction == "Deny"` (Storage) or `properties.networkRuleSet.defaultAction == "Deny"` (Key Vault).
3. Report verification success or failure to the operator, including the timestamp and subscription/resource identifiers.

## VM Power Operations (Optional / Separate Trigger)

If the operator requests VM power operations:

1. Enumerate VMs across accessible subscriptions (unless restricted).
2. `GET` the VM `instanceView` to report power state (`VM starting`, `VM running`, `VM deallocated`, `VM stopped`, etc.) and provisioning state.
3. Present an Action Summary with VM name, subscription, current state, and requested action (`start`, `deallocate`, `powerOff`, `restart`).
4. Execute only after explicit approval:
   - `POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{vm}/start?api-version=2024-03-01`
   - `POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{vm}/deallocate?api-version=2024-03-01`
   - `POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{vm}/powerOff?api-version=2024-03-01`
   - `POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{vm}/restart?api-version=2024-03-01`
5. Follow up with an `instanceView` `GET` to confirm the new state.

## Notes

- Never mutate resources without first performing a live ARM `GET` and presenting an Action Summary.
- Preserve existing tags, VNet rules, IP rules, and configuration during PATCH operations; only change the specific NCS property.
- Prefer Resource Graph for discovery; prefer ARM `GET` for authoritative pre- and post-remediation verification.
