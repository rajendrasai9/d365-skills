---
name: azure-vm-start
version: 1.1
scope: Microsoft.Compute/virtualMachines (all accessible subscriptions)
risk-class: MUTATION — approval gate mandatory
triggers: ["turn on vm", "start vm", "boot vm", "turn off vm", "stop vm", "shut down vm", "power off vm", "deallocate vm"]
description: Start/deallocate Azure VMs across subscriptions with discovery, power-state pre-checks, mandatory approval gate, async polling and triple verification. Portal Stop button == deallocate.
source: validated live against a D365 F&O OneBox VM (Standard_D4s_v3, centralindia)
---

# Skill: Azure VM Power Management (Start / Stop)

## 1. Triggers
- "turn on / start / boot VM <name>"        → START workflow (§5.1)
- "turn off / stop / shut down VM <name>"   → STOP workflow (§5.2)
- Portal "Stop button" semantics == DEALLOCATE (stops compute billing). Map
  "stop like the portal" / generic "turn off" to deallocate unless user explicitly
  wants power-off-only (billing continues).

## 2. Discovery (read-only — run immediately, no approval needed)
Never assume a default subscription. Locate the VM across ALL subscriptions via Resource Graph:

    Resources
    | where type == "microsoft.compute/virtualmachines"
    | where name =~ "<vm-name>"
    | project name, resourceGroup, subscriptionId, location

- Exactly 1 match → proceed. 0 or >1 matches → ask the user which target.

## 3. Pre-checks (read-only)
Check current power state:

    Resources
    | where type == "microsoft.compute/virtualmachines"
    | where name =~ "<vm-name>"
    | project provisioningState = properties.provisioningState,
              powerState = properties.extended.instanceView.powerState.code,
              displayStatus = properties.extended.instanceView.powerState.displayStatus

| Observed state          | Action                                                     |
|-------------------------|------------------------------------------------------------|
| deallocated             | START ok / STOP → already off, inform user                 |
| running                 | START → already on, inform user / STOP ok                  |
| starting / deallocating | operation already in flight — POLL, do not duplicate-mutate|

## 4. Approval gate (mandatory — ZERO unapproved mutations)
Present a Remediation Plan Table: subscription/RG · resource · before state ·
after state · risk. Then ask the user for explicit confirmation.

- START risk: compute billing resumes; VM becomes reachable (RDP/public IP).
- STOP (deallocate) risk: compute billing stops; RDP/users disconnected, unsaved
  guest work lost; next start takes minutes; disks remain billed.
- Clarify deallocate vs power-off-only when the user says "turn off" if the
  distinction matters to them (cost vs graceful shutdown).

## 5. Execution — azure MCP server, tool execute_resource_action
### 5.1 START (actionName "start")
### 5.2 STOP (actionName "deallocate")   ← portal Stop button equivalent

Request template (identical structure for both):

    {
      "request": {
        "actionName": "start" | "deallocate",
        "apiVersion": "2024-11-01",
        "providerNamespace": "Microsoft.Compute",
        "resourceSegments": [{ "resourceType": "virtualMachines", "resourceName": "<vm-name>" }],
        "scope": {
          "type": "ResourceGroup",
          "subscriptionId": "<sub-id>",
          "resourceGroupName": "<rg>"
        }
      }
    }

GOTCHAS (hard-won):
- scope.type MUST be "ResourceGroup". scope.type "Resource" (with full provider
  details) fails: BadRequest "The request URL is not valid."
- OMIT "body" entirely — both actions take no request body.
- Success = HTTP 202 + locationHeaderUrl (async long-running operation).

## 6. Verification (mandatory — a 202 alone is NEVER success)
1. Poll: get_async_operation_status(locationHeaderUrl verbatim); honour
   retryAfterSeconds; repeat until top-level status ∈ {Succeeded, Failed, Canceled}.
   Expect Succeeded. Record startTime/endTime for the report.
2. Direct ARM GET (authoritative, bypasses ARG cache): get_resource on
   /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Compute/virtualMachines/<vm>
   PASS: properties.provisioningState == "Succeeded" (terminal) and etag advanced.
3. Re-query live power state:

       Resources
       | where type == "microsoft.compute/virtualmachines"
       | where name =~ "<vm-name>"
       | project provisioningState,
                 powerState = properties.extended.instanceView.powerState.code,
                 displayStatus = properties.extended.instanceView.powerState.displayStatus

   PASS: START → "PowerState/running"; STOP → "PowerState/deallocated".
   NOTE: ARG replication can lag 1–2 min behind ARM (e.g. cached "deallocating"
   after op Succeeded). Direct ARM GET + Succeeded op status are authoritative;
   re-poll ARG to report the settled display state when it catches up.

## 7. Reporting
Markdown table: Subscription/RG · Resource · Before · After (verified) · Status,
plus execution log and billing impact:
- START: compute billing resumed; D365 OneBox/LCS VMs — allow minutes before RDP/LCS.
- STOP: compute billing stopped; disks still billed; internal IP reassigned on next start.

## 8. Failure handling
- If a step errors (RBAC, lock, policy): log exact error, do NOT retry blindly,
  report partial results. Never claim success without §6 verification passing.
