# Detecting an Intune mass wipe before it happens

**XorMeIn: Break it. Hunt it.** | Author: Samuel Kamure

> **Status (31 December 2026):** The parsing in `queries/02` was checked against live Intune audit events, and its detection logic was tested on synthetic events (`00`). The wipe operation names are matched by pattern and have not yet been seen in a live wipe event. Confirm them in your tenant with `01` and `04`, and test in a lab or non-production workspace before you deploy.

## What happened at Stryker

On 11 March 2026 a wave of device wipes hit Stryker, and the reported tool was Microsoft Intune, not malware. [BleepingComputer](https://www.bleepingcomputer.com/news/security/cisa-warns-businesses-to-secure-microsoft-intune-systems-after-stryker-breach/amp/) dates the wipe to the early morning of 11 March and says the group Handala, described as Iranian-linked, claimed the attack.

The reported chain is short. [TechRadar](https://www.techradar.com/pro/security/stryker-hackers-allegedly-wiped-tens-of-thousands-of-devices-without-using-any-malware) says the attackers compromised an Intune admin account, used it to create a new Global Administrator account, and then used Intune itself, without malware. BleepingComputer's source describes the same new Global Administrator and calls the action Intune's built-in wipe command.

The numbers are claims. BleepingComputer reports that the attackers claimed nearly 80,000 wiped devices and 50 TB stolen. TechRadar quotes a larger claim of over 200,000 systems and says investigators found no evidence that data was removed. Neither page gives a device count confirmed by Stryker, which said the event was contained to its internal Microsoft environment and confirmed it in an 8-K filing.

CISA then urged organisations to harden endpoint management. As BleepingComputer summarises the alert, the steps are least-privilege admin roles, strong MFA with Conditional Access, and multi-admin approval for sensitive actions such as wipes.

The lesson for a defender is that the management console is the weapon. Nothing in the reported chain needs an exploit, only one admin identity and the ability to run a legitimate action at fleet scale.

## How one identity wipes a fleet

Intune's wipe is a normal remote action, and authorisation is by role. Any identity with remote-task rights over a device scope can wipe every device in that scope, from the console or the Graph API, and the platform treats each wipe as legitimate.

The reported attack chain gives three places to catch it. The wipe count is the last of them.

| Stage | What the attacker does | Where it shows | What to look for |
| --- | --- | --- | --- |
| 1. Identity | Signs in as a compromised admin | Entra `SigninLogs` | Admin portal sign-in from a new IP, device or country |
| 2. Privilege | Creates or elevates an account to Global Administrator | Entra `AuditLogs` | A role assignment to Global Administrator outside change windows |
| 3. Action | Sends wipe commands at scale | `IntuneAuditLogs` | A burst of wipe operations from one identity |

Stage 3 is the loudest signal and also the latest, because by then the first devices are already gone. Cover stage 2 first: a new Global Administrator is rare and easy to alert on.

## The hunt

First, send Intune audit logs to Log Analytics. In the Intune admin center go to Reports, then Diagnostics settings, add a setting, choose Send to Log Analytics and tick AuditLogs ([Microsoft Learn](https://learn.microsoft.com/en-us/intune/governance/integrate-azure-monitor)). Microsoft notes that these logs use schemas that can change. The [`IntuneAuditLogs` table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/IntuneAuditLogs) has `TimeGenerated`, `OperationName`, `Identity`, `Properties`, `ResultType`, `ResultDescription` and `Category` columns. The reference does not list operation names or the structure of `Properties`, so start by discovering what your tenant writes.

| File | Purpose |
| --- | --- |
| [`00-test-wipe-logic-synthetic.kql`](queries/00-test-wipe-logic-synthetic.kql) | Runs the query 02 logic on made-up events. Expect one row, 6 devices |
| [`01-discover-intune-operation-names.kql`](queries/01-discover-intune-operation-names.kql) | Lists the real `OperationName` values in your tenant |
| [`02-intune-wipe-burst.kql`](queries/02-intune-wipe-burst.kql) | Stage 3: 5 or more wipes from one identity in an hour |
| [`03-new-global-administrator.kql`](queries/03-new-global-administrator.kql) | Stage 2: a new Global Administrator assignment |
| [`04-check-live-fields.kql`](queries/04-check-live-fields.kql) | Shows `ResultType` and the Actor keys on your real events |

The public Splunk detection [Microsoft Intune Bulk Wipe](https://research.splunk.com/cloud/c3f48aa9-878e-443f-8889-e42a11a9bea9/) matches the operation name `wipe ManagedDevice` and alerts at 5 or more per user per hour. It reads the Azure activity feed rather than `IntuneAuditLogs`, so confirm the exact string with query 01.

## How this was tested

- **Live parsing:** on real Intune audit events, `Properties` is JSON, the actor sits inside it (the `Identity` column only says "See Actor details in properties"), device IDs arrive as an array in `TargetObjectIds`, and `ResultType` is `Success`.
- **Logic on synthetic events:** `00-test-wipe-logic-synthetic.kql` runs the query 02 pipeline over six made-up events. One actor wipes 6 distinct devices (one repeated), a second stays under the threshold, a third has only failed wipes, and one event is a `Patch`. The query returns exactly one row.
- **Still open:** no real wipe event has been seen, so the operation names are matched by pattern, and no human admin has been seen in the actor field. Check both in your own tenant after a harmless change. Do not wipe a real device to test.

## Prevention: make one stolen admin not enough

The strongest control is to make a single admin identity unable to wipe devices alone. [Multi Admin Approval](https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/multi-admin-approval) (MAA) does that with access policies, and its device-actions policy covers the wipe, retire and delete actions. Other policy types cover apps, scripts for Windows devices, compliance and configuration policies, and RBAC changes.

Details from Microsoft's page that decide whether MAA actually protects you:

- An admin cannot approve their own request, even if they sit in the approver group. Global Administrator and Intune Administrator submissions also need a different admin's approval.
- Enterprise apps you exclude from a policy can change protected resources without any approval. The exclusion applies only to app-authenticated calls, and adding one needs a second admin's approval, so review that list.
- The approver group must be a plain security group assigned directly to an Intune role, with users as direct members. Distribution lists and Microsoft 365 groups silently fail to resolve membership.

Operational warnings from the same page: turning on the Role policy can deadlock RBAC changes until you delete it and wait 3 to 5 minutes, and Intune sends no notification when a request is created, so build an alert for new requests.

The other two controls CISA names, as summarised by BleepingComputer, are least-privilege Intune roles and strong MFA with Conditional Access on admin accounts. A further hardening step is to keep admin roles eligible through Entra Privileged Identity Management so that standing Global Administrators do not exist to be stolen.

## Sources

Pages opened for this article, as of 29 December 2026.

- [BleepingComputer, 19 March 2026](https://www.bleepingcomputer.com/news/security/cisa-warns-businesses-to-secure-microsoft-intune-systems-after-stryker-breach/amp/)
- [TechRadar, 17 March 2026](https://www.techradar.com/pro/security/stryker-hackers-allegedly-wiped-tens-of-thousands-of-devices-without-using-any-malware)
- [Microsoft Learn: send Intune logs to Azure Monitor](https://learn.microsoft.com/en-us/intune/governance/integrate-azure-monitor)
- [Microsoft Learn: IntuneAuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/IntuneAuditLogs)
- [Microsoft Learn: Multi Admin Approval](https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/multi-admin-approval)
- [Splunk: Microsoft Intune Bulk Wipe](https://research.splunk.com/cloud/c3f48aa9-878e-443f-8889-e42a11a9bea9/)

The CISA alert itself and Microsoft's Intune best-practices post were not read. CISA's advice is quoted only as summarised by BleepingComputer.
