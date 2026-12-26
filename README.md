# Entra Passwordless Adoption Monitor

**From registration evidence to an actionable enrollment queue.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)](https://python.org) [![PowerShell 7](https://img.shields.io/badge/PowerShell-7%2B-2671BE)](https://learn.microsoft.com/powershell/) [![Read only](https://img.shields.io/badge/Graph-read--only-198754)](https://learn.microsoft.com/graph/) [![License MIT](https://img.shields.io/badge/License-MIT-blue)](LICENSE)

An independent community starter toolkit for Microsoft Entra ID administrators planning passkey and Windows Hello for Business (WHfB) adoption. Built to answer **who is registered, who needs follow-up, which evidence is missing, and what changed since the previous assessment**. No tenant modifications or messages sent.

## Preview: Contoso demo tenant

![Contoso enrollment dashboard](docs/images/contoso-dashboard.png)

Contoso is an illustrative tenant; all included accounts and measurements are invented. Open [the interactive sample report](examples/sample-report/dashboard.html) locally after downloading or cloning the repository.

## Why now?

Microsoft-provided SMS and voice authentication retirement begins **February 1, 2027** in public-cloud Entra ID. The separate wave for **Global Administrators and external users begins July 1, 2027**; internal guests fall in the February wave. Users whose only available MFA method is SMS/voice may encounter blocking passkey registration as enforcement reaches them. Other supported authentication or a correctly configured customer-managed telephony provider may be options. This is not a mandatory passwordless migration for every identity on February 1. Independently verify your tenant's rollout, scope, provider and recovery settings.

[Microsoft retirement guidance](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement) · [User/admin experience](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement-experience) · [FAQ](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement-faq)

## What administrators get

| View | Evidence | Use |
|---|---|---|
| Registered credentials | Graph registration report | Separate passkey/FIDO2, WHfB, passwordless phone sign-in, certificate evidence |
| Capability | Graph `isPasswordlessCapable`, MFA and SSPR flags | Distinguish registration from policy-allowed passwordless capability |
| Usage | Optional successful interactive sign-ins and recognized successful authentication steps | Observed use within a time window, not proof of non-use |
| Retirement queue | Telephony registration/observed method, optional admin-confirmed user wave/provider/scope | Identify potential dependence and review fallback |
| Enrollment review | Enabled roster + fresh known report data; excludes ambiguous methods | Export manual follow-up list, validate every recipient |
| Policy inventory | Authentication methods and CA policies, optional | Review method states, campaign, migration and configured strengths |
| Trends | Two complete snapshots with matching tenant and cohort | New observed registrations, possible coverage loss, roster changes |

Microsoft provides a [policy scope scanner](https://github.com/microsoft/entra-sms-voice-usage-analyzer) and a [phishing-resistant deployment workbook](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-deploy-phishing-resistant-passwordless-authentication). Use them alongside this toolkit. This project adds a roster-first review queue, offline report and snapshot comparison; it does not replace those Microsoft resources or perform a full CA simulation.

## 1. Try without a tenant

Requires Python 3.10+ (standard library only).

```bash
git clone https://github.com/dilawarhassanshaikh/Entra-Passwordless-Adoption-Monitor.git
cd Entra-Passwordless-Adoption-Monitor
python monitor.py examples/current.json --scope examples/scope.csv --previous examples/previous.json --output demo-output
python -m unittest discover -s tests -v
```

Open `demo-output/dashboard.html`; filter by department, registration state, wave or search. Select Enrollment review only. Report generation never sends data to a server.

## 2. Collect a real snapshot — authorized pilot only

PowerShell 7 with Microsoft Graph Authentication SDK:
```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
./scripts/Collect-EntraSnapshot.ps1 -TenantId '<tenant-guid>' -GroupId '<pilot-group-guid>' -OutputPath './private-output/week1.json'
```
Omit GroupId only for an approved whole-tenant assessment. For a group assessment, the collector reads the tenant user and registration collections and filters locally against the approved transitive group roster; it stores only that roster and matching registration records. Add `-IncludePolicies` for configuration inventory and optionally `-SignInDays 7` for recent usage. Graph sign-in collection is potentially high volume; start with short windows and review licensing, retention and permissions. This prototype supports global cloud delegated access, not sovereign or external customer tenants. Do not grant write scopes.

| Scope | Why |
|---|---|
| User.Read.All | Enabled roster, identifier, department and user type |
| AuditLog.Read.All | Registration details and optional sign-in reads |
| GroupMember.Read.All | Optional group transitive membership |
| Policy.Read.All | Optional method/CA configuration inventory |

Use a supported role such as Reports Reader for registration; additional roles may be needed for group, user and policy access. Obtain authorized admin consent and verify entitlement before using this sample. [Registration endpoint permissions](https://learn.microsoft.com/en-us/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0) · [Authentication methods activity](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity) · [CA policy permissions](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-policies).

## 3. Confirm the user population and run the report

Create a private scope CSV based on the Microsoft policy scanner and admin-verified effective scope, wave, and provider:
```csv
id,cohort,provider,sms_voice_in_scope
<user-object-id>,feb,microsoft,yes
<another-user-id>,jul,unknown,unknown
```
Accepted values: cohort `feb/jul/unknown`, provider `microsoft/customer/unknown`, SMS/voice scope `yes/no/unknown`. Do not infer external status from userType or Global Administrator membership from isAdmin. Until confirmed, the deadline is shown as "Verify applicable wave." The scope CSV is optional, but unconfirmed users require manual review before communications.

```powershell
python monitor.py private-output/week1.json --scope private-output/scope.csv --output private-output/report1
# A week later, collect week2.json with the same cohort, then:
python monitor.py private-output/week2.json --scope private-output/scope.csv --previous private-output/week1.json --output private-output/report2
```

Outputs: `dashboard.html`, `all-users.csv`, `enrollment-review.csv` and `assessment.json` (private). Enrollment-review is not a send list: confirm account/recipient eligibility, approved cohort and allowed methods first.

## 4. Operational playbook

Read [the admin runbook](docs/RUNBOOK.md), including the rollout gates, manual notification draft, data-quality and recovery safeguards. Use [Sentinel companion queries](sentinel/README.md) if the customer has authorized Entra logs in Sentinel. The companion includes a draft Workbook template and query, not a workspace-validated deployment.

## Evidence limits

- Registration report often lags up to 36 hours; a few users can take longer. This sample's conservative 60-hour freshness threshold marks older/invalid/missing reports Unknown.
- Passwordless capable is not synonymous with phishing-resistant. Authenticator passwordless phone sign-in is separate from passkeys; certificate registration is not proof of multifactor CBA. New method labels are preserved for review rather than assumed safe.
- An enabled method or CA policy name does not establish effective per-user policy, group exclusions, authentication strength combinations or device readiness. Validate with the Entra portal, policy scanner, What If, report-only and known pilot sign-ins.
- Successful interactive logs only show observed recognized steps; retention/licensing and incomplete logging can hide activity. Missing logs do not establish non-use. Never treat a failed collection or unknown data as not registered.
- Potential SMS/voice-only exposure is a planning signal, not a lockout forecast or proof of effective MFA. Check legacy MFA/SSPR, explicit exclusions, emergency access and customer-managed telecom.
- 13 Python tests validate the offline engine and report generation; a mock Graph PowerShell test validates paging, group filtering, policy and successful sign-in collection. Run it in a fresh PowerShell 7 process: `pwsh -NoProfile -File tests/Test-MockCollector.ps1`. Browser interaction tests verified the Contoso sample filters. No live Entra or Sentinel validation. Pilot on an authorized lab before customer production use. No live tenant test is claimed.

## Privacy and contribution

Never commit tenant exports, user identifiers, tokens or scope CSVs; store them under git-ignored private-output or outside the repository. Review the entire diff before pushing. Only Contoso examples are checked in. Report security issues privately and do not post real user data.

Independent project by Dilawar Hassan Shaikh. AI-assisted implementation and verification; not a Microsoft product or endorsement. MIT license.
