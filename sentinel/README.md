# Optional Sentinel / Azure Monitor companion query

This query summarizes recognized successful authentication steps for successful interactive sign-ins by user object ID over seven days. It is intentionally **usage-only**; the Graph roster snapshot is the registration inventory, and accounts with no sign-in must remain in the rollout denominator. It must not be used as a list of users lacking a credential.

In an authorized Sentinel workspace with Entra SigninLogs available, paste the query into Logs. Compare labels and results to known pilot authentications before using the query or saving it as a Workbook query visualization (Grid). Export only the minimal aggregate evidence required for your care process; do not send raw logs or commit them to GitHub.

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| where IsInteractive == true and ResultType == "0"
| where isnotempty(UserId)
| extend Steps = todynamic(AuthenticationDetails)
| mv-expand Step = Steps
| where tobool(Step.succeeded) == true
| extend Method = tostring(Step.authenticationMethod)
| where Method in~ ("FIDO2 security key", "FIDO2", "Passkey", "Passkey (FIDO2)", "Windows Hello for Business", "Passwordless phone sign-in", "Microsoft Authenticator passwordless", "SMS", "Text message", "Voice", "Voice call", "Phone call")
| summarize ObservedMethods=make_set(Method), LastObserved=max(TimeGenerated), ObservedSignins=dcount(Id) by UserId
```

Validate actual method labels, token claims and log retention; success in this time window is not evidence a credential is currently registered or sufficient for a specific CA policy. The query is not yet tested in a live Log Analytics workspace. [SigninLogs schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) · [Workbooks](https://learn.microsoft.com/en-us/azure/azure-monitor/visualize/workbooks-overview). For registration, use [Microsoft Graph userRegistrationDetails](https://learn.microsoft.com/en-us/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0) and the standalone report. A future workspace-tested workbook can join the approved roster and a minimized registration snapshot table.

## Workbook starter (draft)
In Workbooks, create a blank workbook, open Advanced Editor, paste the contents of [ObservedPasswordlessUsage.workbook](ObservedPasswordlessUsage.workbook), select the authorized workspace and validate results before saving. JSON structure checked offline only; no Azure import or live query tested. [Source schema](https://github.com/microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json).
