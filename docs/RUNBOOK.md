# Admin runbook — passwordless enrollment and readiness

## 1. Establish scope
- Confirm the public-cloud tenant and change owner. Agree on pilot security group and excluded emergency-access accounts, service users, shared accounts, external users and internal guests. Workload identities are not enrolled like humans.
- Confirm February versus July population using current [Microsoft retirement guidance](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement); these are rollout start dates, not a proof of when a particular tenant enforces.
- Review SMS/voice effective policy, including legacy MFA/SSPR if policy migration is incomplete, and any customer-managed provider. Microsoft's [policy scanner](https://github.com/microsoft/entra-sms-voice-usage-analyzer) reports targets, not expanded user counts. Verify group exclusions and effective configuration and fill private scope CSV.
- Confirm the approved passwordless method for each workforce/device group and emergency recovery, including Temporary Access Pass as appropriate under approved procedures.

## 2. Collect and validate
- Collect a snapshot from an authorized pilot. Start with a small group, and optionally collect policies and 7 days of sign-in evidence. Keep all results in a restricted local directory.
- Check coverage: active roster count, report freshness, unknown rows, unmapped methods, users with multiple credentials. Resolve missing source permissions and report delays; do not infer missing registration from absence.
- Compare a set of known registered, unregistered and non-signing users against Entra admin center > Authentication methods > Activity. Validate registered method types and actual sign-in authentication details. Verify a policy-permitted, tested credential before classifying users as ready.
- Treat policy inventory as configuration, not effective CA enforcement. Inspect grant controls, authentication strength, affected users/apps, group membership and exclusion details in Entra. Test report-only impact and emergency access.

## 3. Review the queue (do not automate mail)
1. Filter the dashboard by department, cohort and possible telecom-only exposure.
2. Verify account eligibility and scope for each row in enrollment-review.csv. Exclude disabled, emergency access and other non-human or risk-sensitive accounts unless the approved process covers them. Reconcile any unknowns separately.
3. Send targeted communications through normal approved customer channels; never send the raw report or entire queue to all users. Do not use a link whose domain has not been verified.
4. Example message for a verified recipient, to adapt and approve:

> Subject: Action required: review passwordless sign-in setup
>
> Our organization is preparing for the retirement of Microsoft-provided SMS and voice authentication. Please follow the IT-approved enrollment instructions for your device before the applicable rollout. Open https://mysignins.microsoft.com/security-info using your usual work account, or contact the help desk if you cannot enroll. Never share your PIN, verification code, password or passkey with anyone. IT will confirm the approved method and deadline for your account.

5. Allow for reporting delay, rerun snapshots weekly, and compare pages. Follow up on newly observed registrations and possible loss of coverage; do not assume credential removal until confirmed.

## 4. Gate enforcement
- Validate selected authentication strength and permitted methods for each app/device category. Test sign-ins on representative devices, browser, mobile, shared device scenarios, remote workers and recovery flows.
- Assess SSPR separately: users might be able to sign in but unable to reset a password. Do not disable SMS/voice or require phishing-resistant methods globally merely because a report shows coverage.
- Record sign-off and exceptions. Enforce in approved waves; use existing emergency access procedures and a change/rollback plan for your own policies. Microsoft retirement itself is not a tenant policy you can roll back.
- Use the [Microsoft passwordless deployment guide](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-deploy-phishing-resistant-passwordless-authentication) and [retirement experience](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement-experience) for authoritative details.

## Decision labels
- **Potential SMS/voice-only exposure:** reported phone registration, no recognized alternative MFA/credential in fresh registration evidence; effective policy and provider require confirmation.
- **SMS/voice exposure — verify alternative:** observed telecom step, phone registered or admin-declared SMS/voice scope.
- **Passkey or WHfB registered:** at least one tracked credential present; not a guarantee of permitted use or enforcement.
- **Review other / unmapped credential:** investigate the method, including CBA strength, before classification.
- **Registration evidence unknown:** stale, missing or malformed evidence; fix source coverage.
- **Phone sign-in only:** Authenticator passwordless; not the same as an Authenticator passkey.
- **No tracked passwordless registration:** queue for manual review, not automatically a confirmed user to notify.

Data fields are minimized; report includes UPN and department. Restrict access and retention according to customer policy. No live validation or tenant changes have been performed by this project.
