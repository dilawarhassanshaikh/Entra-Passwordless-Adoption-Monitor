# Requires PowerShell 7 and Microsoft.Graph.Authentication.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [guid]$GroupId,
    [Parameter(Mandatory)][string]$OutputPath,
    [switch]$IncludePolicies,
    [ValidateRange(0,30)][int]$SignInDays = 0
)
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
if (Test-Path -LiteralPath $OutputPath) { throw 'Output already exists; use a new private path.' }
$scopes = @('User.Read.All','AuditLog.Read.All')
if ($GroupId -ne [guid]::Empty) { $scopes += 'GroupMember.Read.All' }
if ($IncludePolicies) { $scopes += 'Policy.Read.All' }
Connect-MgGraph -TenantId $TenantId -Scopes $scopes -ContextScope Process -NoWelcome
$root = 'https://graph.microsoft.com/v1.0'
function Get-AllPages([string]$Uri) {
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    while ($Uri) {
        if (-not $Uri.StartsWith("$root/", [StringComparison]::OrdinalIgnoreCase) -or -not $seen.Add($Uri)) { throw 'Unexpected Graph page link.' }
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType Hashtable
        if (-not $page.ContainsKey('value')) { throw 'Graph collection missing value; snapshot incomplete.' }
        foreach ($item in $page.value) { $item }
        $Uri = $page.'@odata.nextLink'
    }
}
try {
    $context = Get-MgContext
    if ("$($context.TenantId)" -ne "$TenantId" -or $context.AuthType -ne 'Delegated') { throw 'Expected delegated context for requested tenant.' }
    $select = 'id,userPrincipalName,accountEnabled,department,userType'
    $cohort = 'all-users'
    if ($GroupId -ne [guid]::Empty) {
        $cohort = "group:$GroupId"
        $uri = "$root/groups/$GroupId/transitiveMembers"
        $ids = @{}
        foreach ($u in (Get-AllPages $uri)) { if ($u.'@odata.type' -eq '#microsoft.graph.user') { $ids[$u.id] = $true } }
        $users = @(Get-AllPages ("$root/users?" + '$select=' + $select) | Where-Object { $ids.ContainsKey($_.id) })
        if ($users.Count -ne $ids.Count) { throw 'Group membership and user roster disagree; retry before assessment.' }
    } else { $users = @(Get-AllPages ("$root/users?" + '$select=' + $select)) }
    $ids = @{}; foreach ($u in $users) { $ids[$u.id] = $true }
    $registrations = @(Get-AllPages "$root/reports/authenticationMethods/userRegistrationDetails" | Where-Object { $ids.ContainsKey($_.id) } | ForEach-Object {
        @{ id=$_.id; isAdmin=$_.isAdmin; isPasswordlessCapable=$_.isPasswordlessCapable; isMfaCapable=$_.isMfaCapable;
           isSsprCapable=$_.isSsprCapable; lastUpdatedDateTime=$_.lastUpdatedDateTime; methodsRegistered=$_.methodsRegistered }
    })
    $policy = @{ collected=$false }
    if ($IncludePolicies) {
        try {
            $amp = Invoke-MgGraphRequest -Method GET -Uri "$root/policies/authenticationMethodsPolicy" -OutputType Hashtable
            $ca = @(Get-AllPages "$root/identity/conditionalAccess/policies" | ForEach-Object {
                @{ name=$_.displayName; state=$_.state; strength=$_.grantControls.authenticationStrength.displayName;
                   strengthId=$_.grantControls.authenticationStrength.id; grantControls=$_.grantControls.builtInControls;
                   includeUsers=@($_.conditions.users.includeUsers | Where-Object { $_ }).Count; excludeUsers=@($_.conditions.users.excludeUsers | Where-Object { $_ }).Count;
                   includeGroups=@($_.conditions.users.includeGroups | Where-Object { $_ }).Count; excludeGroups=@($_.conditions.users.excludeGroups | Where-Object { $_ }).Count }
            })
            $policy = @{ collected=$true; migrationState=$amp.policyMigrationState;
                campaignState=$amp.registrationEnforcement.authenticationMethodsRegistrationCampaign.state;
                methods=@($amp.authenticationMethodConfigurations | ForEach-Object {
                    @{ method=$_.id; state=$_.state; includeTargets=@($_.includeTargets|Where-Object {$_}).Count; excludeTargets=@($_.excludeTargets|Where-Object {$_}).Count }
                }); conditionalAccess=$ca }
        } catch { Write-Warning 'Policy collection failed; posture unavailable.'; $policy=@{collected=$false; reason='Policy collection failed'} }
    }
    $usage = @{ complete=$false; reason='Not requested'; users=@() }
    if ($SignInDays -gt 0) {
        $end = [datetime]::UtcNow; $start=$end.AddDays(-$SignInDays)
        $filter = 'createdDateTime ge ' + $start.ToString('yyyy-MM-ddTHH:mm:ssZ') + ' and createdDateTime le ' + $end.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $suri = "$root/auditLogs/signIns?" + '$filter=' + [uri]::EscapeDataString($filter)
        $byUser = @{}
        try {
            Get-AllPages $suri | ForEach-Object {
                $s = $_
                if (-not $s.userId -or -not $ids.ContainsKey($s.userId) -or $s.isInteractive -ne $true -or $null -eq $s.status.errorCode -or $s.status.errorCode -ne 0) { return }
                if (-not $byUser.ContainsKey($s.userId)) { $byUser[$s.userId]=@{id=$s.userId; successfulInteractive=0; methods=[System.Collections.Generic.HashSet[string]]::new()} }
                $row=$byUser[$s.userId]; $row.successfulInteractive++
                foreach ($step in @($s.authenticationDetails)) {
                    if ($step.succeeded -ne $true) { continue }
                    $method = switch -Regex ("$($step.authenticationMethod)") {
                        '^(FIDO2 security key|FIDO2|Passkey|Passkey \(FIDO2\))$' { 'Passkey/FIDO2'; break }
                        '^Windows Hello for Business$' { 'WHfB'; break }
                        '^(Passwordless phone sign-in|Microsoft Authenticator passwordless)$' { 'Authenticator phone sign-in'; break }
                        '^(SMS|Text message)$' { 'SMS'; break }
                        '^(Voice|Voice call|Phone call)$' { 'Voice'; break }
                        default { $null }
                    }
                    if ($method) { [void]$row.methods.Add($method) }
                }
            }
            $usage=@{complete=$true; start=$start.ToString('o'); end=$end.ToString('o'); users=@($byUser.Values|ForEach-Object {
                @{id=$_.id;successfulInteractive=$_.successfulInteractive;methods=@($_.methods)}
            })}
        } catch { Write-Warning 'Sign-in collection failed; no usage inference.'; $usage=@{complete=$false;reason='Sign-in collection failed';users=@()} }
    }
    $snapshot=@{schema=1; complete=$true; synthetic=$false; tenant="$TenantId"; cohort=$cohort;
        collectedAt=[datetime]::UtcNow.ToString('o');users=$users;registration=$registrations;policy=$policy;usage=$usage}
    $parent=Split-Path -Parent $OutputPath
    if ($parent) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $snapshot | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding utf8
    Write-Host "Private snapshot written: $OutputPath"
} finally { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null }
