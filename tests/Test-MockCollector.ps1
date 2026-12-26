# Offline collector test. Never calls the actual Graph service.
$ErrorActionPreference='Stop'
$repo=Split-Path -Parent $PSScriptRoot
$temp=Join-Path ([System.IO.Path]::GetTempPath()) ("passwordless-mock-"+[guid]::NewGuid())
$originalPath=$env:PSModulePath
try {
    New-Item -ItemType Directory -Path $temp | Out-Null
    $env:PSModulePath=(Join-Path $PSScriptRoot 'fixtures')+[IO.Path]::PathSeparator+$originalPath
    Remove-Module Microsoft.Graph.Authentication -ErrorAction SilentlyContinue
    $out=Join-Path $temp 'snapshot.json'
    & (Join-Path $repo 'scripts/Collect-EntraSnapshot.ps1') -TenantId '11111111-1111-1111-1111-111111111111' -GroupId '22222222-2222-2222-2222-222222222222' -OutputPath $out -IncludePolicies -SignInDays 1
    $s=Get-Content -LiteralPath $out -Raw | ConvertFrom-Json
    if ($s.users.Count -ne 1 -or $s.users[0].id -ne 'u01') {throw 'Roster scope or pagination incorrect'}
    if ($s.registration.Count -ne 1 -or $s.registration[0].methodsRegistered[0] -ne 'mobilePhone') {throw 'Registration incorrect'}
    if (-not $s.policy.collected -or $s.policy.conditionalAccess[0].includeGroups -ne 1 -or $s.policy.conditionalAccess[0].excludeGroups -ne 0) {throw 'Policy incorrect'}
    if (-not $s.usage.complete -or $s.usage.users.Count -ne 1 -or $s.usage.users[0].successfulInteractive -ne 1 -or $s.usage.users[0].methods[0] -ne 'SMS') {throw 'Usage incorrect'}
    Write-Host 'Mock Graph collector passed: pagination, cohort, policy and successful sign-in only.'
} finally {
    Remove-Module Microsoft.Graph.Authentication -ErrorAction SilentlyContinue
    $env:PSModulePath=$originalPath
    if (Test-Path -LiteralPath $temp) {Remove-Item -LiteralPath $temp -Recurse -Force}
}
