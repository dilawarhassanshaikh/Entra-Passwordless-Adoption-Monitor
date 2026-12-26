function Connect-MgGraph {param($TenantId,$Scopes,$ContextScope,[switch]$NoWelcome); $script:tenant=$TenantId}
function Get-MgContext { @{TenantId=$script:tenant;AuthType='Delegated'} }
function Disconnect-MgGraph {}
function Invoke-MgGraphRequest {
 param($Method,$Uri,$OutputType)
 if ($Method -ne 'GET') {throw 'Only GET allowed'}
 if ($Uri -match 'transitiveMembers') {return @{value=@(@{id='u01';'@odata.type'='#microsoft.graph.user'},@{id='other';'@odata.type'='#microsoft.graph.group'})}}
 if ($Uri -match '/users\?') {return @{value=@(@{id='u01';userPrincipalName='mock@contoso.example';accountEnabled=$true;department='IT';userType='Member'});'@odata.nextLink'='https://graph.microsoft.com/v1.0/users-page-2'}}
 if ($Uri -match 'users-page-2') {return @{value=@(@{id='u02';userPrincipalName='other@contoso.example';accountEnabled=$true;department='Engineering';userType='Member'})}}
 if ($Uri -match 'userRegistrationDetails') {return @{value=@(@{id='u01';isAdmin=$false;isPasswordlessCapable=$false;isMfaCapable=$true;isSsprCapable=$false;lastUpdatedDateTime=[datetime]::UtcNow.AddHours(-1).ToString('o');methodsRegistered=@('mobilePhone')},@{id='u02';methodsRegistered=@('passKeyDeviceBound')})}}
 if ($Uri -match 'authenticationMethodsPolicy') {return @{policyMigrationState='migrationComplete';registrationEnforcement=@{authenticationMethodsRegistrationCampaign=@{state='enabled'}};authenticationMethodConfigurations=@(@{id='Sms';state='enabled';includeTargets=@(@{id='all_users'});excludeTargets=@()})}}
 if ($Uri -match 'conditionalAccess/policies') {return @{value=@(@{displayName='Mock policy';state='enabled';grantControls=@{builtInControls=@('mfa')};conditions=@{users=@{includeGroups=@('g');excludeGroups=@()}}})}}
 if ($Uri -match 'auditLogs/signIns') {return @{value=@(@{userId='u01';isInteractive=$true;status=@{errorCode=0};authenticationDetails=@(@{succeeded=$true;authenticationMethod='SMS'})},@{userId='u01';isInteractive=$true;status=@{errorCode=1};authenticationDetails=@(@{succeeded=$true;authenticationMethod='FIDO2'})},@{userId='u02';isInteractive=$true;status=@{errorCode=0};authenticationDetails=@(@{succeeded=$true;authenticationMethod='Windows Hello for Business'})})}}
 throw "Unexpected URI $Uri"
}
Export-ModuleMember -Function Connect-MgGraph,Get-MgContext,Disconnect-MgGraph,Invoke-MgGraphRequest
