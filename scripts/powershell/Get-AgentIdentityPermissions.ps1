<#
.SYNOPSIS
    Inventories AI agent identities (app-agent-*) and flags risky permissions or secrets.

.DESCRIPTION
    For every service principal following the agent naming convention, lists its
    Microsoft Graph application permissions, any password or certificate credentials
    on the app registration (agents must be secretless), and its federated credentials.
    Compares the result with policies/agents/agents.yaml to find unregistered agents.

.EXAMPLE
    ./Get-AgentIdentityPermissions.ps1 -RegistryPath ../../policies/agents/agents.yaml
#>
[CmdletBinding()]
param(
    [string] $RegistryPath = (Join-Path $PSScriptRoot '../../policies/agents/agents.yaml')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$highRisk = @(
    'Directory.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'AppRoleAssignment.ReadWrite.All',
    'Application.ReadWrite.All', 'User.ReadWrite.All', 'Group.ReadWrite.All', 'Mail.ReadWrite', 'Mail.Send',
    'Sites.FullControl.All', 'Files.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess'
)

Connect-MgGraph -Scopes 'Application.Read.All' -NoWelcome

# Registered client IDs, read without a YAML module dependency.
$registered = @()
if (Test-Path $RegistryPath) {
    $registered = Select-String -Path $RegistryPath -Pattern '^\s+client_id:\s*([0-9a-fA-F-]{36})' |
        ForEach-Object { $_.Matches[0].Groups[1].Value.ToLower() }
}

$graphSp = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$graphRoles = @{}
$graphSp.AppRoles | ForEach-Object { $graphRoles[$_.Id] = $_.Value }

$report = Get-MgServicePrincipal -Filter "startswith(displayName,'app-agent-')" -All | ForEach-Object {
    $sp = $_
    $permissions = Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All |
        Where-Object { $_.ResourceId -eq $graphSp.Id } |
        ForEach-Object { $graphRoles[$_.AppRoleId] }
    $app = Get-MgApplication -Filter "appId eq '$($sp.AppId)'"
    $federated = if ($app) { @(Get-MgApplicationFederatedIdentityCredential -ApplicationId $app.Id).Count } else { 0 }
    [pscustomobject]@{
        Agent            = $sp.DisplayName
        ClientId         = $sp.AppId
        Enabled          = $sp.AccountEnabled
        Registered       = $sp.AppId.ToLower() -in $registered
        GraphPermissions = ($permissions -join ', ')
        HighRisk         = (@($permissions | Where-Object { $_ -in $highRisk }) -join ', ')
        Secrets          = if ($app) { @($app.PasswordCredentials).Count + @($app.KeyCredentials).Count } else { 0 }
        FederatedCreds   = $federated
    }
}

$report | Format-Table -AutoSize
$problems = @($report | Where-Object { -not $_.Registered -or $_.HighRisk -or $_.Secrets -gt 0 -or $_.FederatedCreds -eq 0 })
if ($problems.Count) {
    Write-Warning "$($problems.Count) agent identities need attention (unregistered, high-risk permissions, secrets, or no federated credential)."
    exit 1
}
Write-Host 'All agent identities are registered, secretless and least-privilege.' -ForegroundColor Green
