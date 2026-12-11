<#
.SYNOPSIS
    Tenant-level containment for a compromised or misbehaving AI agent identity.

.DESCRIPTION
    The control plane's kill switch (Suspend agent) stops the broker from authorizing
    the agent within one request. This runbook goes further and cuts the identity
    off at Entra ID, for when the agent's credential itself may be compromised:

      1. Disable the service principal (no new tokens are issued)
      2. Remove every app role assignment the agent holds (including Agent.Invoke)
      3. Optionally remove its federated credentials (-RemoveFederatedCredentials)
      4. Export the before-state to JSON for the incident record

    Tokens already issued stay valid until they expire (at most ~1 hour) unless the
    resource supports Continuous Access Evaluation. The broker suspension covers that gap.

    Run it as an Identity Admin after activating Application Administrator in PIM.
    Defaults to a dry run: pass -Confirm:$false only after reviewing the -WhatIf output.

.EXAMPLE
    ./Invoke-AgentContainment.ps1 -AgentId helpdesk-copilot -WhatIf
    ./Invoke-AgentContainment.ps1 -AgentId helpdesk-copilot -RemoveFederatedCredentials -EvidencePath ./IR-2026-0412
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z][a-z0-9-]{2,62}$')]
    [string] $AgentId,
    [switch] $RemoveFederatedCredentials,
    [string] $EvidencePath = '.'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Connect-MgGraph -Scopes 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All' -NoWelcome

$displayName = "app-agent-$AgentId"
$sp = Get-MgServicePrincipal -Filter "displayName eq '$displayName'" | Select-Object -First 1
if (-not $sp) { throw "No service principal named $displayName" }
$app = Get-MgApplication -Filter "appId eq '$($sp.AppId)'" | Select-Object -First 1
$grants = @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All)
$federated = if ($app) { @(Get-MgApplicationFederatedIdentityCredential -ApplicationId $app.Id) } else { @() }

New-Item -ItemType Directory -Force -Path $EvidencePath | Out-Null
$evidence = [pscustomobject]@{
    CollectedAt          = (Get-Date).ToUniversalTime().ToString('o')
    ServicePrincipal     = $sp | Select-Object Id, AppId, DisplayName, AccountEnabled
    AppRoleAssignments   = $grants | Select-Object Id, AppRoleId, ResourceId, ResourceDisplayName, CreatedDateTime
    FederatedCredentials = $federated | Select-Object Id, Name, Issuer, Subject, Audiences
}
$evidenceFile = Join-Path $EvidencePath "containment-$AgentId-$((Get-Date).ToString('yyyyMMddHHmmss')).json"
$evidence | ConvertTo-Json -Depth 6 | Set-Content -Path $evidenceFile -Encoding utf8
Write-Host "before-state saved to $evidenceFile"

if ($PSCmdlet.ShouldProcess($displayName, 'Disable service principal')) {
    Update-MgServicePrincipal -ServicePrincipalId $sp.Id -AccountEnabled:$false
    Write-Host "disabled $displayName" -ForegroundColor Yellow
}

foreach ($grant in $grants) {
    if ($PSCmdlet.ShouldProcess("$displayName -> $($grant.ResourceDisplayName)", 'Remove app role assignment')) {
        Remove-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -AppRoleAssignmentId $grant.Id
        Write-Host "removed app role $($grant.AppRoleId) on $($grant.ResourceDisplayName)"
    }
}

if ($RemoveFederatedCredentials -and $app) {
    foreach ($credential in $federated) {
        if ($PSCmdlet.ShouldProcess("$displayName federated credential $($credential.Name)", 'Remove')) {
            Remove-MgApplicationFederatedIdentityCredential -ApplicationId $app.Id -FederatedIdentityCredentialId $credential.Id
            Write-Host "removed federated credential $($credential.Name)"
        }
    }
}

Write-Host 'Containment complete. Keep the agent suspended in the control plane until the investigation closes.' -ForegroundColor Green
