<#
.SYNOPSIS
    Creates authentication context c1 and policy CA008, which demands
    phishing-resistant MFA, re-authenticated every time, for privileged actions.

.DESCRIPTION
    Apps opt into step-up by returning a claims challenge for acrs=c1 (the Identity
    Control Plane does this for approvals and agent suspension), and PIM uses the
    same context for role activation (Set-PimRoleSettings.ps1).

    Kept in PowerShell rather than Terraform so the context definition and the
    policy that enforces it are created together and stay in step.

.EXAMPLE
    ./New-StepUpAuthContext.ps1 -BreakGlassObjectId <id1>, <id2> -State enabledForReportingButNotEnforced
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string[]] $BreakGlassObjectId,
    [ValidateSet('enabled', 'disabled', 'enabledForReportingButNotEnforced')]
    [string] $State = 'enabledForReportingButNotEnforced',
    [string] $ContextId = 'c1'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Connect-MgGraph -Scopes 'Policy.ReadWrite.ConditionalAccess', 'Policy.Read.All' -NoWelcome

$context = @{
    displayName = 'Privileged action'
    description = 'Approving AI agent actions, suspending agents, activating PIM roles.'
    isAvailable = $true
}
if ($PSCmdlet.ShouldProcess("authentication context $ContextId", 'Create or update')) {
    Invoke-MgGraphRequest -Method PATCH `
        -Uri "v1.0/identity/conditionalAccess/authenticationContextClassReferences/$ContextId" `
        -Body ($context | ConvertTo-Json) -ContentType 'application/json'
}

$displayName = "CA008 - Step-up for privileged actions (auth context $ContextId)"
$policy = @{
    displayName   = $displayName
    state         = $State
    conditions    = @{
        clientAppTypes = @('all')
        applications   = @{ includeAuthenticationContextClassReferences = @($ContextId) }
        users          = @{ includeUsers = @('All'); excludeUsers = $BreakGlassObjectId }
    }
    grantControls = @{
        operator               = 'OR'
        authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } # Phishing-resistant MFA
    }
    sessionControls = @{
        signInFrequency = @{ isEnabled = $true; frequencyInterval = 'everyTime'; authenticationType = 'primaryAndSecondaryAuthentication' }
    }
}

$existing = (Invoke-MgGraphRequest -Method GET -Uri 'v1.0/identity/conditionalAccess/policies' -OutputType PSObject).value |
    Where-Object { $_.displayName -eq $displayName } | Select-Object -First 1
$body = $policy | ConvertTo-Json -Depth 10

if ($existing) {
    if ($PSCmdlet.ShouldProcess($displayName, "Update (state: $State)")) {
        Invoke-MgGraphRequest -Method PATCH -Uri "v1.0/identity/conditionalAccess/policies/$($existing.id)" -Body $body -ContentType 'application/json'
        Write-Host "updated $displayName"
    }
}
elseif ($PSCmdlet.ShouldProcess($displayName, "Create (state: $State)")) {
    Invoke-MgGraphRequest -Method POST -Uri 'v1.0/identity/conditionalAccess/policies' -Body $body -ContentType 'application/json' | Out-Null
    Write-Host "created $displayName"
}
