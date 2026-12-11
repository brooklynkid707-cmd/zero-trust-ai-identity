<#
.SYNOPSIS
    Lists privileged Entra roles held as standing (permanent, active) assignments
    versus PIM eligible or just-in-time activations.

.DESCRIPTION
    Anything in the "Standing" list other than the break-glass accounts should be
    converted to a PIM eligible assignment.

.EXAMPLE
    ./Get-StandingAdmins.ps1 -BreakGlassObjectId <id1>, <id2>
#>
[CmdletBinding()]
param(
    [string[]] $BreakGlassObjectId = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$privileged = @{
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
    '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
    'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
    '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'
}

Connect-MgGraph -Scopes 'RoleManagement.Read.Directory', 'Directory.Read.All' -NoWelcome

$definitions = @{}
Get-MgRoleManagementDirectoryRoleDefinition -All | ForEach-Object { $definitions[$_.Id] = $_ }

function Resolve-Principal([string] $Id) {
    try { (Get-MgDirectoryObjectById -Ids @($Id) | Select-Object -First 1).AdditionalProperties['displayName'] } catch { $Id }
}

$active = Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -All | ForEach-Object {
    $template = $definitions[$_.RoleDefinitionId].TemplateId
    if ($privileged.ContainsKey($template)) {
        [pscustomobject]@{
            Principal   = Resolve-Principal $_.PrincipalId
            PrincipalId = $_.PrincipalId
            Role        = $privileged[$template]
            Type        = if ($_.AssignmentType -eq 'Activated') { 'JIT (PIM)' } elseif ($_.EndDateTime) { 'Time-bound' } else { 'Standing' }
            Ends        = $_.EndDateTime
            BreakGlass  = $_.PrincipalId -in $BreakGlassObjectId
        }
    }
}

$eligible = Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance -All | ForEach-Object {
    $template = $definitions[$_.RoleDefinitionId].TemplateId
    if ($privileged.ContainsKey($template)) {
        [pscustomobject]@{ Principal = Resolve-Principal $_.PrincipalId; Role = $privileged[$template] }
    }
}

$standing = @($active | Where-Object { $_.Type -eq 'Standing' -and -not $_.BreakGlass })
Write-Host "Standing privileged assignments (excluding break-glass): $($standing.Count)" -ForegroundColor ($(if ($standing.Count) { 'Red' } else { 'Green' }))
$standing | Format-Table Principal, Role -AutoSize
Write-Host 'Active just-in-time / time-bound:'
$active | Where-Object { $_.Type -ne 'Standing' } | Format-Table Principal, Role, Type, Ends -AutoSize
Write-Host "PIM eligible: $(@($eligible).Count)"
$eligible | Sort-Object Role, Principal | Format-Table -AutoSize
