<#
.SYNOPSIS
    Exports every Conditional Access policy as JSON (Microsoft Graph shape).

.DESCRIPTION
    The output folder can be diffed in source control, and a combined snapshot can be
    loaded by the control plane's posture engine (FIXTURE_PATH) for offline review.

.EXAMPLE
    ./Export-ConditionalAccess.ps1 -OutDirectory ./ca-export
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $OutDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Connect-MgGraph -Scopes 'Policy.Read.All' -NoWelcome
New-Item -ItemType Directory -Force -Path $OutDirectory | Out-Null

$policies = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/identity/conditionalAccess/policies' -OutputType PSObject
foreach ($policy in $policies.value) {
    $safeName = ($policy.displayName -replace '[^A-Za-z0-9 _-]', '').Trim() -replace '\s+', '-'
    $path = Join-Path $OutDirectory "$safeName.json"
    $policy | ConvertTo-Json -Depth 20 | Set-Content -Path $path -Encoding utf8
    Write-Host "exported $($policy.state.PadRight(34)) $($policy.displayName)"
}
$policies.value | ConvertTo-Json -Depth 20 | Set-Content -Path (Join-Path $OutDirectory '_all-policies.json') -Encoding utf8
