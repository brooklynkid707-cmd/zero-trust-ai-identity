<#
.SYNOPSIS
    Reports MFA and phishing-resistant method coverage for enabled member accounts.

.DESCRIPTION
    Reads the Authentication Methods registration report from Microsoft Graph and
    summarises who can still sign in with a password alone. Break-glass accounts
    are listed separately and excluded from the percentages.

.EXAMPLE
    ./Get-MfaCoverage.ps1 -BreakGlassUpn bg-admin-01@contoso.com, bg-admin-02@contoso.com -OutCsv mfa.csv
#>
[CmdletBinding()]
param(
    [string[]] $BreakGlassUpn = @(),
    [string] $OutCsv
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$phishingResistant = @('fido2', 'windowsHelloForBusiness', 'passKeyDeviceBound', 'x509Certificate')

Connect-MgGraph -Scopes 'AuditLog.Read.All', 'UserAuthenticationMethod.Read.All' -NoWelcome

$rows = Get-MgReportAuthenticationMethodUserRegistrationDetail -All |
    Where-Object { $_.UserType -eq 'member' } |
    ForEach-Object {
        [pscustomobject]@{
            UserPrincipalName = $_.UserPrincipalName
            IsAdmin           = $_.IsAdmin
            MfaRegistered     = $_.IsMfaRegistered
            PhishingResistant = [bool]($_.MethodsRegistered | Where-Object { $_ -in $phishingResistant })
            Methods           = ($_.MethodsRegistered -join ';')
            BreakGlass        = $_.UserPrincipalName -in $BreakGlassUpn
        }
    }

$scope = @($rows | Where-Object { -not $_.BreakGlass })
$total = [math]::Max($scope.Count, 1)
$summary = [pscustomobject]@{
    Users                    = $scope.Count
    MfaRegisteredPct         = [math]::Round(100 * @($scope | Where-Object MfaRegistered).Count / $total, 1)
    PhishingResistantPct     = [math]::Round(100 * @($scope | Where-Object PhishingResistant).Count / $total, 1)
    AdminsWithoutPhishResist = @($scope | Where-Object { $_.IsAdmin -and -not $_.PhishingResistant }).Count
}

$summary | Format-List
Write-Host 'Users with no MFA method:' -ForegroundColor Yellow
$scope | Where-Object { -not $_.MfaRegistered } | Select-Object UserPrincipalName, IsAdmin | Format-Table -AutoSize

if ($OutCsv) {
    $rows | Export-Csv -Path $OutCsv -NoTypeInformation
    Write-Host "Full report written to $OutCsv"
}
