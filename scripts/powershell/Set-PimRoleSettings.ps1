<#
.SYNOPSIS
    Applies just-in-time activation rules to privileged Entra roles in PIM.

.DESCRIPTION
    For each role:
      * activation lasts at most -MaxActivationHours (default 4)
      * activation requires a justification and Conditional Access authentication
        context c1 (phishing-resistant MFA, policy CA008)
      * Tier 0 roles (Global Admin, Privileged Role Admin, Privileged Authentication Admin)
        also require approval from -ApproverGroupId

    Runs in -WhatIf mode first so the change set can be reviewed.

.EXAMPLE
    ./Set-PimRoleSettings.ps1 -ApproverGroupId <group-id> -WhatIf
    ./Set-PimRoleSettings.ps1 -ApproverGroupId <group-id>
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [string] $ApproverGroupId,
    [ValidateRange(1, 8)]
    [int] $MaxActivationHours = 4,
    [string] $AuthenticationContext = 'c1'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$tier0 = @{
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'
}
$tier1 = @{
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
    '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
    'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
    '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
}

Connect-MgGraph -Scopes 'RoleManagementPolicy.ReadWrite.Directory' -NoWelcome

function Update-Rule([string] $PolicyId, [hashtable] $Rule) {
    Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $PolicyId `
        -UnifiedRoleManagementPolicyRuleId $Rule.id -BodyParameter $Rule
}

$endUserActivation = @{ caller = 'EndUser'; operations = @('All'); level = 'Assignment' }

foreach ($entry in (@($tier0.GetEnumerator()) + @($tier1.GetEnumerator()))) {
    $roleId = $entry.Key
    $isTier0 = $tier0.ContainsKey($roleId)
    $assignment = Get-MgPolicyRoleManagementPolicyAssignment `
        -Filter "scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$roleId'" |
        Select-Object -First 1
    if (-not $assignment) { Write-Warning "No PIM policy found for $($entry.Value)"; continue }
    $policyId = $assignment.PolicyId

    $rules = @(
        @{
            '@odata.type'        = '#microsoft.graph.unifiedRoleManagementPolicyExpirationRule'
            id                   = 'Expiration_EndUser_Assignment'
            isExpirationRequired = $true
            maximumDuration      = "PT$($MaxActivationHours)H"
            target               = $endUserActivation
        },
        @{
            '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyEnablementRule'
            id            = 'Enablement_EndUser_Assignment'
            enabledRules  = @('Justification')
            target        = $endUserActivation
        },
        @{
            '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule'
            id            = 'AuthenticationContext_EndUser_Assignment'
            isEnabled     = $true
            claimValue    = $AuthenticationContext
            target        = $endUserActivation
        },
        @{
            '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyApprovalRule'
            id            = 'Approval_EndUser_Assignment'
            target        = $endUserActivation
            setting       = @{
                isApprovalRequired               = $isTier0
                isApprovalRequiredForExtension   = $false
                isRequestorJustificationRequired = $true
                approvalMode                     = 'SingleStage'
                approvalStages                   = @(
                    @{
                        approvalStageTimeOutInDays      = 1
                        isApproverJustificationRequired = $true
                        escalationTimeInMinutes         = 0
                        isEscalationEnabled             = $false
                        primaryApprovers                = @(
                            @{ '@odata.type' = '#microsoft.graph.groupMembers'; groupId = $ApproverGroupId }
                        )
                    }
                )
            }
        }
    )

    $summary = "max ${MaxActivationHours}h, justification, auth context $AuthenticationContext" +
        $(if ($isTier0) { ', approval required' } else { '' })
    if ($PSCmdlet.ShouldProcess($entry.Value, "Set PIM activation rules ($summary)")) {
        foreach ($rule in $rules) { Update-Rule -PolicyId $policyId -Rule $rule }
        Write-Host "updated $($entry.Value): $summary" -ForegroundColor Green
    }
}
