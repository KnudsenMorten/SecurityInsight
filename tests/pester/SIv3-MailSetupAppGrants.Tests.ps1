#Requires -Version 5.1
<#
    Set-SIMail.ps1 -ActivateExchangeAdmin: THE SCRIPT GRANTS AN APP NOTHING BUT THE TIME-BOUND PIM ACTIVATION (REQUIREMENTS #1605).

    Proven live 2026-12-05/06 with the Invardia Support app: an app needs Exchange.ManageAsApp, and right after a role is
    granted or activated Exchange answers "You must be assigned a delegating role assignment" for a while. Review round 1:
    the product script must not grow its own rights model -- the app's Exchange rights come from Invardia's own step
    (New-InvardiaSupportApp -ExchangeMailbox: Exchange.ManageAsApp + the role group 'Invardia Support Mail Setup', time-boxed).
    What this file keeps true:
      * the Exchange token is minted FRESH after the activation and must carry Exchange.ManageAsApp -- else ONE plain line
        names Invardia's -ExchangeMailbox step and the run stops;
      * "must be assigned a delegating role assignment" is a bounded wait that says what it waits for and why (about 40-60
        minutes), never a grant: its own outcome 'notready', never 'denied';
      * nothing in the script grants an app role, makes a delegating assignment, registers the signed-in app in Exchange or
        removes / reads role assignments by a delegating filter;
      * the out-of-scope check with no other mailbox in the tenant is said as that, not a failure;
      * the help says exactly what the script changes for an app.
    Offline.
#>

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:File = Join-Path $script:Root 'setup\Set-SIMail.ps1'
    . $script:File -LoadFunctionsOnly
    $script:Raw = [IO.File]::ReadAllText($script:File)
    $raw = [regex]::Replace($script:Raw, '(?s)<#.*?#>', '')
    $script:NC = (($raw -split "`r?`n") | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    $script:Delegating400 = 'POST https://outlook.office365.com/adminapi/beta/t/InvokeCommand failed. HTTP Status: 400 (BadRequest) Response: {"error":{"message":"|Microsoft.Exchange.Management.Tasks.ManagementRoleAssignmentException|You must be assigned a delegating role assignment to the management role \"Application Mail.Send\" or its parent role in order to create a role assignment."}}'
}

Describe 'the app''s Exchange rights come from Invardia''s step, never from this script' -Tag 'none' {
    It 'Test-SIMailTokenHasAppRole reads the roles claim' {
        Test-SIMailTokenHasAppRole -Claims ([pscustomobject]@{ roles = @('Exchange.ManageAsApp') }) | Should -BeTrue
        Test-SIMailTokenHasAppRole -Claims ([pscustomobject]@{ roles = @('full_access_as_app') }) | Should -BeFalse
        Test-SIMailTokenHasAppRole -Claims ([pscustomobject]@{ wids = @('29232cdf-9323-42fd-ade2-1d097af3e4de') }) | Should -BeFalse
        Test-SIMailTokenHasAppRole -Claims $null | Should -BeFalse
    }
    It 'no Exchange.ManageAsApp: ONE plain line naming Invardia''s -ExchangeMailbox step, saying the script grants nothing' {
        $t = Get-SIMailAppLacksExchangeText
        $t | Should -Match 'no Exchange\.ManageAsApp'
        $t | Should -Match '-ExchangeMailbox'
        $t | Should -Match 'Invardia Support Mail Setup'
        $t | Should -Match 'grants the app no Exchange right itself'
        ($t -split "`n").Count | Should -Be 1
    }
    It 'wiring: after the activation the Exchange token is minted FRESH, and a missing role stops the run with that line' {
        $i = $script:NC.IndexOf('if ($ActivateExchangeAdmin -and $isApp -and $Apply) {')
        $i | Should -BeGreaterThan 0
        $block = $script:NC.Substring($i, $script:NC.IndexOf("Step '[0] Exchange Online plan'") - $i)
        $block | Should -Match "Get-SIMailToken -Resource 'https://outlook\.office365\.com' -ForceRefresh"
        $block | Should -Match 'if \(-not \$hasRole\) \{[^\n]*Stop-SIMail \(Get-SIMailAppLacksExchangeText\)'
        $block.IndexOf('roleAssignmentScheduleRequests') | Should -BeLessThan $block.IndexOf('-ForceRefresh') -Because 'the token is minted AFTER the activation'
        $script:NC.IndexOf("Get-SIMailToken -Resource 'https://outlook.office365.com'") | Should -BeGreaterThan $i -Because 'no Exchange token before the activation'
    }
    It 'no new rights model: no app role granted, no delegating assignment, no registration of the signed-in app, nothing removed' {
        $script:NC | Should -Not -Match '/appRoleAssignments''? -f \$me\.id\) -Token \$script:GraphToken -Body'
        $script:NC | Should -Not -Match "-Method POST -Uri \('https://graph\.microsoft\.com/v1\.0/servicePrincipals/\{0\}/appRoleAssignments'"
        $script:NC | Should -Not -Match 'Delegating = \$true'
        $script:NC | Should -Not -Match 'selfAppId|SetupDelegating|SIMailTempGrants|Remove-SIMailTempGrants'
        $script:NC | Should -Not -Match "'Remove-ManagementRoleAssignment'|'Remove-ServicePrincipal'"
        $script:NC | Should -Not -Match "Get-ManagementRoleAssignment'[^\n]*Delegating"
        $script:NC | Should -Not -Match 'Where-Object[^\n]*Delegating'
    }
}

Describe '"must be assigned a delegating role assignment": a bounded wait, said plainly, never a grant' {
    It 'is recognised (both wordings), and nothing else is' {
        Test-SIMailExoNotReady -Text $script:Delegating400 | Should -BeTrue
        Test-SIMailExoNotReady -Text "You don't have access to create, change, or remove the ""SecurityInsight-MailSend-aaaaaaaa"" management role assignment." | Should -BeTrue
        Test-SIMailExoNotReady -Text '403 Forbidden' | Should -BeFalse
        Test-SIMailExoNotReady -Text "The operation couldn't be performed because object 'x' couldn't be found" | Should -BeFalse
        Test-SIMailExoNotReady -Text '' | Should -BeFalse
    }
    It 'its create outcome is notready -- never denied, never a failure' {
        Resolve-SIMailExoCreateOutcome -Cmdlet 'New-ManagementRoleAssignment' -ErrorText $script:Delegating400 | Should -Be 'notready'
        Resolve-SIMailExoCreateOutcome -Cmdlet 'New-ManagementRoleAssignment' -ErrorText '403 Forbidden AccessDenied' | Should -Be 'denied'
        Resolve-SIMailExoCreateOutcome -Cmdlet 'New-ManagementRoleAssignment' -ErrorText 'already exists' | Should -Be 'exists'
    }
    It 'the wait says what it waits for and why; past the bound ONE sentence, nothing granted' {
        $w = Get-SIMailExoNotReadyWait -Attempt 2 -ElapsedSeconds 600 -BoundSeconds 4500 -What 'Application Mail.Send for id-si'
        $w.Wait | Should -BeTrue
        $w.SleepSeconds | Should -Be 150
        $w.Message | Should -Match 'waiting for Exchange \(Application Mail\.Send for id-si, attempt 2, 10 min waited, up to 65 min more\)'
        $w.Message | Should -Match 'no delegating role assignment yet'
        $w.Message | Should -Match '40-60 minutes'
        $s = Get-SIMailExoNotReadyWait -Attempt 31 -ElapsedSeconds 4500 -BoundSeconds 4500
        $s.Wait | Should -BeFalse
        $s.Message | Should -Match 'after 75 minute\(s\)'
        $s.Message | Should -Match 'nothing was granted'
        $s.Message | Should -Match "If it stays: this account needs Exchange Administrator .{0,160}'Role Management'"
        (Get-SIMailExoNotReadyWait -ElapsedSeconds 4500 -BoundSeconds 4500 -IsApp $true).Message | Should -Match 'If it stays: this app needs its Exchange mail setup rights from .*-ExchangeMailbox'
        (Get-SIMailExoNotReadyWait -ElapsedSeconds 4400 -BoundSeconds 4500).SleepSeconds | Should -Be 100
    }
    It 'round 2: a wait ONLY when this run activated a role; otherwise stop at once and name what is missing' {
        $w = Get-SIMailExoNotReadyDecision -ActivatedThisRun $true -IsApp $true -What 'x'
        $w.Wait | Should -BeTrue; $w.StopLine | Should -BeNullOrEmpty
        $a = Get-SIMailExoNotReadyDecision -ActivatedThisRun $false -IsApp $true -What 'Application Mail.Send for id-si'
        $a.Wait | Should -BeFalse
        $a.StopLine | Should -Match '^Application Mail\.Send for id-si: .*no role was activated in this run, so waiting would not help'
        $a.StopLine | Should -Match 'this app needs its Exchange mail setup rights from .*-ExchangeMailbox'
        $p = Get-SIMailExoNotReadyDecision -ActivatedThisRun $false -IsApp $false -What 'x'
        $p.Wait | Should -BeFalse
        $p.StopLine | Should -Match "Exchange Administrator .*'Role Management'"
        $p.StopLine | Should -Not -Match 'ExchangeMailbox'
    }
    It 'round 2 wiring: the decision comes first in the notready branch, the flag is set only after a successful activation' {
        $script:NC | Should -Match "(?s)'notready' \{\s*\`$nd = Get-SIMailExoNotReadyDecision -ActivatedThisRun \(\[bool\]\`$script:SIMailActivatedThisRun\) -IsApp \(\[bool\]\`$isApp\) -What \`$p\.What\s*if \(-not \`$nd\.Wait\) \{[^\n]*Stop-SIMail \`$nd\.StopLine \}"
        $script:NC | Should -Match "(?s)Add-Step 'exchange-admin' 'activated' \('PT\{0\}H' -f \`$ExchangeAdminHours\)\s*\`$script:SIMailActivatedThisRun = \`$true"
        @([regex]::Matches($script:NC, '\$script:SIMailActivatedThisRun = \$true')).Count | Should -Be 1
        $script:NC | Should -Match '\$script:SIMailActivatedThisRun = \$false'
    }
    It 'the bound: the guided install''s short wait stays short (never holds an install); otherwise at least 75 minutes' {
        Get-SIMailExoNotReadyBound -TimeoutSeconds 0 | Should -Be 0
        Get-SIMailExoNotReadyBound -TimeoutSeconds 60 | Should -Be 60
        Get-SIMailExoNotReadyBound -TimeoutSeconds 900 | Should -Be 4500
        Get-SIMailExoNotReadyBound -TimeoutSeconds 6000 | Should -Be 6000
    }
    It 'wiring: the apply loop waits on notready with that decision, then stops with its sentence' {
        $script:NC | Should -Match "(?s)'notready' \{.{0,900}Get-SIMailExoNotReadyWait -Attempt \`$nrTry -ElapsedSeconds .{0,120}-BoundSeconds \(Get-SIMailExoNotReadyBound -TimeoutSeconds \`$TimeoutSeconds\).{0,200}if \(-not \`$w\.Wait\) \{[^\n]*Stop-SIMail \`$w\.Message \}.{0,40}Note \`$w\.Message 'Yellow'; Start-Sleep -Seconds \`$w\.SleepSeconds"
    }
}

Describe 'the out-of-scope check needs another mailbox' {
    It 'no other mailbox in the tenant: said as that -- not a failure when the shared mailbox is in scope' {
        $v = Get-SIMailVerifyVerdict -Name 'id-si' -Address 'si@contoso.example' -InScope $true -OutOfScope $null -ProbeMailbox ''
        $v.Good | Should -BeTrue
        $v.State | Should -Be 'in-scope-only'
        $v.Text | Should -Match 'no other mailbox in this tenant to test against'
        $v.Text | Should -Not -Match 'NOT RESTRICTED|not tested'
    }
    It 'not in scope for its own mailbox is still a failure' {
        (Get-SIMailVerifyVerdict -Name 'id-si' -Address 'si@contoso.example' -InScope $false -OutOfScope $null -ProbeMailbox '').Good | Should -BeFalse
    }
    It 'a probe mailbox: restricted = verified; in scope = NOT RESTRICTED; not tested = not verified' {
        (Get-SIMailVerifyVerdict -Name 'x' -Address 'si@c.example' -InScope $true -OutOfScope $false -ProbeMailbox 'u@c.example').State | Should -Be 'verified'
        $o = Get-SIMailVerifyVerdict -Name 'x' -Address 'si@c.example' -InScope $true -OutOfScope $true -ProbeMailbox 'u@c.example'
        $o.Good | Should -BeFalse; $o.Text | Should -Match 'NOT RESTRICTED'
        $n = Get-SIMailVerifyVerdict -Name 'x' -Address 'si@c.example' -InScope $true -OutOfScope $null -ProbeMailbox 'u@c.example'
        $n.Good | Should -BeFalse; $n.Text | Should -Match 'not tested'
    }
}

Describe 'the help says exactly what the script changes for an app' {
    It '.DESCRIPTION and the -ActivateExchangeAdmin comment: the PIM activation only, the rights from -ExchangeMailbox' {
        $script:Raw | Should -Match 'changes NOTHING else for the app -- it grants it no app role and makes it no role assignment'
        $script:Raw | Should -Match "come from Invardia's Support app setup step -ExchangeMailbox"
        $script:Raw | Should -Match "-- the ONLY change made for the app; its Exchange rights come from Invardia's -ExchangeMailbox step"
    }
}
