#Requires -Version 5.1
<#
    3.1.91 framework STANDING-PERMISSION-1 (owner 2026-11-26): the rule lives in the framework ONLY; a product's CLAUDE.md
    is a router (owner 2026-10-13 "claue.md is router only") and carries at most ONE pointer line ("Standing permission:
    framework STANDING-PERMISSION-1"), never the rule text. The self-check CONFORMANCE-SELF-CHECK-1 asks for: SI's
    CLAUDE.md has exactly that one pointer and none of the rule's own words. Each drift is proven on a copy in memory.
    SI's CLAUDE.md is internal and never published (the release archive and the Community copy both strip it): in a public
    copy there is nothing to check and the test says so; in the private repository a missing file is RED.
#>

BeforeDiscovery {
    $script:DiscRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:DiscRoot 'tests\pester\_SITestScope.ps1')
    $script:IsPublicCopy = (Get-SITestScope -SIRoot $script:DiscRoot) -eq 'PublicCopy'
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Claude = Join-Path $script:SIRoot 'CLAUDE.md'
    # PURE over CLAUDE.md's text: the problems against STANDING-PERMISSION-1 (empty = the router keeps the rule)
    function script:Test-SITestStandingPointer([string]$Text) {
        $p = New-Object System.Collections.Generic.List[string]
        $lines = @("$Text" -split "`r?`n")
        $ptr = @($lines | Where-Object { $_ -match 'Standing permission: framework STANDING-PERMISSION-1\b' })
        if ($ptr.Count -ne 1) { $p.Add(('{0} pointer line(s) "Standing permission: framework STANDING-PERMISSION-1" (exactly 1)' -f $ptr.Count)) }
        # the rule's OWN words (framework STANDING-PERMISSION-1): restating any of them in the router is the drift
        foreach ($w in @('inform, then do', 'no per-action yes', 'no second yes', 'second yes in a product window', 'approved rights list (RIGHTS-1)',
                         'Invardia informs the owner (one line), then the product does it', 'why do i have to confirm everything')) {
            if ($Text.IndexOf($w, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $p.Add(('the rule''s own text is restated: "{0}"' -f $w)) }
        }
        # any OTHER line naming the rule is a second pointer / a restatement
        $other = @($lines | Where-Object { $_ -match 'STANDING-PERMISSION-1' -and $_ -notmatch 'Standing permission: framework STANDING-PERMISSION-1\b' })
        if ($other.Count) { $p.Add(('{0} other line(s) name STANDING-PERMISSION-1' -f $other.Count)) }
        $p.ToArray()
    }
    # PURE over CLAUDE.md's text: the problems against FRAMEWORK-FIRST (empty = the router names Invardia's framework as THE
    # framework, read-only for SI, gaps to Invardia; the repo-root DOCS/REQUIREMENTS.md only as the legacy v2 design)
    function script:Test-SITestFrameworkFirst([string]$Text) {
        $p = New-Object System.Collections.Generic.List[string]
        $lines = @("$Text" -split "`r?`n")
        if (-not @($lines | Where-Object { $_ -match 'THE framework is `C:\\claude-sessions\\Invardia\\framework\\REQUIREMENTS\.md`' }).Count) {
            $p.Add('no line names C:\claude-sessions\Invardia\framework\REQUIREMENTS.md as THE framework') }
        if ($Text.IndexOf('read-only for SI', [StringComparison]::OrdinalIgnoreCase) -lt 0) { $p.Add('the framework is not said to be read-only for SI') }
        if (-not @($lines | Where-Object { $_ -match '(?i)gap goes to Invardia in ONE message' -and $_ -match '(?i)never to the owner' }).Count) {
            $p.Add('a gap is not routed to Invardia in one message, never to the owner') }
        if ($Text.IndexOf('SI never writes a cross-product rule itself', [StringComparison]::OrdinalIgnoreCase) -lt 0) { $p.Add('the router does not say SI never writes a cross-product rule itself') }
        # routing framework content to the repo-root doc, or the licence to change the framework, is the drift
        foreach ($l in $lines) {
            if ($l -cmatch 'FRAMEWORK CONTENT GOES TO|ALSO READ THE FRAMEWORK DESIGN|framework (content|findings?) (still )?(goes|go|belongs?|is written)[^.]{0,60}DOCS/REQUIREMENTS\.md|it goes in `DOCS/REQUIREMENTS\.md`') {
                $p.Add(('framework content is routed to DOCS/REQUIREMENTS.md: {0}' -f $l.Trim())) }
            if ($l -match '(?i)MAY change the framework') { $p.Add(('the licence to change the framework is back: {0}' -f $l.Trim())) }
            # the repo-root doc (upper-case DOCS/) is named only as the legacy v2 design
            if ($l -cmatch 'DOCS/REQUIREMENTS\.md' -and $l -notmatch '(?i)legacy') { $p.Add(('DOCS/REQUIREMENTS.md named without "legacy": {0}' -f $l.Trim())) }
        }
        $p.ToArray()
    }
}

Describe 'FRAMEWORK-FIRST: Invardia''s framework/REQUIREMENTS.md is THE framework in SI''s router' -Tag 'none' {
    It 'FRAMEWORK-FIRST: CLAUDE.md names Invardia''s framework/REQUIREMENTS.md as the framework and never routes framework content to DOCS/REQUIREMENTS.md' -Skip:$script:IsPublicCopy {
        Test-Path -LiteralPath $script:Claude -PathType Leaf | Should -BeTrue -Because 'the private repository carries SI''s CLAUDE.md'
        $text = [IO.File]::ReadAllText($script:Claude)
        @(Test-SITestFrameworkFirst $text) | Should -BeNullOrEmpty

        # MUTATIONS, in memory: the pointer gone, the old routing block back, the licence back, the root doc named as current,
        # the owner as the gap's address
        $ptr = @($text -split "`r?`n" | Where-Object { $_ -match 'THE framework is `C:\\claude-sessions\\Invardia\\framework\\REQUIREMENTS\.md`' })[0]
        (@(Test-SITestFrameworkFirst $text.Replace($ptr, '')) -join '; ') | Should -Match 'as THE framework'
        (@(Test-SITestFrameworkFirst ($text + "`n> ## FRAMEWORK CONTENT GOES TO ``DOCS/REQUIREMENTS.md`` (legacy) -- ALWAYS, even while working on SI")) -join '; ') | Should -Match 'routed to DOCS/REQUIREMENTS'
        (@(Test-SITestFrameworkFirst ($text + "`n> An SI session MAY change the framework -- docs AND code -- and should. Do the work.")) -join '; ') | Should -Match 'licence'
        (@(Test-SITestFrameworkFirst ($text + "`n> see ``DOCS/REQUIREMENTS.md`` section 4.4")) -join '; ') | Should -Match 'without "legacy"'
        (@(Test-SITestFrameworkFirst $text.Replace('never to the owner', 'or to the owner')) -join '; ') | Should -Match 'never to the owner'
    }
}

Describe 'STANDING-PERMISSION-1: SI''s CLAUDE.md is a router with ONE pointer, never the rule text' {
    It 'CLAUDE.md carries exactly one STANDING-PERMISSION-1 pointer and none of the rule''s text' -Skip:$script:IsPublicCopy {
        Test-Path -LiteralPath $script:Claude -PathType Leaf | Should -BeTrue -Because 'the private repository carries SI''s CLAUDE.md'
        $text = [IO.File]::ReadAllText($script:Claude)
        @(Test-SITestStandingPointer $text) | Should -BeNullOrEmpty

        # MUTATIONS, in memory: the pointer removed, the pointer twice, the rule's text appended, a second line naming the rule
        $ptrLine = @($text -split "`r?`n" | Where-Object { $_ -match 'Standing permission: framework STANDING-PERMISSION-1\b' })[0]
        (@(Test-SITestStandingPointer $text.Replace($ptrLine, '')) -join '; ') | Should -Match '0 pointer line'
        (@(Test-SITestStandingPointer ($text + "`n" + $ptrLine)) -join '; ') | Should -Match '2 pointer line'
        (@(Test-SITestStandingPointer ($text + "`nRights on the list: inform, then do - no per-action yes in the product's window.")) -join '; ') | Should -Match 'restated'
        (@(Test-SITestStandingPointer ($text + "`nSee STANDING-PERMISSION-1 for when to ask.")) -join '; ') | Should -Match 'other line'
    }
}
