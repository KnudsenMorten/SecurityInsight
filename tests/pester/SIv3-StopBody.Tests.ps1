#Requires -Version 5.1
<#
    A CONTAINER APPS STOP SENDS A JSON BODY (Invardia fleet check 2026-12-05, proven live at EPS and PIM; framework
    ACA-STUCK-RUN-1): POST .../executions/<name>/stop WITHOUT a body is answered HTTP 415 and stops NOTHING. SI's hung-step
    stop (container/updater/_shared/SI-UpdaterHungStep.ps1) sent none, so it never stopped a hung step.
      * THE GUARD: every stop call in SI's shipped code (engine, container, setup) passes a body (-Body, or a positional @{}
        on an & $Arm call) -- the same rule as ScheduleIT's tests/ScheduleIT.Parse.Tests.ps1: the STOP PATH alone marks the
        call (over line breaks, through a variable, through the path builder), never the word POST on the same line;
      * the hung-step stop, against a fake ARM that answers 415 to a body-less POST .../stop;
      * Invoke-SIUpdaterArm sends an empty hashtable as '{}' with Content-Type application/json.
    OFFLINE. PS 5.1 + pwsh 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    # THE FAKE ARM: a POST to .../stop without a body is refused exactly as Container Apps refuses it
    $script:Calls = New-Object System.Collections.Generic.List[object]
    function script:Invoke-FakeStopArm([string]$Method, [string]$Path, $Body) {
        $script:Calls.Add([pscustomobject]@{ Method = $Method; Path = $Path; Body = $Body })
        if ($Method -eq 'POST' -and $Path -match '/stop(\?|/|$)' -and $null -eq $Body) { throw 'Azure answered HTTP 415 (Unsupported Media Type) to POST: the request has no JSON body -- nothing was stopped' }
        $null
    }
}

Describe 'THE GUARD: every Container Apps stop call passes a JSON body' -Tag 'none' {
    BeforeAll {
        # THE GUARD (as ScheduleIT's: the STOP PATH alone marks a call, whatever the method word, the line breaks or a variable
        # in between). A stop path = a string holding executions/<x>/stop or /stop/{n}, or a call of the path builder
        # Get-SIExecutionStopPath (its own body, the builder, is no call). Its call = the nearest command around it; a path
        # put in a variable = every command in the file that uses that variable. A call passes a body when it names -Body (not
        # $null) or, for an & / . call (& $Arm 'POST' <path> <body>), carries a third positional argument that is not $null.
        function script:Get-StopCallFindings {
            param([Parameter(Mandatory)][System.Management.Automation.Language.Ast]$Ast)
            $stopRe = '(?i)executions/[^/\s]*/stop(\b|$)|/stop/(\{\d+\}|\$)'
            $isPath = { param($n)
                if ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { return ([string]$n.Value -match $stopRe) }
                # a path put together with '+' ('/executions/' + $n + '/stop'): the outermost '+' read as one text
                if ($n -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Operator -eq 'Plus' -and
                    -not ($n.Parent -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Parent.Operator -eq 'Plus')) {
                    $glued = ($n.Extent.Text -replace '[''"\s+()]', '')
                    return ($glued -match $stopRe)
                }
                ($n -is [System.Management.Automation.Language.CommandAst]) -and ($n.GetCommandName() -eq 'Get-SIExecutionStopPath')
            }
            $inBuilder = { param($n) for ($p = $n.Parent; $p; $p = $p.Parent) { if ($p -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $p.Name -eq 'Get-SIExecutionStopPath') { return $true } }; $false }
            $hasBody = { param([System.Management.Automation.Language.CommandAst]$c)
                $el = @($c.CommandElements)
                for ($i = 0; $i -lt $el.Count; $i++) {
                    if ($el[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $el[$i].ParameterName -eq 'Body') {
                        $arg = if ($el[$i].Argument) { $el[$i].Argument } elseif ($i + 1 -lt $el.Count) { $el[$i + 1] } else { $null }
                        return ($null -ne $arg -and $arg.Extent.Text -ne '$null')
                    }
                }
                if ($c.InvocationOperator -in 'Ampersand', 'Dot') {
                    $pos = @($el | Select-Object -Skip 1 | Where-Object { $_ -isnot [System.Management.Automation.Language.CommandParameterAst] })
                    # (& $Arm 'POST' <path> <body>, or & $Arm 'POST' <path> <api-version> <body>: the LAST one is the body)
                    return ($pos.Count -ge 3 -and $pos[-1].Extent.Text -ne '$null' -and $pos[-1].Extent.Text -notmatch '(?i)api$|^[''"]20\d\d-')
                }
                $false
            }
            $calls = [System.Collections.Generic.List[object]]::new(); $bad = [System.Collections.Generic.List[string]]::new()
            foreach ($h in @($Ast.FindAll({ param($n) & $isPath $n }, $true))) {
                if (& $inBuilder $h) { continue }
                $cmds = @()
                for ($p = $h.Parent; $p; $p = $p.Parent) {
                    if ($p -is [System.Management.Automation.Language.CommandAst]) { $cmds = @($p); break }
                    if ($p -is [System.Management.Automation.Language.AssignmentStatementAst] -and $p.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
                        # the commands of the same script block that use the variable (the innermost one each)
                        $v = $p.Left.VariablePath.UserPath
                        $scope = $p; while ($scope -and $scope -isnot [System.Management.Automation.Language.ScriptBlockAst]) { $scope = $scope.Parent }
                        if (-not $scope) { $scope = $Ast }
                        $usesV = { param($x) @($x.FindAll({ param($q) $q -is [System.Management.Automation.Language.VariableExpressionAst] -and $q.VariablePath.UserPath -eq $v }, $true)).Count -gt 0 }
                        $cmds = @($scope.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and (& $usesV $n) }, $true) |
                                  Where-Object { $outer = $_; -not @($outer.FindAll({ param($m) $m -is [System.Management.Automation.Language.CommandAst] -and -not [object]::ReferenceEquals($m, $outer) -and (& $usesV $m) }, $true)).Count })
                        if (-not $cmds.Count) { $bad.Add(('{0}: a stop path in ${1} that no call is seen to use' -f $h.Extent.StartLineNumber, $v)) }
                        break
                    }
                }
                foreach ($c in $cmds) {
                    if ($calls | Where-Object { $_.Extent.StartOffset -eq $c.Extent.StartOffset }) { continue }
                    $calls.Add($c)
                    if (-not (& $hasBody $c)) { $bad.Add(('{0}: {1}' -f $c.Extent.StartLineNumber, (($c.Extent.Text -split "`r?`n")[0]).Trim())) }
                }
            }
            @{ Calls = $calls.ToArray(); Bad = $bad.ToArray() }
        }
    }
    It 'every stop call in the WHOLE SecurityInsight tree passes -Body or a positional body (the stop path alone marks the call)' {
        # every shipped and vendor script (review round 2: not only engine / container / setup); the tests' own fakes and
        # controls are not product code
        $files = @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -Include '*.ps1', '*.psm1' -File | Where-Object { $_.FullName -notmatch '[\\/](tests|\.git|node_modules|bin|obj)[\\/]' })
        $files.Count | Should -BeGreaterThan 100 -Because 'the whole tree is scanned'
        $n = 0; $bad = [System.Collections.Generic.List[string]]::new()
        foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $r = Get-StopCallFindings -Ast $ast
            $n += @($r.Calls).Count
            foreach ($b in @($r.Bad)) { $bad.Add(('{0}:{1}' -f $f.FullName.Substring($script:SIRoot.Length + 1), $b)) }
        }
        @($bad) | Should -BeNullOrEmpty -Because 'a body-less stop is answered 415 and stops nothing'
        $rp = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'engine\support-grant\SI-SupportRepairAction.ps1'), [ref]$null, [ref]$null)
        @((Get-StopCallFindings -Ast $rp).Calls).Count | Should -Be 1 -Because 'the stop of a signed repair is one of the calls this guard sees'
        $n | Should -BeGreaterOrEqual 8 -Because 'the guard must see the known stop calls (hung step, updater liveness, container liveness, flow liveness, force, flow workers, the pipeline holder, the flow seam)'
    }
    It 'CONTROLS: the old one-line hung-step stop, a stop split over lines, a stop path in a variable, a builder call and a path put together with + -- each without a body -- are refused; with a body they pass' {
        $refused = @(
            "`$null = Invoke-SIUpdaterHungStepCheck -Stop { param(`$k, `$x) Invoke-SIUpdaterArm -Method POST -Path ('{0}/caj-si-{1}/executions/{2}/stop' -f `$hgJobs, `$k, `$x) -ApiVersion '2024-03-01' }"
            "Invoke-SIUpdaterArm -Method POST ``" + "`n" + "    -Path ('{0}/executions/{1}/stop' -f `$a, `$b) ``" + "`n" + "    -ApiVersion '2024-03-01'"
            "`$p = '{0}/executions/{1}/stop' -f `$a, `$b" + "`n" + "`$m = 'POST'" + "`n" + "`$null = Invoke-SIArm -Method `$m -Path `$p"
            "`$null = & `$Arm 'POST' (Get-SIExecutionStopPath -Base `$b -Job `$j -Execution `$n)"
            "`$null = & `$Arm 'POST' ('{0}/{1}/stop/{2}' -f `$b, `$j, `$n) `$null"
            "`$null = & `$Arm 'POST' ('{0}/{1}/executions/{2}/stop' -f `$b, `$j, `$n) `$c.JobsApi `$null"
            "`$null = & `$Arm 'POST' ('{0}/{1}/executions/{2}/stop' -f `$b, `$j, `$n) `$c.JobsApi"
            "`$null = & `$Arm -Method 'POST' -Path ('{0}/{1}/executions/{2}/stop' -f `$b, `$j, `$n) -ApiVersion `$c.JobsApi"
            "Invoke-SIUpdaterArm -Method POST -Path ('{0}/executions/{1}/stop' -f `$a, `$b) -Body `$null"
            "`$null = Invoke-SIArm -Method POST -Path (`$jobs + '/executions/' + `$n + '/stop')"
            "`$p = `$base + '/executions/' + `$x + '/stop?api-version=2024-03-01'" + "`n" + "`$null = & `$Arm 'POST' `$p"
        )
        foreach ($s in $refused) { @((Get-StopCallFindings -Ast ([System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$null))).Bad).Count | Should -Be 1 -Because $s }
        $passed = @(
            "Invoke-SIUpdaterArm -Method POST ``" + "`n" + "    -Path ('{0}/executions/{1}/stop' -f `$a, `$b) ``" + "`n" + "    -Body @{}"
            "`$p = '{0}/executions/{1}/stop' -f `$a, `$b" + "`n" + "`$null = Invoke-SIArm -Method POST -Path `$p -Body @{}"
            "`$null = & `$Arm 'POST' (Get-SIExecutionStopPath -Base `$b -Job `$j -Execution `$n) @{}"
            "`$null = & `$Arm -Method 'POST' -Path ('{0}/{1}/executions/{2}/stop' -f `$b, `$j, `$n) -ApiVersion `$c.JobsApi -Body @{}"
            "function Get-SIExecutionStopPath { param(`$Base, `$Job, `$Execution) ('{0}/{1}/executions/{2}/stop' -f `$Base, `$Job, `$Execution) }"
            "`$null = Invoke-SIArm -Method POST -Path (`$jobs + '/executions/' + `$n + '/stop') -Body @{}"
        )
        foreach ($s in $passed) { @((Get-StopCallFindings -Ast ([System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$null))).Bad).Count | Should -Be 0 -Because $s }
    }
}

Describe 'the hung-step stop sends a body' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterHungStep.ps1')
        function script:Invoke-SIUpdaterArm { param([string]$Method = 'GET', [string]$Path, [string]$ApiVersion, $Body, [switch]$AllowNotFound) Invoke-FakeStopArm $Method $Path $Body }
    }
    It 'the fake refuses a body-less stop with 415 (the live answer)' {
        { Invoke-FakeStopArm 'POST' '/x/jobs/caj-si-flow/executions/caj-si-flow-1/stop' $null } | Should -Throw '*415*'
    }
    It 'Stop-SIUpdaterHungExecution POSTs .../executions/<name>/stop WITH @{} -- the fake does not refuse it' {
        $script:Calls.Clear()
        { Stop-SIUpdaterHungExecution -JobsPath '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/jobs' -Key 'identity' -Execution 'caj-si-identity-abc' } | Should -Not -Throw
        $script:Calls.Count | Should -Be 1
        $script:Calls[0].Method | Should -Be 'POST'
        $script:Calls[0].Path | Should -Be '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/jobs/caj-si-identity/executions/caj-si-identity-abc/stop'
        ($script:Calls[0].Body -is [System.Collections.IDictionary]) | Should -BeTrue -Because 'an empty hashtable, not $null'
        $script:Calls[0].Body.Count | Should -Be 0
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterHungStep.ps1'))
        $src | Should -Match '-Stop \{ param\(\$k, \$x\) Stop-SIUpdaterHungExecution -JobsPath \$hgJobs -Key \$k -Execution \$x \}' -Because 'the hung-step check stops through it'
    }
}

Describe 'Invoke-SIUpdaterArm sends an empty hashtable as {} with Content-Type application/json' {
    It 'the body on the wire is "{}" and the header is application/json' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIUpdaterArm' }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
        $script:Sent = $null
        function script:Get-SIUpdaterRest { 'rest' }
        function script:Get-SIArmUri { param($Path, $ApiVersion) 'https://management.azure.com' + $Path + '?api-version=' + $ApiVersion }
        function script:Invoke-SIRestJson { param($Rest, $Method, $Uri, $Body, [switch]$AllowNotFound, $Headers) $script:Sent = [pscustomobject]@{ Method = $Method; Uri = $Uri; Body = $Body; Headers = $Headers }; $null }
        $null = Invoke-SIUpdaterArm -Method POST -Path '/x/jobs/caj-si-flow/executions/e1/stop' -ApiVersion '2024-03-01' -Body @{}
        $script:Sent.Body | Should -Be '{}'
        $script:Sent.Headers['Content-Type'] | Should -Be 'application/json'
        $script:Sent.Method | Should -Be 'POST'
        # without a body nothing is sent -- what Container Apps refuses with 415
        $null = Invoke-SIUpdaterArm -Method POST -Path '/x/jobs/caj-si-flow/executions/e1/stop' -ApiVersion '2024-03-01'
        $script:Sent.Body | Should -BeNullOrEmpty
    }
}
