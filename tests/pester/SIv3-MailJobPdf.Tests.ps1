#Requires -Version 7.0
<#
    THE DAILY MAIL AS THE JOB SENDS IT CARRIES ITS PDF (3.1.117).

    The whole way of the container's mail job, in a process of its own: the loads and the dispatch block of
    container/Start-SIInContainer.ps1 (its own text), engine/close-loop/Invoke-SIMailJob.ps1, engine/asset-cmdb/
    Invoke-SICloseLoopMail.ps1, Send-SIMail, the SMTP transport -- to a mail server of this test, which keeps the message. Only two
    things are answered here, in a copy of the product: the database (one that has the close-loop's tables, empty) and the licence.
    SIv3-MailPdf.Tests.ps1 builds the PDF by calling its function from a script that loaded it; that never showed that a job
    started from another script got none.
#>
BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine/_shared/SI-MailPdf.ps1')
    $script:PdfLib = "$env:SI_PDF_LIB"
    if (@((Find-SIPdfLibrary).Missing).Count) {
        $script:PdfLib = Join-Path ([IO.Path]::GetTempPath()) 'si-mail-pdf-lib-6.2.4'
        if (@((Find-SIPdfLibrary -Dirs @($script:PdfLib)).Missing).Count) { & (Join-Path $script:Root 'container/Install-SIPdfLibrary.ps1') -Destination $script:PdfLib 6>$null | Out-Null }
    }

    # the copy, with the two answers
    $script:App = Join-Path $TestDrive 'app'
    $null = New-Item -ItemType Directory -Force -Path $script:App
    foreach ($d in 'auth', 'config', 'container', 'engine', 'launcher') { Copy-Item -LiteralPath (Join-Path $script:Root $d) -Destination $script:App -Recurse }
    Copy-Item -LiteralPath (Join-Path $script:Root 'VERSION') -Destination $script:App
    Add-Content -LiteralPath (Join-Path $script:App 'engine/_shared/data-sql/SI-DataSql.ps1') -Value @'

function New-SIDataSqlInvoke {
    param([string]$Server, [string]$Database, [string]$AppId, [string]$TenantId, [string]$CertThumbprint)
    { param($Sql, $Params, $Mode)
      if ("$Sql" -match 'AS HasVuln') { return , @([pscustomobject]@{ HasVuln = 1; HasTier = 0; HasLifecycle = 0; HasSettings = 0 }) }
      if ($Mode -eq 'scalar') { return $null }
      return , @() }
}
'@
    Add-Content -LiteralPath (Join-Path $script:App 'engine/SI-FeatureCatalog.ps1') -Value @'

function Test-SIFeatureAvailable { param([string]$Feature) [pscustomobject]@{ Allowed = ($Feature -eq 'servicenow-connector'); Edition = 'Pro'; Reason = 'the test''s licence' } }
function Assert-SIFeatureOrSkip { param([string]$Feature) (Test-SIFeatureAvailable -Feature $Feature).Allowed }
'@

    # the entry point's own loads and its own dispatch block
    $src = [IO.File]::ReadAllText((Join-Path $script:App 'container/Start-SIInContainer.ps1'))
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
    $script:Block = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq '$dispatchDirect' })
    $script:Loads = @($ast.EndBlock.Statements | Where-Object { $_.Extent.StartOffset -lt $script:Block[0].Extent.StartOffset -and $_.Extent.Text -match '^\. (/app/|\(Join-Path \$PSScriptRoot )' } | ForEach-Object { $_.Extent.Text })
    $settings = [regex]::Match($src, "(?m)^\`$proSettingsModule = '([^']+)'")
    $entry = @('$ErrorActionPreference = ''Stop''') + $script:Loads + @(('. ''{0}''' -f $settings.Groups[1].Value)) + @'
function Publish-SILauncherTranscript { param($Engine, $Context) }
function New-SIRunLogStorageContext { }
Write-Host ('[test] PowerShell {0}, {1}' -f $PSVersionTable.PSVersion, [Runtime.InteropServices.RuntimeInformation]::FrameworkDescription)
$global:Mail_CloseLoop_Daily_SendMail = $true; $global:Mail_CloseLoop_Daily_To = 'reader@example.com'
$global:SI_VulnSync_SqlServer = 'sql.example.com'; $global:SI_VulnSync_SqlDatabase = 'sqldb-test'
$global:SI_Mail_Mode = 'smtp'; $global:SmtpServer = '127.0.0.1'; $global:SMTPPort = [int]$env:SI_TEST_SMTP_PORT; $global:SMTPFrom = 'si@example.com'; $global:Mail_SendAnonymous = $true
$engine = 'close-loop-mail'; $dispatchDirect = $true
'@ + @($script:Block[0].Extent.Text)
    $script:Entry = Join-Path $script:App 'container/Test-Entry.ps1'
    Set-Content -LiteralPath $script:Entry -Value ((($entry -join "`n") -replace '(?<![\w/])/app(?=[/''])', $script:App.Replace('\', '/')))

    # a mail server that keeps what it gets
    $script:Mail = [hashtable]::Synchronized(@{ Text = ''; Error = '' })
    $script:Listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $script:Listener.Start()
    $script:Smtp = [powershell]::Create().AddScript({
        param($Listener, $Mail)
        while ($true) {
            try { $c = $Listener.AcceptTcpClient() } catch { return }
            try {
                $s = $c.GetStream(); $r = [IO.StreamReader]::new($s, [Text.Encoding]::ASCII); $w = [IO.StreamWriter]::new($s, [Text.Encoding]::ASCII); $w.NewLine = "`r`n"; $w.AutoFlush = $true
                $w.WriteLine('220 test')
                while ($null -ne ($l = $r.ReadLine())) {
                    if ($l -match '^DATA') {
                        $w.WriteLine('354 go'); $b = [Text.StringBuilder]::new()
                        while ($null -ne ($l = $r.ReadLine()) -and $l -ne '.') { $null = $b.AppendLine($l) }
                        $Mail.Text += $b.ToString(); $w.WriteLine('250 kept')
                    } elseif ($l -match '^QUIT') { $w.WriteLine('221 bye'); break } else { $w.WriteLine('250 ok') }
                }
            } catch { $Mail.Error = "$_" } finally { $c.Dispose() }
        }
    }).AddArgument($script:Listener).AddArgument($script:Mail)
    $null = $script:Smtp.BeginInvoke()

    $keep = @{}; foreach ($n in 'SI_PDF_LIB', 'SI_TEST_SMTP_PORT', 'SI_TELEMETRY_ENDPOINT', 'SI_EXEMPTION_MAIL_ONLY', 'SI_MAIL_VERIFY', 'SI_SNOW_VERIFY') { $keep[$n] = [Environment]::GetEnvironmentVariable($n) }
    try {
        if ($script:PdfLib) { $env:SI_PDF_LIB = $script:PdfLib }
        $env:SI_TEST_SMTP_PORT = "$($script:Listener.LocalEndpoint.Port)"; $env:SI_TELEMETRY_ENDPOINT = 'https://127.0.0.1:9/api/uplink/v1/report'
        foreach ($n in 'SI_EXEMPTION_MAIL_ONLY', 'SI_MAIL_VERIFY', 'SI_SNOW_VERIFY') { [Environment]::SetEnvironmentVariable($n, $null) }
        $script:Out = (& (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $script:Entry 2>&1 | ForEach-Object { "$_" }) -join "`n"
        $script:Exit = $LASTEXITCODE
    } finally { foreach ($n in $keep.Keys) { [Environment]::SetEnvironmentVariable($n, $keep[$n]) } }
    Write-Host ($script:Out -split "`n" | Where-Object { $_ -match '\[test\]|CS\d{4}|PDF|threw' } | Select-Object -First 10 | Out-String)

    # the message's PDF part
    $script:Pdf = [byte[]]@()
    $part = [regex]::Match($script:Mail.Text, '\r?\n\r?\n(JVBERi[A-Za-z0-9+/=\r\n]+)')      # "%PDF-" in the mail's own coding
    if ($part.Success) { $script:Pdf = [Convert]::FromBase64String(($part.Groups[1].Value -replace '\s', '')) }
}
AfterAll { try { $script:Listener.Stop() } catch { }; try { $script:Smtp.Dispose() } catch { } }

Describe 'the daily mail, sent by the job the container starts' -Tag 'none' {
    It 'the entry point was read: one dispatch block, its loads' {
        $script:Block.Count | Should -Be 1
        $script:Loads.Count | Should -BeGreaterThan 3
    }
    It 'the job ran to its end and the mail arrived' {
        $script:Exit | Should -Be 0 -Because $script:Out
        $script:Mail.Text | Should -Match 'reader@example\.com' -Because ($script:Out + $script:Mail.Error)
    }
    It 'with its PDF: more than 100 bytes, a whole file' {
        # (a long file name is folded over two header lines)
        $script:Mail.Text | Should -Match '(?i)Content-Type: application/[a-z-]+;\s+name="?[^"]{1,300}\.pdf'
        $script:Out | Should -Not -Match 'goes without its PDF' -Because $script:Out
        $script:Pdf.Length | Should -BeGreaterThan 100
        [Text.Encoding]::ASCII.GetString($script:Pdf, 0, 5) | Should -Be '%PDF-'
        [Text.Encoding]::ASCII.GetString($script:Pdf, $script:Pdf.Length - 16, 16) | Should -Match '%%EOF'
    }
    It 'in the mails'' own look: the layout''s font is in the message' {
        $body = $script:Mail.Text
        foreach ($m in [regex]::Matches($script:Mail.Text, '(?is)content-type:\s*text/html.*?content-transfer-encoding:\s*base64.*?\r?\n\r?\n(.*?)(\r?\n--|\r?\n\r?\n|$)')) { try { $body += [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))) } catch { } }
        foreach ($m in [regex]::Matches($script:Mail.Text, '(?is)^(?=.*content-transfer-encoding:\s*base64).*?\r?\n\r?\n([A-Za-z0-9+/=\r\n]{200,})')) { try { $body += [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))) } catch { } }
        ($body -replace "=\r?\n", '') | Should -Match 'Segoe UI'
        ($body -replace "=\r?\n", '') | Should -Not -Match '(font-family|color)\s*:\s*;'
    }
}
