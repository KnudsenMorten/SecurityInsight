#Requires -Version 7.0
<#
    THE NAMED WAIT BEAT (#1310, framework 8.18 "a named wait beat during one external call is allowed", Invardia 2026-11-23;
    found in SUP-2026-00674: one long call wrote nothing for 2 h and the run monitor took a working step for dead).
    engine\_shared\SI-WaitBeat.ps1, wired into the SQL seam (engine\_shared\data-sql\SI-DataSql.ps1):
      * while ONE call runs it beats -- the line names what it waits on and since when (never a generic "alive");
      * at most every 5 minutes in production (300 s floor; the tests use milliseconds);
      * it stops when the call returns AND when it throws: the timer is disposed, nothing beats after (no orphan);
      * the mark moves this execution's cfg.StepProgress time and leaves its phase / done / total as they are (real SQL);
      * no sys.dm_exec_requests, no new right; a beat that cannot be built leaves the call as it was.
    The real-SQL part needs SI_TEST_LOCALSQL (the Azure runner). NO EMOJI IN THIS FILE.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = $false
    try { $script:HasSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:HasSql = $false }
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-StepPhase.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-WaitBeat.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\data-sql\SI-DataSql.ps1')
    # a connection whose one command takes -Ms milliseconds, then answers or throws
    function script:New-FakeConnection([int]$Ms, [switch]$Throw) {
        $cmd = [pscustomobject]@{ CommandText = ''; CommandTimeout = 0; Ms = $Ms; Throw = [bool]$Throw; Parameters = [pscustomobject]@{} }
        $cmd.Parameters | Add-Member -MemberType ScriptMethod -Name AddWithValue -Value { param($n, $v) }
        $cmd | Add-Member -MemberType ScriptMethod -Name ExecuteNonQuery -Value { Start-Sleep -Milliseconds $this.Ms; if ($this.Throw) { throw 'Invalid object name ''dbo.Nope''.' }; 1 }
        $cn = [pscustomobject]@{ Cmd = $cmd }
        $cn | Add-Member -MemberType ScriptMethod -Name CreateCommand -Value { $this.Cmd }
        $cn | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
        $cn
    }
}

Describe 'the beat itself (Start-SIWaitBeat / Stop-SIWaitBeat)' -Tag 'database' {
    AfterEach { $global:SI_WaitBeatOff = $null }
    It 'beats while the call runs, and each line names what it waits on and since when' {
        $b = Start-SIWaitBeat -What 'the database sqldb-si-pro (nonquery): UPDATE sidata.Finding SET' -FirstMs 100 -EveryMs 100 -Quiet
        $b | Should -Not -BeNullOrEmpty
        Start-Sleep -Milliseconds 650
        $r = Stop-SIWaitBeat -Beat $b
        $r.Beats | Should -BeGreaterOrEqual 3
        foreach ($l in $r.Lines) {
            $l | Should -Match '^\[wait\] waiting on the database sqldb-si-pro \(nonquery\): UPDATE sidata\.Finding SET since \d\d:\d\d:\d\dZ \(\d+ min so far\) -- one call, still running$'
            $l | Should -Not -Match '(?i)\balive\b'
        }
    }
    It 'stops when it is ended: the timer is gone and nothing beats after (no orphan)' {
        $b = Start-SIWaitBeat -What 'x' -FirstMs 80 -EveryMs 80 -Quiet
        Start-Sleep -Milliseconds 300
        $r = Stop-SIWaitBeat -Beat $b
        $r.Stopped | Should -BeTrue
        $n = [int]$b.Beats
        Start-Sleep -Milliseconds 400
        [int]$b.Beats | Should -Be $n -Because 'a stopped beat never beats again'
    }
    It 'a call shorter than the first beat says nothing' {
        $b = Start-SIWaitBeat -What 'x' -FirstMs 2000 -EveryMs 2000 -Quiet
        $r = Stop-SIWaitBeat -Beat $b
        $r.Beats | Should -Be 0; $r.Lines.Count | Should -Be 0; $r.Stopped | Should -BeTrue
    }
    It 'in production it beats at most every 5 minutes (a smaller number of seconds is raised to 300)' {
        $src = (Get-Command Start-SIWaitBeat).Definition
        $src | Should -Match ([regex]::Escape('$FirstMs = [Math]::Max(300, $FirstSeconds) * 1000'))
        $src | Should -Match ([regex]::Escape('$EveryMs = [Math]::Max(300, $EverySeconds) * 1000'))
        # the SQL seam passes milliseconds only when a test set them (never in a run)
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\data-sql\SI-DataSql.ps1')) | Should -Match ([regex]::Escape('if ($global:SI_WaitBeatEveryMs -is [int] -and [int]$global:SI_WaitBeatEveryMs -gt 0)'))
    }
    It 'a beat that cannot be built leaves the call as it was: no beat, no throw, said once' {
        $global:SI_WaitBeatOff = 'test: no compiler'
        { Start-SIWaitBeat -What 'x' -Quiet } | Should -Not -Throw
        Start-SIWaitBeat -What 'x' -Quiet | Should -BeNullOrEmpty
        Stop-SIWaitBeat -Beat $null | Should -BeNullOrEmpty
    }
    It 'reads no server view and asks for no right' {
        # the code only (the C# the timer runs, and what the functions send) -- the file's header names what it does NOT do
        $code = (Get-SIWaitBeatSource) + (Get-Command Start-SIWaitBeat).Definition + (Get-Command Stop-SIWaitBeat).Definition + (Get-SIStepProgressMarkSql)
        $code | Should -Not -Match '(?i)dm_exec_requests|VIEW (DATABASE|SERVER) STATE'
        $code | Should -Match 'UPDATE cfg\.StepProgress SET LastUtc = SYSUTCDATETIME\(\)'
    }
}

Describe 'what a call waits on, in words (Get-SIWaitBeatWhat, PURE)' {
    It 'the database, the mode and the start of the statement -- folded, at most 120 characters, no comment lines' {
        Get-SIWaitBeatWhat -Database 'sqldb-si-pro' -Mode 'scalar' -Sql "SET NOCOUNT ON;`n-- a note`nSELECT   COUNT_BIG(*)`n FROM sidata.Finding" | Should -Be 'the database sqldb-si-pro (scalar): SELECT COUNT_BIG(*) FROM sidata.Finding'
        (Get-SIWaitBeatWhat -Database 'd' -Mode 'nonquery' -Sql ('UPDATE t SET a = 1 WHERE ' + ('x' * 300))).Length | Should -BeLessOrEqual 150
        Get-SIWaitBeatWhat -Database 'd' -Mode 'session' -Sql '' | Should -Be 'the database d (a session of several statements)'
    }
}

Describe 'the SQL seam beats for the one call it runs, and stops when the call returns or throws' {
    BeforeEach { $global:SI_WaitBeatEveryMs = 120; $global:SI_WaitBeatLast = $null }
    AfterEach { $global:SI_WaitBeatEveryMs = $null; $global:SI_WaitBeatLast = $null }
    It 'a long statement that returns: it beat, named the statement, and stopped with the call' {
        $fake = New-FakeConnection -Ms 700
        $inv = New-SIDataSqlInvoke -Server 'srv' -Database 'sqldb-si-pro' -TokenSeam { 't' } -Connect { param($s, $d, $t) $fake }.GetNewClosure() -StatementWaits @()
        & $inv 'UPDATE sidata.Finding SET State = 1 WHERE FindingId > @After' @{ After = 1 } 'nonquery'
        $r = $global:SI_WaitBeatLast
        $r | Should -Not -BeNullOrEmpty
        $r.Stopped | Should -BeTrue
        $r.Beats | Should -BeGreaterOrEqual 2
        $r.Lines[0] | Should -Match '^\[wait\] waiting on the database sqldb-si-pro \(nonquery\): UPDATE sidata\.Finding SET State = 1 WHERE FindingId > @After since '
        $r.Marks | Should -Be 0 -Because 'a test connection gives the beat nothing to mark with'
    }
    It 'a long statement that throws: the error is the call''s own, and the beat stopped with it' {
        $fake = New-FakeConnection -Ms 500 -Throw
        $inv = New-SIDataSqlInvoke -Server 'srv' -Database 'sqldb-si-pro' -TokenSeam { 't' } -Connect { param($s, $d, $t) $fake }.GetNewClosure() -StatementWaits @()
        { & $inv 'DELETE sidata.Nope' @{} 'nonquery' } | Should -Throw '*Invalid object name*'
        $r = $global:SI_WaitBeatLast
        $r.Stopped | Should -BeTrue
        $r.Beats | Should -BeGreaterOrEqual 1
    }
    It 'the wiring: the beat is made inside the call and ended in its finally' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\data-sql\SI-DataSql.ps1'))
        $at = $src.IndexOf('$__wb = & $beatStart @__wbArgs')
        $loop = $src.IndexOf('try { & $attemptOnce; break }')
        $fin = $src.IndexOf('} finally { if ($null -ne $__wb) { $global:SI_WaitBeatLast = & $beatStop $__wb } }')
        $at | Should -BeGreaterThan 0; $at | Should -BeLessThan $loop; $fin | Should -BeGreaterThan $loop
    }
}

Describe '#1670 in a job''s OWN process: only SI-DataSql.ps1 loaded (as the data sync loads it), the seam called later from a function' {
    BeforeAll {
        # a separate pwsh: NOTHING of this suite is loaded there (this suite dot-sources SI-WaitBeat.ps1 itself, which hid the defect)
        $script:Child = Join-Path $TestDrive 'si-job-1670.ps1'
        [IO.File]::WriteAllText($script:Child, @'
param([string]$SIRoot, [string]$Case)
$ErrorActionPreference = 'Stop'
. ([IO.Path]::Combine($SIRoot, 'engine', '_shared', 'data-sql', 'SI-DataSql.ps1'))
$global:SI_WaitBeatEveryMs = 100
function New-ChildFakeConnection([int]$Ms, [string]$Fail = '') {
    $cmd = [pscustomobject]@{ CommandText = ''; CommandTimeout = 0; Ms = $Ms; Fail = $Fail; Parameters = [pscustomobject]@{} }
    $cmd.Parameters | Add-Member -MemberType ScriptMethod -Name AddWithValue -Value { param($n, $v) }
    $cmd | Add-Member -MemberType ScriptMethod -Name ExecuteNonQuery -Value { Start-Sleep -Milliseconds $this.Ms; if ($this.Fail) { throw $this.Fail }; 1 }
    $cn = [pscustomobject]@{ Cmd = $cmd }
    $cn | Add-Member -MemberType ScriptMethod -Name CreateCommand -Value { $this.Cmd }
    $cn | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
    $cn
}
function Invoke-ChildStatement { param($I, [string]$Sql) & $I $Sql @{} 'nonquery' }
if ($Case -eq 'beat') {
    $fake = New-ChildFakeConnection -Ms 800
    $inv = New-SIDataSqlInvoke -Server 'srv' -Database 'sqldb-si-data' -TokenSeam { 't' } -Connect { param($s, $d, $t) $fake }.GetNewClosure() -StatementWaits @()
    Invoke-ChildStatement -I $inv -Sql 'INSERT sidata.RemediationTaskRowStage (BuildId) SELECT 1'
    [Console]::Out.Flush()
    '[result] beats=' + $(if ($global:SI_WaitBeatLast) { [int]$global:SI_WaitBeatLast.Beats } else { 'none' })
}
if ($Case -eq 'distress') {
    $fake = New-ChildFakeConnection -Ms 10 -Fail 'Execution Timeout Expired.  The timeout period elapsed prior to completion of the operation or the server is not responding.'
    $inv = New-SIDataSqlInvoke -Server 'srv' -Database 'sqldb-si-data' -TokenSeam { 't' } -Connect { param($s, $d, $t) $fake }.GetNewClosure() -StatementWaits @()
    try { Invoke-ChildStatement -I $inv -Sql 'UPDATE sidata.Finding SET State = 1' } catch { }
    '[result] distress=' + $(if ($global:SI_SqlPacingDistressUtc) { 'noted' } else { 'none' })
}
'@, (New-Object System.Text.UTF8Encoding($false)))
        $script:Pwsh = (Get-Process -Id $PID).Path
        $script:RunChild = { param([string]$Case) @(& $script:Pwsh -NoProfile -NonInteractive -File $script:Child $script:SIRoot $Case 2>&1 | ForEach-Object { "$_" }) }
    }
    It 'a long data-database statement writes the [wait] line to the process''s own console, and the beat stops with the call' {
        $out = & $script:RunChild 'beat'
        $lines = @($out | Where-Object { $_ -match '^\[wait\] ' })
        $lines.Count | Should -BeGreaterOrEqual 2 -Because ("the console of the job must carry the beat; it printed:`n" + ($out -join "`n"))
        $lines[0] | Should -Match '^\[wait\] waiting on the database sqldb-si-data \(nonquery\): INSERT sidata\.RemediationTaskRowStage \(BuildId\) SELECT 1 since \d\d:\d\d:\d\dZ \(\d+ min so far\) -- one call, still running$'
        @($out | Where-Object { $_ -match '^\[result\] beats=(\d+)$' }).Count | Should -Be 1 -Because 'the beat was made and ended by the call'
    }
    It 'a statement timeout of a job that loads only SI-DataSql.ps1 is noted for the SQL pacing (Write-SISqlPacingDistress)' {
        $out = & $script:RunChild 'distress'
        @($out | Where-Object { $_ -eq '[result] distress=noted' }).Count | Should -Be 1 -Because ("the pacing's distress note must be taken; it printed:`n" + ($out -join "`n"))
    }
}

Describe '#1670 (b) (c) the mark for every real seam, and a call that is no wait' {
    It 'Get-SIDataSqlBeatMarkTarget: the SETTINGS database for any seam (the data database''s included); none without one, off Azure SQL, or for a test connection' {
        $cs = Get-SIDataSqlBeatMarkTarget -SettingsServer 'server.database.windows.net' -SettingsDatabase 'sqldb-si-pro'
        $cs | Should -Match 'server\.database\.windows\.net'
        $cs | Should -Match 'sqldb-si-pro'
        $cs | Should -Not -Match '(?i)password|pwd='
        Get-SIDataSqlBeatMarkTarget -SettingsServer '' -SettingsDatabase 'sqldb-si-pro' | Should -Be ''
        Get-SIDataSqlBeatMarkTarget -SettingsServer 'server.database.windows.net' -SettingsDatabase '' | Should -Be ''
        Get-SIDataSqlBeatMarkTarget -SettingsServer 'evil.example.com' -SettingsDatabase 'sqldb-si-pro' | Should -Be '' -Because 'the engine token goes to Azure SQL only'
        Get-SIDataSqlBeatMarkTarget -SettingsServer 'server.database.windows.net' -SettingsDatabase 'a;Server=evil' | Should -Be ''
        Get-SIDataSqlBeatMarkTarget -SettingsServer 'server.database.windows.net' -SettingsDatabase 'sqldb-si-pro' -TestConnection | Should -Be ''
    }
    It 'the seam resolves the beat type and the mark SQL when it is MADE, marks with the settings target, and takes a token for it' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\data-sql\SI-DataSql.ps1'))
        $src | Should -Match ([regex]::Escape('$beatType = $null; try { $beatType = Get-SIWaitBeatType }'))
        $src | Should -Match ([regex]::Escape('$beatMarkCs = Get-SIDataSqlBeatMarkTarget -TestConnection:([bool]$Connect)'))
        $src | Should -Match ([regex]::Escape("BeatType = `$beatType; MarkSql = `$beatMarkSql"))
        $src | Should -Match ([regex]::Escape("`$__wbArgs['ConnectionString'] = `$beatMarkCs"))
        $src | Should -Not -Match ([regex]::Escape('[string]$global:SI_ProSqlServer -eq $Server')) -Because 'the mark is no longer the settings seam''s only'
        # SI-WaitBeat.ps1, the mark SQL and the pacing are loaded at the FILE's scope, before the seam function
        $src.IndexOf(". (Join-Path (Split-Path -Parent `$PSScriptRoot) 'SI-WaitBeat.ps1')") | Should -BeLessThan $src.IndexOf('function New-SIDataSqlInvoke')
        $src.IndexOf("'SI-SqlPacing.ps1'") | Should -BeLessThan $src.IndexOf('function New-SIDataSqlInvoke')
    }
    It 'Start-SIWaitBeat with -BeatType and -MarkSql looks no function up by name' {
        $t = Get-SIWaitBeatType
        $b = Start-SIWaitBeat -What 'x' -FirstMs 80 -EveryMs 80 -Quiet -BeatType $t -MarkSql ''
        $b | Should -Not -BeNullOrEmpty
        Start-Sleep -Milliseconds 300
        (Stop-SIWaitBeat -Beat $b).Beats | Should -BeGreaterOrEqual 1
        (Get-Command Start-SIWaitBeat).Definition | Should -Match ([regex]::Escape('$t = $(if ($BeatType) { $BeatType } else { Get-SIWaitBeatType })'))
    }
    It 'a call with SIWaitBeat = ''off'' makes no beat, and the key is never sent as a parameter' {
        $global:SI_WaitBeatEveryMs = 100; $global:SI_WaitBeatLast = $null
        try {
            $sent = New-Object System.Collections.Generic.List[string]
            $fake = New-FakeConnection -Ms 400
            $fake.Cmd.Parameters | Add-Member -MemberType ScriptMethod -Name AddWithValue -Value { param($n, $v) $sent.Add([string]$n) }.GetNewClosure() -Force
            $inv = New-SIDataSqlInvoke -Server 'srv' -Database 'sqldb-si-data' -TokenSeam { 't' } -Connect { param($s, $d, $t) $fake }.GetNewClosure() -StatementWaits @()
            & $inv 'UPDATE sidata.Finding SET State = @S' @{ S = 1; SIWaitBeat = 'off' } 'nonquery'
            $global:SI_WaitBeatLast | Should -BeNullOrEmpty -Because 'no beat was made'
            @($sent) | Should -Be @('@S')
        } finally { $global:SI_WaitBeatEveryMs = $null; $global:SI_WaitBeatLast = $null }
    }
    It 'Invoke-SIDataRemediationTasks: its lock-holding session has no beat; the step names the staging statement before it runs' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataRemediationTask.ps1'))
        $src | Should -Match ([regex]::Escape("`$null = & `$Invoke `$null @{ SIWaitBeat = 'off' } 'session' `$onSession"))
        $say = $src.IndexOf("the findings'' inputs are read and staged now")
        $run = $src.IndexOf('$inp = & $readInp $narrow')
        $say | Should -BeGreaterThan 0; $run | Should -BeGreaterThan $say
    }
}

Describe '#1878 a call that outlives its token: the mark gets a current one at the job''s own identity endpoint' {
    BeforeAll {
        # a connection that takes only the token the endpoint gives now, and an endpoint on this machine that counts its questions
        if (-not ('SITest.WbCn' -as [type])) {
            Add-Type -Language CSharp -TypeDefinition @'
using System; using System.Collections.Generic; using System.Data; using System.Data.Common; using System.Net; using System.Net.Sockets; using System.Text; using System.Threading;
namespace SITest {
  public class WbCn : DbConnection {
    public static string Good = ""; public static List<string> Seen = new List<string>();
    public string AccessToken { get; set; }
    public WbCn(string cs) { ConnectionString = cs; }
    public override string ConnectionString { get; set; }
    public override string Database { get { return "x"; } } public override string DataSource { get { return "x"; } } public override string ServerVersion { get { return "1"; } }
    public override ConnectionState State { get { return ConnectionState.Open; } }
    public override void ChangeDatabase(string d) { } public override void Close() { }
    public override void Open() { lock (Seen) { Seen.Add(AccessToken); } if (AccessToken != Good) throw new InvalidOperationException("Login failed: token is expired."); }
    protected override DbTransaction BeginDbTransaction(IsolationLevel l) { throw new NotSupportedException(); }
    protected override DbCommand CreateDbCommand() { return new WbCmd(); }
  }
  public class WbCmd : DbCommand {
    private readonly DbParameterCollection _p = new WbPars();
    public override string CommandText { get; set; } public override int CommandTimeout { get; set; } public override CommandType CommandType { get; set; }
    public override bool DesignTimeVisible { get; set; } public override UpdateRowSource UpdatedRowSource { get; set; }
    protected override DbConnection DbConnection { get; set; } protected override DbTransaction DbTransaction { get; set; } protected override DbParameterCollection DbParameterCollection { get { return _p; } }
    public override void Cancel() { } public override void Prepare() { } public override int ExecuteNonQuery() { return 1; } public override object ExecuteScalar() { return 1; }
    protected override DbParameter CreateDbParameter() { return new WbPar(); }
    protected override DbDataReader ExecuteDbDataReader(CommandBehavior b) { throw new NotSupportedException(); }
  }
  public class WbPar : DbParameter {
    public override DbType DbType { get; set; } public override ParameterDirection Direction { get; set; } public override bool IsNullable { get; set; } public override string ParameterName { get; set; }
    public override int Size { get; set; } public override string SourceColumn { get; set; } public override bool SourceColumnNullMapping { get; set; } public override object Value { get; set; } public override void ResetDbType() { }
  }
  public class WbPars : DbParameterCollection {
    private readonly List<object> _l = new List<object>();
    public override int Count { get { return _l.Count; } } public override object SyncRoot { get { return _l; } }
    public override int Add(object v) { _l.Add(v); return _l.Count - 1; } public override void AddRange(Array v) { } public override void Clear() { _l.Clear(); }
    public override bool Contains(object v) { return _l.Contains(v); } public override bool Contains(string v) { return false; } public override void CopyTo(Array a, int i) { }
    public override System.Collections.IEnumerator GetEnumerator() { return _l.GetEnumerator(); } protected override DbParameter GetParameter(int i) { return (DbParameter)_l[i]; } protected override DbParameter GetParameter(string n) { return null; }
    public override int IndexOf(object v) { return _l.IndexOf(v); } public override int IndexOf(string n) { return -1; } public override void Insert(int i, object v) { _l.Insert(i, v); } public override void Remove(object v) { _l.Remove(v); }
    public override void RemoveAt(int i) { _l.RemoveAt(i); } public override void RemoveAt(string n) { } protected override void SetParameter(int i, DbParameter v) { _l[i] = v; } protected override void SetParameter(string n, DbParameter v) { }
  }
  public class WbEndpoint : IDisposable {
    private readonly TcpListener _l = new TcpListener(IPAddress.Loopback, 0); private volatile bool _end; public string Body = ""; public int Status = 200; public List<string> Asked = new List<string>();
    public int Port { get { return ((IPEndPoint)_l.LocalEndpoint).Port; } }
    public WbEndpoint() { _l.Start(); new Thread(Loop) { IsBackground = true }.Start(); }
    private void Loop() { while (!_end) { try { using (var c = _l.AcceptTcpClient()) { var s = c.GetStream(); var b = new byte[8192]; int n = s.Read(b, 0, b.Length); lock (Asked) { Asked.Add(Encoding.ASCII.GetString(b, 0, n)); }
      var o = Encoding.ASCII.GetBytes("HTTP/1.1 " + Status + " X\r\nContent-Type: application/json\r\nContent-Length: " + Body.Length + "\r\nConnection: close\r\n\r\n" + Body); s.Write(o, 0, o.Length); s.Flush(); } } catch { } } }
    public void Dispose() { _end = true; _l.Stop(); }
  }
}
'@
        }
        $script:Mark = {
            param([double]$After = 30, [string]$First = 'token-of-yesterday', [int]$Ms = 900)
            $b = Start-SIWaitBeat -What 'x' -FirstMs 100 -EveryMs 120 -Quiet -BeatType (Get-SIWaitBeatType) -MarkSql 'SELECT 1' -ConnectionString 'x' -AccessToken $First -ConnectionType ([SITest.WbCn]) -Execution 'e-1' -Job 'e' -RenewUri ('http://127.0.0.1:{0}/msi/token?resource=r' -f $script:Ep.Port) -RenewHeader 'the-header' -RenewAfterMinutes $After
            Start-Sleep -Milliseconds $Ms; $n = [int]$b.Renewals; $r = Stop-SIWaitBeat -Beat $b
            [pscustomobject]@{ Marks = $r.Marks; Beats = $r.Beats; Renewals = $n; LastError = $r.LastError }
        }
    }
    BeforeEach { $script:Ep = [SITest.WbEndpoint]::new(); $script:Ep.Body = '{"access_token":"token-of-today","expires_on":"1","resource":"r"}'; [SITest.WbCn]::Good = 'token-of-today'; [SITest.WbCn]::Seen.Clear() }
    AfterEach { $script:Ep.Dispose() }
    It 'the token it began with is refused: the next beat asks for a current one, and the marks go on' {
        $r = & $script:Mark
        $r.Marks | Should -BeGreaterOrEqual 2; $r.Renewals | Should -Be 1 -Because 'one question is enough'
        [SITest.WbCn]::Seen[0] | Should -Be 'token-of-yesterday'; [SITest.WbCn]::Seen[-1] | Should -Be 'token-of-today'
        $script:Ep.Asked[0] | Should -Match '(?i)X-IDENTITY-HEADER: the-header'
    }
    It 'the token is old: it is renewed before the mark, none is lost' {
        $r = & $script:Mark -After 0.00001
        $r.Marks | Should -Be $r.Beats; @([SITest.WbCn]::Seen | Where-Object { $_ -eq 'token-of-yesterday' }).Count | Should -Be 0
    }
    It 'a token that still works is not asked for again' {
        [SITest.WbCn]::Good = 'token-of-yesterday'; $r = & $script:Mark
        $r.Marks | Should -BeGreaterOrEqual 2; $r.Renewals | Should -Be 0; $script:Ep.Asked.Count | Should -Be 0
    }
    It 'the endpoint does not answer with a token: the beat says its lines on, and no token stands in the error' {
        $script:Ep.Status = 500; $script:Ep.Body = '{}'; $r = & $script:Mark
        $r.Beats | Should -BeGreaterOrEqual 3; $r.Marks | Should -Be 0; $r.LastError | Should -Not -BeNullOrEmpty; $r.LastError | Should -Not -Match 'token-of-|the-header'
    }
    It 'Get-SIWaitBeatRenewal: the container job''s own identity only -- not a certificate, not an install''s own sign-in, not another host' {
        $was = $global:SI_UseManagedIdentity, $global:SI_InstallTokenProvider
        try {
            $env1 = { param($n) @{ IDENTITY_ENDPOINT = 'http://localhost:42356/msi/token'; IDENTITY_HEADER = 'h' }[$n] }
            $global:SI_UseManagedIdentity = $false; $global:SI_InstallTokenProvider = $null
            Get-SIWaitBeatRenewal -ClientId 'c1' -GetEnv $env1 | Should -BeNullOrEmpty
            $global:SI_UseManagedIdentity = $true
            $r = Get-SIWaitBeatRenewal -ClientId 'c1' -GetEnv $env1
            $r.Uri | Should -BeExactly 'http://localhost:42356/msi/token?resource=https%3A%2F%2Fdatabase.windows.net%2F&api-version=2019-08-01&client_id=c1'; $r.Header | Should -BeExactly 'h'
            (Get-SIWaitBeatRenewal -ClientId '' -GetEnv $env1).Uri | Should -Not -Match 'client_id'
            Get-SIWaitBeatRenewal -ClientId 'c1' -GetEnv { param($n) '' } | Should -BeNullOrEmpty
            $global:SI_InstallTokenProvider = { 'x' }
            Get-SIWaitBeatRenewal -ClientId 'c1' -GetEnv $env1 | Should -BeNullOrEmpty
        } finally { $global:SI_UseManagedIdentity = $was[0]; $global:SI_InstallTokenProvider = $was[1] }
    }
    It 'the seam hands it on: only for its own sign-in, never for a test''s token' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\data-sql\SI-DataSql.ps1'))
        $src | Should -Match ([regex]::Escape('if (-not $TokenSeam) { try { $beatRenew = Get-SIWaitBeatRenewal }'))
        $src | Should -Match ([regex]::Escape("`$__wbArgs['RenewUri'] = `$beatRenew.Uri; `$__wbArgs['RenewHeader'] = `$beatRenew.Header"))
    }
}

Describe 'the mark in real SQL: this execution''s progress time moves, its words stay' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Db = 'si_test_wb_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $script:Cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($script:Db);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
        $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "CREATE DATABASE [$($script:Db)]"; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
        $script:Q = {
            param([string]$Sql)
            $cn = New-Object System.Data.SqlClient.SqlConnection $script:Cs; $cn.Open()
            try { $c = $cn.CreateCommand(); $c.CommandText = $Sql; $v = $c.ExecuteScalar(); if ($v -is [DBNull]) { $null } else { $v } } finally { $cn.Dispose() }
        }
        $null = & $script:Q 'CREATE SCHEMA cfg'
        $null = & $script:Q (Get-SIStepProgressTableSql)
        $null = & $script:Q "INSERT cfg.StepProgress (Execution, Job, Phase, Done, Total, LastUtc, Beats) VALUES (N'caj-si-raworker-detailed-abc12', N'caj-si-raworker-detailed', N'report R_Detailed', 20, 21, DATEADD(HOUR, -2, SYSUTCDATETIME()), 1)"
    }
    AfterAll {
        $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
        $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)]"; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
    }
    It 'the beat moves LastUtc of THIS execution and leaves its phase, done and total as they are' {
        $b = Start-SIWaitBeat -What 'the database x (nonquery): UPDATE y' -FirstMs 100 -EveryMs 150 -Quiet -ConnectionString $script:Cs -Execution 'caj-si-raworker-detailed-abc12' -Job 'caj-si-raworker-detailed'
        Start-Sleep -Milliseconds 900
        $r = Stop-SIWaitBeat -Beat $b
        $r.LastError | Should -BeNullOrEmpty
        $r.Marks | Should -BeGreaterOrEqual 2
        [int](& $script:Q "SELECT DATEDIFF(SECOND, LastUtc, SYSUTCDATETIME()) FROM cfg.StepProgress WHERE Execution = N'caj-si-raworker-detailed-abc12'") | Should -BeLessThan 30
        & $script:Q "SELECT CONCAT(Phase, N'|', Done, N'|', Total) FROM cfg.StepProgress WHERE Execution = N'caj-si-raworker-detailed-abc12'" | Should -Be 'report R_Detailed|20|21'
        [int](& $script:Q 'SELECT COUNT(*) FROM cfg.StepProgress') | Should -Be 1
    }
    It '#1670 (b) the seam''s way: the resolved type and mark SQL move LastUtc of THIS execution, its words as they are' {
        $null = & $script:Q "UPDATE cfg.StepProgress SET LastUtc = DATEADD(HOUR, -2, SYSUTCDATETIME()) WHERE Execution = N'caj-si-raworker-detailed-abc12'"
        $b = Start-SIWaitBeat -What 'the database sqldb-si-data (reader): INSERT sidata.RemediationTaskRowStage' -FirstMs 100 -EveryMs 150 -Quiet -BeatType (Get-SIWaitBeatType) -MarkSql (Get-SIStepProgressMarkSql) -ConnectionString $script:Cs -Execution 'caj-si-raworker-detailed-abc12' -Job 'caj-si-raworker-detailed'
        Start-Sleep -Milliseconds 900
        $r = Stop-SIWaitBeat -Beat $b
        $r.LastError | Should -BeNullOrEmpty
        $r.Marks | Should -BeGreaterOrEqual 2
        [int](& $script:Q "SELECT DATEDIFF(SECOND, LastUtc, SYSUTCDATETIME()) FROM cfg.StepProgress WHERE Execution = N'caj-si-raworker-detailed-abc12'") | Should -BeLessThan 30
        & $script:Q "SELECT CONCAT(Phase, N'|', Done, N'|', Total) FROM cfg.StepProgress WHERE Execution = N'caj-si-raworker-detailed-abc12'" | Should -Be 'report R_Detailed|20|21'
    }
    It 'through the real seam: a statement that waits beats, then the beat stops with it' {
        $global:SI_WaitBeatEveryMs = 150
        try {
            $real = { param($s, $d, $t) $c = New-Object System.Data.SqlClient.SqlConnection $script:Cs; $c.Open(); $c }
            $inv = New-SIDataSqlInvoke -Server 'srv' -Database $script:Db -TokenSeam { 't' } -Connect $real -StatementWaits @()
            & $inv "WAITFOR DELAY '00:00:01'" @{} 'nonquery'
            $global:SI_WaitBeatLast.Stopped | Should -BeTrue
            $global:SI_WaitBeatLast.Beats | Should -BeGreaterOrEqual 3
            $global:SI_WaitBeatLast.Lines[0] | Should -Match ("waiting on the database {0} \(nonquery\): WAITFOR DELAY '00:00:01' since " -f [regex]::Escape($script:Db))
        } finally { $global:SI_WaitBeatEveryMs = $null }
    }
    It 'SUP-2026-00676: a SESSION of several statements (the findings-per-CI replace) beats for the whole session, a short call of the seam inside it included, and stops with it' {
        $global:SI_WaitBeatEveryMs = 150
        try {
            $real = { param($s, $d, $t) $c = New-Object System.Data.SqlClient.SqlConnection $script:Cs; $c.Open(); $c }
            $inv = New-SIDataSqlInvoke -Server 'srv' -Database $script:Db -TokenSeam { 't' } -Connect $real -StatementWaits @()
            $seam = $inv
            $out = & $inv $null $null 'session' {
                param($Run)
                & $Run "WAITFOR DELAY '00:00:00.6'" 'none'
                # the step's progress ticker writes through the step's seam while the session runs (its own short call)
                $null = & $seam 'SELECT 1' @{} 'scalar'
                & $Run "WAITFOR DELAY '00:00:00.6'" 'none'
                [int](& $Run 'SELECT 7' 'scalar')
            }
            [int]@($out)[-1] | Should -Be 7
            $r = $global:SI_WaitBeatLast
            $r.Stopped | Should -BeTrue
            $r.Beats | Should -BeGreaterOrEqual 4 -Because 'the beat runs for the whole session, not only its first statement'
            $r.Lines[0] | Should -Match ('^\[wait\] waiting on the database {0} \(a session of several statements\) since ' -f [regex]::Escape($script:Db))
        } finally { $global:SI_WaitBeatEveryMs = $null }
    }
    It 'SUP-2026-00676: a session that throws: the error is the session''s own, and its beat stopped with it' {
        $global:SI_WaitBeatEveryMs = 150
        try {
            $real = { param($s, $d, $t) $c = New-Object System.Data.SqlClient.SqlConnection $script:Cs; $c.Open(); $c }
            $inv = New-SIDataSqlInvoke -Server 'srv' -Database $script:Db -TokenSeam { 't' } -Connect $real -StatementWaits @()
            { & $inv $null $null 'session' { param($Run) & $Run "WAITFOR DELAY '00:00:00.5'" 'none'; & $Run 'SELECT * FROM sidata.Nope' 'scalar' } } | Should -Throw '*Invalid object name*'
            $global:SI_WaitBeatLast.Stopped | Should -BeTrue
            $global:SI_WaitBeatLast.Beats | Should -BeGreaterOrEqual 2
        } finally { $global:SI_WaitBeatEveryMs = $null }
    }
}
