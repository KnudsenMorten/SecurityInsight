#Requires -Version 5.1
<#
    #726 A TENANT-SIZED LOOKUP ON DISK (owner 2026-10-16: "fix the streaming code for identity now" / "same method across all
    cust"). The identity collection joins every user and service principal to lookups built from the whole tenant -- the
    Exposure Graph identity index (one entry per Entra-linked node, several keys each), the MFA registration rows. Held as
    hashtables of objects they were the identity producer's memory at the large ring-2 tenant (index ~2 GB, MFA ~0.4 GB).

    SecurityInsight.DiskLookup keeps each entry in a local file and only the KEYS in memory (key -> where the entry starts).
    An entry is written as PowerShell's own serialization (CliXml, ConvertTo-SIDiskLookupText) and read back with it -- TYPE
    FAITHFUL: a string stays a string (an ISO date or '/Date(...)/' text is NOT turned into a date, as ConvertFrom-Json would),
    a date stays a date, a number keeps its type, a list stays a list. A caller that reads `$map[$key]`,
    `$map.ContainsKey($key)` or `$map.Count` works unchanged. Every tenant uses it; nothing chooses by size.
      New-SIDiskLookup -Name <what>          a new, empty lookup (a file under the temp folder; removed by Dispose)
      ConvertTo-SIDiskLookupText <object>    the text an entry is kept as
      $l.Append(<text>)                      writes one entry, returns where it starts
      $l.SetKey(<key>, <at>)                 the key reads that entry (a later SetKey of the same key replaces it)
      $l.TryAddKey(<key>, <at>)              only when the key is not there yet ($true when added)
      $l.Put(<key>, <text>)                  Append + SetKey
      $l[<key>] / GetText(<key>)             the entry (a fresh copy) / its text; $null when the key is not there
    Keys compare case-insensitively, like the hashtables they replace. PowerShell 5.1 and 7.
    #1826 (framework COMPILED-HOT-PATH-1 point 5): where the types cannot be compiled the New- functions hand out a PowerShell
    object with the same members, held in memory (more memory, the same answers). $global:SI_DiskLookupOff = $true forces it
    (tests). Callers use the New- functions, never the type names.
#>

if (-not $global:SI_DiskLookupOff -and -not ('SecurityInsight.DiskLookup' -as [type])) {
    try { Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
namespace SecurityInsight {
    public sealed class DiskLookup : IDisposable {
        private FileStream _fs;
        private readonly Dictionary<string, long> _idx = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly UTF8Encoding _enc = new UTF8Encoding(false);
        // the entry reader (set once, below, to PowerShell's deserializer): an entry reads back as the object it was
        public static Func<string, object> Reader;
        public string Path { get; private set; }
        public long Entries { get; private set; }
        public DiskLookup(string path) {
            Path = path;
            _fs = new FileStream(path, FileMode.Create, FileAccess.ReadWrite, FileShare.Read, 65536, FileOptions.DeleteOnClose);
        }
        public long Append(string text) {
            byte[] b = _enc.GetBytes(text ?? "");
            long at = _fs.Seek(0, SeekOrigin.End);
            _fs.Write(BitConverter.GetBytes(b.Length), 0, 4);
            _fs.Write(b, 0, b.Length);
            Entries++;
            return at;
        }
        public void SetKey(string key, long at) { if (key != null) _idx[key] = at; }
        public bool TryAddKey(string key, long at) { if (key == null || _idx.ContainsKey(key)) return false; _idx[key] = at; return true; }
        public long Put(string key, string text) { long at = Append(text); SetKey(key, at); return at; }
        public bool ContainsKey(string key) { return key != null && _idx.ContainsKey(key); }
        public bool Contains(string key) { return ContainsKey(key); }
        public int Count { get { return _idx.Count; } }
        public ICollection<string> Keys { get { return _idx.Keys; } }
        public string GetText(string key) {
            long at;
            if (key == null || !_idx.TryGetValue(key, out at)) return null;
            _fs.Seek(at, SeekOrigin.Begin);
            byte[] lb = new byte[4]; ReadAll(lb);
            byte[] b = new byte[BitConverter.ToInt32(lb, 0)]; ReadAll(b);
            return _enc.GetString(b);
        }
        private void ReadAll(byte[] b) { int o = 0; while (o < b.Length) { int n = _fs.Read(b, o, b.Length - o); if (n <= 0) throw new EndOfStreamException(Path); o += n; } }
        public object this[string key] {
            get {
                string t = GetText(key);
                if (t == null) return null;
                if (Reader == null) throw new InvalidOperationException("SecurityInsight.DiskLookup: no reader set");
                return Reader(t);
            }
        }
        public void Dispose() { if (_fs != null) { _fs.Dispose(); _fs = null; } _idx.Clear(); }
    }
}
'@
    } catch { Write-Verbose ('the lookups on disk could not be compiled ({0}) -- kept in memory' -f $_.Exception.Message) }
}
# #727 THE AZURE RECORDS STREAM TOO (owner 2026-10-16: "tenants can have millions of azure obj"). Two more shapes, same rule
# (each entry on disk, only the keys in memory -- or, for the groups, one small number per key):
#   SecurityInsight.DiskTextLookup  a TEXT per key ($l[<key>] reads it, $l[<key>] = <text> writes it): the Azure record
#                                   index of the producer, the capture's child -> parent map, the Azure context's scope and
#                                   backup sets. No serialization: the entry IS the text.
#   SecurityInsight.KeyGroups       which keys belong together (union / find): an Azure resource and every child resource
#                                   listed on it -- the hand-over folds a child into its parent one GROUP at a time.
if (-not $global:SI_DiskLookupOff -and -not ('SecurityInsight.DiskTextLookup' -as [type])) {
    try { Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
namespace SecurityInsight {
    public sealed class DiskTextLookup : IDisposable {
        private FileStream _fs;
        private readonly Dictionary<string, long> _idx = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly UTF8Encoding _enc = new UTF8Encoding(false);
        public string Path { get; private set; }
        public long Entries { get; private set; }
        public DiskTextLookup(string path) {
            Path = path;
            _fs = new FileStream(path, FileMode.Create, FileAccess.ReadWrite, FileShare.Read, 65536, FileOptions.DeleteOnClose);
        }
        public long Put(string key, string text) {
            if (key == null) return -1;
            byte[] b = _enc.GetBytes(text ?? "");
            long at = _fs.Seek(0, SeekOrigin.End);
            _fs.Write(BitConverter.GetBytes(b.Length), 0, 4);
            _fs.Write(b, 0, b.Length);
            Entries++;
            _idx[key] = at;
            return at;
        }
        public bool ContainsKey(string key) { return key != null && _idx.ContainsKey(key); }
        public bool Contains(string key) { return ContainsKey(key); }
        public int Count { get { return _idx.Count; } }
        public ICollection<string> Keys { get { return _idx.Keys; } }
        public string GetText(string key) {
            long at;
            if (key == null || !_idx.TryGetValue(key, out at)) return null;
            _fs.Seek(at, SeekOrigin.Begin);
            byte[] lb = new byte[4]; ReadAll(lb);
            byte[] b = new byte[BitConverter.ToInt32(lb, 0)]; ReadAll(b);
            return _enc.GetString(b);
        }
        private void ReadAll(byte[] b) { int o = 0; while (o < b.Length) { int n = _fs.Read(b, o, b.Length - o); if (n <= 0) throw new EndOfStreamException(Path); o += n; } }
        public string this[string key] { get { return GetText(key); } set { Put(key, value); } }
        public void Dispose() { if (_fs != null) { _fs.Dispose(); _fs = null; } _idx.Clear(); }
    }
    public sealed class KeyGroups {
        private readonly Dictionary<string, int> _idx = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly List<int> _up = new List<int>();
        private readonly List<string> _keys = new List<string>();
        private int Id(string k) { int i; if (!_idx.TryGetValue(k, out i)) { i = _keys.Count; _idx[k] = i; _keys.Add(k); _up.Add(i); } return i; }
        private int Root(int i) { while (_up[i] != i) { _up[i] = _up[_up[i]]; i = _up[i]; } return i; }
        public void Union(string a, string b) {
            if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return;
            int ra = Root(Id(a)), rb = Root(Id(b));
            if (ra == rb) return;
            if (ra < rb) _up[rb] = ra; else _up[ra] = rb;
        }
        // the group's key (the first key the group met); a key that was never joined is its own group
        public string Find(string k) { int i; if (k == null || !_idx.TryGetValue(k, out i)) return k; return _keys[Root(i)]; }
        public int Count { get { return _keys.Count; } }
    }
}
'@
    } catch { Write-Verbose ('the lookups on disk could not be compiled ({0}) -- kept in memory' -f $_.Exception.Message) }
}

function Test-SIDiskLookupType {
    <# Can the compiled type (-Name) be used in this process? #>
    param([Parameter(Mandatory)][ValidateSet('DiskLookup', 'DiskTextLookup', 'KeyGroups')][string]$Name)
    (-not $global:SI_DiskLookupOff) -and $null -ne (('SecurityInsight.' + $Name) -as [type])
}

function New-SIMemoryLookup {
    <#
        #1826. The PowerShell fallback of DiskLookup (default) and DiskTextLookup (-Text): a case-insensitive hashtable with
        the same methods, held in memory. An entry of the first is read back from its text when it is written, so the reader
        gets an object as before (the same one each time, not a fresh copy).
    #>
    param([switch]$Text)
    $h = New-Object System.Collections.Hashtable ([StringComparer]::OrdinalIgnoreCase)
    $texts = New-Object 'System.Collections.Generic.List[string]'
    $asText = [bool]$Text
    $value = { param($at) $s = $texts[[int]$at]; if ($asText) { $s } else { [System.Management.Automation.PSSerializer]::Deserialize($s) } }.GetNewClosure()
    $m = [ordered]@{
        Append      = { param($entry) $texts.Add([string]$entry); [long]($texts.Count - 1) }.GetNewClosure()
        SetKey      = { param($key, $at) if ($null -ne $key) { $this[[string]$key] = & $value $at } }.GetNewClosure()
        TryAddKey   = { param($key, $at) if ($null -eq $key -or $this.Contains([string]$key)) { return $false }; $this[[string]$key] = & $value $at; $true }.GetNewClosure()
        Put         = { param($key, $entry) if ($null -eq $key) { return [long]-1 }; $texts.Add([string]$entry); $at = $texts.Count - 1; $this[[string]$key] = & $value $at; if ($asText) { $texts.Clear() }; [long]$at }.GetNewClosure()
        GetText     = { param($key) if ($null -eq $key -or -not $this.Contains([string]$key)) { return $null }; $v = $this[[string]$key]; if ($asText) { $v } else { [System.Management.Automation.PSSerializer]::Serialize($v, 20) } }.GetNewClosure()
        ContainsKey = { param($key) $null -ne $key -and $this.Contains([string]$key) }
        Dispose     = { $texts.Clear(); $this.Clear() }.GetNewClosure()
    }
    foreach ($n in $m.Keys) { Add-Member -InputObject $h -MemberType ScriptMethod -Name $n -Value $m[$n] -Force }
    # (one object, never its entries)
    , $h
}

function New-SIKeyGroups {
    <# Which keys belong together (#727; Union / Find / Count): the compiled type, else the same in PowerShell (#1826). #>
    param()
    if (Test-SIDiskLookupType -Name KeyGroups) { return (New-Object SecurityInsight.KeyGroups) }
    $idx = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::OrdinalIgnoreCase)
    $up = New-Object 'System.Collections.Generic.List[int]'; $keys = New-Object 'System.Collections.Generic.List[string]'
    $root = { param([int]$i) while ($up[$i] -ne $i) { $up[$i] = $up[$up[$i]]; $i = $up[$i] }; $i }.GetNewClosure()
    $id = { param([string]$k) $i = 0; if (-not $idx.TryGetValue($k, [ref]$i)) { $i = $keys.Count; $idx[$k] = $i; $keys.Add($k); $up.Add($i) }; $i }.GetNewClosure()
    $o = New-Object psobject
    Add-Member -InputObject $o -MemberType ScriptMethod -Name Union -Value ({ param($a, $b)
        if ([string]::IsNullOrEmpty([string]$a) -or [string]::IsNullOrEmpty([string]$b)) { return }
        $ra = & $root (& $id ([string]$a)); $rb = & $root (& $id ([string]$b))
        if ($ra -eq $rb) { return }
        if ($ra -lt $rb) { $up[$rb] = $ra } else { $up[$ra] = $rb }
    }.GetNewClosure())
    Add-Member -InputObject $o -MemberType ScriptMethod -Name Find -Value ({ param($k)
        $i = 0
        if ($null -eq $k -or -not $idx.TryGetValue([string]$k, [ref]$i)) { return $k }
        $keys[(& $root $i)]
    }.GetNewClosure())
    Add-Member -InputObject $o -MemberType ScriptProperty -Name Count -Value ({ $keys.Count }.GetNewClosure())
    $o
}

function New-SIDiskTextLookup {
    <# A new, empty on-disk TEXT lookup (#727). -Name says what it holds (part of the file name). #>
    param([Parameter(Mandatory)][string]$Name, [string]$Directory = '')
    if (-not (Test-SIDiskLookupType -Name DiskTextLookup)) { return , (New-SIMemoryLookup -Text) }
    if (-not $Directory) { $Directory = [IO.Path]::GetTempPath() }
    New-Object SecurityInsight.DiskTextLookup ([IO.Path]::Combine($Directory, ('si-lookup-{0}-{1}.txt' -f ($Name -replace '[^A-Za-z0-9-]', ''), [guid]::NewGuid().ToString('N'))))
}

if ((Test-SIDiskLookupType -Name DiskLookup) -and $null -eq [SecurityInsight.DiskLookup]::Reader) {
    [SecurityInsight.DiskLookup]::Reader = [Func[string, object]] { param([string]$Text) [System.Management.Automation.PSSerializer]::Deserialize($Text) }
}

function ConvertTo-SIDiskLookupText {
    <# PURE. The text one lookup entry is kept as: PowerShell's own serialization, deep enough for a whole entry. #>
    param([AllowNull()]$InputObject)
    [System.Management.Automation.PSSerializer]::Serialize($InputObject, 20)
}

function New-SIDiskLookup {
    <# A new, empty on-disk lookup (#726). -Name says what it holds (part of the file name). #>
    param([Parameter(Mandatory)][string]$Name, [string]$Directory = '')
    if (-not (Test-SIDiskLookupType -Name DiskLookup)) { return , (New-SIMemoryLookup) }
    if (-not $Directory) { $Directory = [IO.Path]::GetTempPath() }
    New-Object SecurityInsight.DiskLookup ([IO.Path]::Combine($Directory, ('si-lookup-{0}-{1}.bin' -f ($Name -replace '[^A-Za-z0-9-]', ''), [guid]::NewGuid().ToString('N'))))
}

function Remove-SIDiskLookup {
    <# Lets a lookup go: a disk lookup's file is removed; anything else is left to the collector. Never throws. #>
    param($Lookup)
    try { if ($Lookup -is [System.IDisposable]) { $Lookup.Dispose() } } catch { }
}

# #1399 DISK BUCKETS (owner 2026-11-26: "memory issues must not be a problem in any step. env must work in millions of assets
# env"). A read that must be GROUPED before it can be worked out (rows that belong together arrive anywhere in the read) is
# spread over -Count files by a key the caller computes (Get-SIDiskBucketIndex), and each file is then worked out on its own:
# memory is one bucket, never the read. An entry is PowerShell's own serialization (type faithful, as SI-DiskLookup above),
# gzip-compressed; a bucket file is created on its first entry and removed when it is closed. Every size uses it.
#   New-SIDiskBuckets -Name <what> -Count <n>        a new, empty set
#   Add-SIDiskBucketRows -Buckets $b -Bucket <i> -Rows <list>   one entry (the rows serialized together)
#   Read-SIDiskBucketRows -Buckets $b -Bucket <i>    every row of the bucket, in the order written
#   Close-SIDiskBucket / Remove-SIDiskBuckets        a bucket's file / every file goes
if (-not ('System.IO.Compression.GZipStream' -as [type])) { Add-Type -AssemblyName System.IO.Compression }

function New-SIDiskBuckets {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][int]$Count, [string]$Directory = '')
    if ($Count -lt 1) { $Count = 1 }
    if (-not $Directory) { $Directory = [IO.Path]::GetTempPath() }
    $stem = 'si-buckets-{0}-{1}' -f ($Name -replace '[^A-Za-z0-9-]', ''), [guid]::NewGuid().ToString('N')
    [pscustomobject]@{ Name = $Name; Count = $Count; Directory = $Directory; Stem = $stem
                       Streams = (New-Object 'System.IO.FileStream[]' $Count); Rows = (New-Object 'long[]' $Count); Entries = 0L }
}

function Get-SIDiskBucketIndex {
    <# The bucket of a key (case-insensitive; -Salt spreads one bucket again over a new set). Stable within the process. #>
    param([AllowNull()][AllowEmptyString()][string]$Key, [Parameter(Mandatory)][int]$Count, [string]$Salt = '')
    if ($Count -le 1) { return 0 }
    $h = [StringComparer]::OrdinalIgnoreCase.GetHashCode($Salt + [string]$Key)
    [int](($h -band 0x7FFFFFFF) % $Count)
}

function Add-SIDiskBucketRows {
    param([Parameter(Mandatory)]$Buckets, [Parameter(Mandatory)][int]$Bucket, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows)
    if (@($Rows).Count -eq 0) { return }
    $fs = $Buckets.Streams[$Bucket]
    if ($null -eq $fs) {
        $p = [IO.Path]::Combine($Buckets.Directory, ('{0}-{1}.bin' -f $Buckets.Stem, $Bucket))
        $fs = New-Object System.IO.FileStream($p, [IO.FileMode]::Create, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 65536, [IO.FileOptions]::DeleteOnClose)
        $Buckets.Streams[$Bucket] = $fs
    }
    $text = [System.Management.Automation.PSSerializer]::Serialize([object[]]@($Rows), 20)
    $raw = (New-Object System.Text.UTF8Encoding($false)).GetBytes($text)
    $ms = New-Object System.IO.MemoryStream
    $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
    $gz.Write($raw, 0, $raw.Length); $gz.Dispose()
    $bytes = $ms.ToArray(); $ms.Dispose()
    [void]$fs.Seek(0, [IO.SeekOrigin]::End)
    $len = [BitConverter]::GetBytes([int]$bytes.Length)
    $fs.Write($len, 0, 4); $fs.Write($bytes, 0, $bytes.Length)
    $Buckets.Rows[$Bucket] += @($Rows).Count
    $Buckets.Entries++
}

function Read-SIDiskBucketRows {
    <# Every row of one bucket, in the order written (an empty bucket: none). #>
    param([Parameter(Mandatory)]$Buckets, [Parameter(Mandatory)][int]$Bucket)
    $out = New-Object System.Collections.Generic.List[object]
    $fs = $Buckets.Streams[$Bucket]
    if ($null -eq $fs) { return , $out.ToArray() }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [void]$fs.Seek(0, [IO.SeekOrigin]::Begin)
    $lb = New-Object byte[] 4
    while ($fs.Read($lb, 0, 4) -eq 4) {
        $n = [BitConverter]::ToInt32($lb, 0)
        $b = New-Object byte[] $n; $o = 0
        while ($o -lt $n) { $k = $fs.Read($b, $o, $n - $o); if ($k -le 0) { throw ('disk bucket {0}/{1}: the file ends inside an entry' -f $Buckets.Name, $Bucket) }; $o += $k }
        $gz = New-Object System.IO.Compression.GZipStream((New-Object System.IO.MemoryStream(, $b)), [System.IO.Compression.CompressionMode]::Decompress)
        $sr = New-Object System.IO.StreamReader($gz, $enc)
        $text = $sr.ReadToEnd(); $sr.Dispose()
        foreach ($r in @([System.Management.Automation.PSSerializer]::Deserialize($text))) { $out.Add($r) }
    }
    [void]$fs.Seek(0, [IO.SeekOrigin]::End)
    , $out.ToArray()
}

function Close-SIDiskBucket {
    <# One bucket's file goes (its rows were worked out). Never throws. #>
    param([Parameter(Mandatory)]$Buckets, [Parameter(Mandatory)][int]$Bucket)
    try { $fs = $Buckets.Streams[$Bucket]; if ($null -ne $fs) { $fs.Dispose() } } catch { }
    $Buckets.Streams[$Bucket] = $null
}

function Remove-SIDiskBuckets {
    <# Every bucket file goes. Never throws. #>
    param($Buckets)
    if ($null -eq $Buckets) { return }
    for ($i = 0; $i -lt $Buckets.Count; $i++) { Close-SIDiskBucket -Buckets $Buckets -Bucket $i }
}
