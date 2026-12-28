#Requires -Version 5.1
#######################################################################################################
#  SecurityInsight - Risk Analysis engine
#  3.1.121: WHERE a report's own fault happened. A fault of PowerShell itself ("Cannot index into a null array") has the
#  same words wherever it happens, so two different faults of a report read as one and neither can be placed.
#  PowerShell 5.1-safe: no ternary, no null-conditional.
#######################################################################################################

function Get-RAFaultPlace {
    <#
        PURE. ' (at <file>:L<line>)' for a fault PowerShell raised in SecurityInsight's code, '' for everything else -- a
        service's answer and a text the engine itself throws say what they mean without a place. The line is written L503, not
        503: a bare number would read as an HTTP status to the cause rules. The file name only, never its folder. Never throws.
    #>
    param([AllowNull()]$ErrorRecord)
    try {
        if ($ErrorRecord -isnot [System.Management.Automation.ErrorRecord]) { return '' }
        if ($ErrorRecord.Exception -isnot [System.Management.Automation.RuntimeException]) { return '' }
        # throw 'text' has its own text as its id; a fault PowerShell raises has a name (NullArray, MethodNotFound, ...)
        if ([string]$ErrorRecord.FullyQualifiedErrorId -ceq [string]$ErrorRecord.Exception.Message) { return '' }
        $at = $ErrorRecord.InvocationInfo
        if ($null -eq $at -or -not $at.ScriptName -or [int]$at.ScriptLineNumber -le 0) { return '' }
        return (' (at {0}:L{1})' -f ([string]$at.ScriptName -split '[\\/]')[-1], [int]$at.ScriptLineNumber)
    } catch { return '' }
}
