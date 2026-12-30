#Requires -Version 5.1
<#
    WHO STARTED THIS SCRIPT. These scripts of the package act only for a caller that checked the package first -- who signed it,
    for which ring, and that every byte is the signed one:

      setup/Install-SecurityInsight.ps1    for the install launcher (the two install lines)
      setup/Invoke-SIContainerUpdate.ps1   for the updater job caj-si-updater

    And three scripts make an image from their own folder only for such a caller. Started by hand they keep the image that runs and
    repair the rest; a part that is not there yet comes from the two install lines:

      setup/Install-SIUpdaterJob.ps1                       the updater's own image
      pro-management/deploy/Deploy-SIManagement.ps1        the images of the web app and the AI tool
      Bootstrap-ContainerAppJob.ps1                        the image of the collection jobs

    The caller is read from PowerShell's own list of what called what (Get-PSCallStack), never from a parameter, a variable
    or a file: a launcher or an updater of an EARLIER release starts the scripts of this one, and it cannot hand over anything
    new. So nothing here may ask for something only the newest caller gives.

    It stops a person who unpacks a package and starts it from the folder. It is no lock against somebody who changes the files:
    only the signature check of the launcher and the updater is.
#>

function Test-SIStartedBy {
    <#
        -By launcher: a file on the call stack holds the launcher's package check (function Test-SILauncherPackage, in the Pro
        launchers up to 3.1.8 Test-SILauncherProPackage; the file may have any name: the person chose it). A Community launcher
        that old checked no signature, so it is not accepted. -By updater: a file on the call stack is the updater's
        (Start-SIUpdater.ps1, or its image-only path SI-UpdaterImageOnly.ps1) and holds the function that starts the update
        script. -Stack: the call stack (default: this one).
    #>
    param([Parameter(Mandatory)][ValidateSet('launcher', 'updater')][string]$By, [object[]]$Stack = @(Get-PSCallStack))
    $seen = @{}
    foreach ($frame in $Stack) {
        $f = [string]$frame.ScriptName
        if (-not $f -or $seen.ContainsKey($f)) { continue }
        $seen[$f] = $true
        if ($By -eq 'updater' -and [IO.Path]::GetFileName($f) -notin 'Start-SIUpdater.ps1', 'SI-UpdaterImageOnly.ps1') { continue }
        $text = ''; try { $text = [IO.File]::ReadAllText($f) } catch { continue }
        if ($By -eq 'updater') { if ($text -match '(?m)^function Invoke-SIUpdater(Roll|ImageOnly)\b') { return $true }; continue }
        if ($text -match '(?m)^function Test-SILauncherPackage\b') { return $true }
        if ($text -match '(?m)^function Test-SILauncherProPackage\b' -and $text -match '(?m)^\$script:SIInstallChannel\s*=\s*''pro''') { return $true }
    }
    $false
}

function Get-SIStartedByHandText {
    <# What a person reads who started one of these scripts by hand. The install lines come from setup/install-parameters.json.
       -What part: a part (-Part, as the person reads it) that is not there, so there is no image to keep. #>
    param([Parameter(Mandatory)][ValidateSet('install', 'update', 'part')][string]$What, [string]$Part = 'this part')
    if ($What -eq 'update') {
        return @('This script is not started by hand. Nothing was changed.',
                 'Start the updater job instead: Azure portal > the resource group of SecurityInsight > caj-si-updater > Run now.',
                 'It downloads the release of your update ring, checks who signed it, and then does this work.')
    }
    $i = $null
    try { $i = ([IO.File]::ReadAllText([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'install-parameters.json')) | ConvertFrom-Json).installer } catch { }
    if ($What -eq 'part') {
        $out = @(('This installation has no {0} yet, and a script that is started by hand does not make it: it only repairs one that is there. Nothing was changed.' -f $Part),
                 'Run the install command: it downloads the release, checks it, keeps what is there and makes what is missing. Use the same tenant, subscription and resource group as before.')
        if ($i) { $out += @('', 'SecurityInsight Pro and the trial:', ('  ' + $i.proDownloadLine), ('  ' + $i.runLine), '', 'SecurityInsight Community:', ('  ' + $i.communityDownloadLine), ('  ' + $i.runLine)) }
        else { $out += 'The install command is on the install page of SecurityInsight.' }
        return $out
    }
    $out = @('This installer is not started from an unpacked folder. Nothing was changed.',
             'Install SecurityInsight with two lines. The first gets a small script, the second runs it: it downloads the release, checks who signed it, and then installs it.')
    if ($i) {
        $out += @('', 'SecurityInsight Pro and the trial:', ('  ' + $i.proDownloadLine), ('  ' + $i.runLine), '', 'SecurityInsight Community:', ('  ' + $i.communityDownloadLine), ('  ' + $i.runLine),
                  '', 'To only check first, add -PreflightOnly to the second line. To continue an install that stopped, add -Resume.')
    } else { $out += 'The two lines are on the install page of SecurityInsight.' }
    $out
}
