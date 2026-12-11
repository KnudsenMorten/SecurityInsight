#Requires -Version 7.2
<#
    caj-si-support-query -- THE SUPPORT-QUERY JOB's entry point (#1637, framework PRIVATE-SUPPORT-READ-1 v2;
    engine/support-query/SI-SupportQueryJob.ps1 holds what it does). Started by its own queue si-support-query; runs in the
    install's own engine image as its OWN identity id-si-support-read (its only identity), a fixed command. The Support app
    holds no right on the job. BUT a principal with jobs/write on the install's resource group -- the ENGINE identity holds
    Container Apps Jobs Contributor there, and Contributor / Owner hold it too -- can change this job's image, command and
    environment, or start it with an override. That is why nothing the job decides on comes from its environment (the install
    values and the consent are read from SQL, view sisupportread.v_support_query_install), why the updater pins the image to
    the release's own and compares the whole job (and its recent executions) with what it wrote, and why the real limit is
    the read identity's narrow SQL rights. One request per execution; exits 0 (no message, nothing answerable, or one request
    answered or refused and posted) or 1.
    BUILD-TIME LITERALS (framework point 10): the signed pack's SHA-256 and Invardia's base URL are fixed HERE, in the image --
    never read from the environment or the request. tests/pester/SIv3-SupportQueryJob.Tests.ps1 recomputes the pack's SHA-256.
    No module; SI's shared seams (the managed-identity token, the SQL open with retry, the queue calls).
#>
$ErrorActionPreference = 'Stop'
$siRoot = Split-Path -Parent $PSScriptRoot

# the signed query pack shipped in this image, and its SHA-256 (a build-time literal; the test recomputes it from the file)
$PackSha256 = 'c9b9d4cb198b5658883d81147697e2c6ebb18da42911355f259ff5ca2226fe0a'
$PackPath = [IO.Path]::Combine($siRoot, 'engine', 'support-query', 'si-support-query-pack.json')
# Invardia's API (https only; a build-time value)
$BaseUrl = 'https://invardia.com'

. ([IO.Path]::Combine($siRoot, 'engine', '_shared', 'vendor', 'support-query', 'SupportQuery.ps1'))
. ([IO.Path]::Combine($siRoot, 'engine', 'support-query', 'SI-SupportQueryJob.ps1'))
. ([IO.Path]::Combine($siRoot, 'auth', 'SI-ManagedIdentity.ps1'))
. ([IO.Path]::Combine($siRoot, 'engine', '_shared', 'SI-SqlRetry.ps1'))
. ([IO.Path]::Combine($siRoot, 'engine', '_shared', 'SI-AzRest.ps1'))

$jobInput = Read-SISupportQueryJobInput
$k = Get-SISupportQueryJobConst
# every storage call of this run signs in as the read identity (its client id) -- the shared queue calls ask this provider
if ($jobInput.Ok) {
    # (no .GetNewClosure(): a closure runs in a module scope of its own and would not see this script's functions)
    $global:SI_SupportQueryClientId = [string]$jobInput.ClientId
    $global:SI_TokenProvider = { param($Resource) Get-SIManagedIdentityToken -Resource $Resource -ClientId $global:SI_SupportQueryClientId }
}
$code = Invoke-SISupportQueryJob -JobInput $jobInput -PackPath $PackPath -PackSha256 $PackSha256 `
    -Receive { Receive-SIQueueMessage -Account $jobInput.Account -Queue $k.Queue -VisibilityTimeoutSeconds $k.VisibilitySeconds } `
    -Remove { param($m) Remove-SIQueueMessage -Account $jobInput.Account -Queue $k.Queue -MessageId ([string]$m.MessageId) -PopReceipt ([string]$m.PopReceipt) } `
    -OpenSql { Open-SISqlConnectionRetry -Server $jobInput.Server -Database $jobInput.Database -Token { param([bool]$Fresh) Get-SIManagedIdentityToken -Resource 'https://database.windows.net/' -ClientId ([string]$jobInput.ClientId) -ForceRefresh:$Fresh } } `
    -Token { param($Audience, $ClientId) Get-SupportQueryManagedIdentityToken -Audience $Audience -ClientId $ClientId } `
    -Post { param($Outcome, $Tok) Send-SupportQueryOutcome -Outcome $Outcome -Product $k.Product -Token $Tok -BaseUrl $BaseUrl }
[Console]::Out.Flush()
exit $code
