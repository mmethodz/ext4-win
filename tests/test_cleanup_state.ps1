# Lightweight state/guard tests. No VM, actual image or credential is accessed.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..')).FullName
$tokens = $null; $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'tools/Clear-TestImages.ps1'),[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count) { throw 'Cleanup script did not parse.' }
# Load only helper definitions, never the cleanup script's deletion body.
$helpers = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
foreach ($helper in $helpers) { Invoke-Expression $helper.Extent.Text }
$scratch = Join-Path $repo ('build/tests/cleanup-state-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $scratch
$checked = 0
function Check([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
    $script:checked++
}
function Must-Fail([scriptblock]$Action, [string]$Message) {
    $failed = $false
    try { & $Action | Out-Null } catch { $failed = $true }
    Check $failed $Message
}
function Get-CimInstance {
    [CmdletBinding()]
    param([string]$Namespace,[string]$ClassName,[string]$Filter)
    $script:queries++
    if ($script:queryMode -eq 'Error') { throw 'Synthetic permission failure' }
    if ($script:queryMode -eq 'Registered') { [pscustomobject]@{Name=$script:vmId;EnabledState=3} }
}
$script:vmId = [guid]::NewGuid().ToString()
$script:queryMode = 'Absent'; $script:queries = 0
$qemu = Join-Path $scratch 'standalone'
$null = New-Item -ItemType Directory -Path $qemu
'Complete' | Set-Content -LiteralPath (Join-Path $qemu 'stage.txt')
'synthetic credential only' | Set-Content -LiteralPath (Join-Path $qemu 'answer.clixml')
'synthetic hash' | Set-Content -LiteralPath (Join-Path $qemu 'fixture.sha256')
'{}' | Set-Content -LiteralPath (Join-Path $qemu 'monitor.json')
'synthetic media only' | Set-Content -LiteralPath (Join-Path $qemu 'system.qcow2')
Check (@(Get-CompletedLabStateArchive $qemu $scratch Qemu -Apply).Count -eq 0) 'Archived state while media remained.'
Remove-Item -LiteralPath (Join-Path $qemu 'system.qcow2')
$preview = @(Get-CompletedLabStateArchive $qemu $scratch Qemu)
Check ($preview.Count -eq 4 -and (Test-Path -LiteralPath (Join-Path $qemu 'stage.txt'))) 'Preview mutated provisioning state.'
$archived = @(Get-CompletedLabStateArchive $qemu $scratch Qemu -Apply)
Check ($archived.Count -eq 4 -and !(Test-Path -LiteralPath (Join-Path $qemu 'stage.txt'))) 'Completed QEMU stage was not retired.'
Check ((Get-Content -LiteralPath (Join-Path $archived[0].Archive 'answer.clixml') -Raw).Trim() -eq 'synthetic credential only') 'Credential archive bytes changed.'
Check ((Get-Content -LiteralPath (Join-Path $archived[0].Archive 'retirement.json') -Raw | ConvertFrom-Json).Kind -eq 'Qemu') 'Missing archive provenance.'
'Setup' | Set-Content -LiteralPath (Join-Path $qemu 'stage.txt')
Check (@(Get-CompletedLabStateArchive $qemu $scratch Qemu -Apply).Count -eq 0) 'Incomplete setup state was silently archived.'
$hyperv = Join-Path $scratch 'hyperv'
$null = New-Item -ItemType Directory -Path $hyperv
@{Id=$script:vmId;Phase='Complete'} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $hyperv 'machine.json')
'synthetic credential only' | Set-Content -LiteralPath (Join-Path $hyperv 'administrator.clixml')
$script:queryMode = 'Registered'
Must-Fail { Assert-NoRecordedHyperV $hyperv } 'A registered Off VM was treated as retired.'
Must-Fail { Get-CompletedLabStateArchive $hyperv $scratch HyperV -Apply } 'A registered VM marker was archived.'
Check (Test-Path -LiteralPath (Join-Path $hyperv 'machine.json')) 'Registered marker changed.'
$script:queryMode = 'Error'
Must-Fail { Assert-NoRecordedHyperV $hyperv } 'A failed VM identity query was treated as absence.'
$script:queryMode = 'Absent'
Assert-NoRecordedHyperV $hyperv
Check ($script:queries -ge 4) 'The recorded VM guard did not query live registration.'
'synthetic media only' | Set-Content -LiteralPath (Join-Path $hyperv 'system.vhdx')
Check (@(Get-CompletedLabStateArchive $hyperv $scratch HyperV -Apply).Count -eq 0) 'Hyper-V state archived before media removal.'
Remove-Item -LiteralPath (Join-Path $hyperv 'system.vhdx')
$archived = @(Get-CompletedLabStateArchive $hyperv $scratch HyperV -Apply)
Check ($archived.Count -eq 2 -and !(Test-Path -LiteralPath (Join-Path $hyperv 'machine.json'))) 'Retired completed Hyper-V state was not archived.'
@{Id='not-a-guid';Phase='Complete'} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $hyperv 'machine.json')
Must-Fail { Assert-NoRecordedHyperV $hyperv } 'An invalid recorded VM identity bypassed the guard.'
Must-Fail { Assert-LabBuildPath $repo $scratch } 'An archive path outside the allowed build root was accepted.'
$runnerDir = Join-Path $scratch 'active-check'
$null = New-Item -ItemType Directory -Path $runnerDir
$runnerLock = Join-Path $runnerDir 'runner.lock'
function Get-Process {
    [CmdletBinding()]
    param([int]$Id)
    if ($script:processMode -eq 'Active') { return [pscustomobject]@{Id=$Id;ProcessName='synthetic-verifier'} }
    if ($script:processMode -eq 'Unknown') { throw 'Synthetic process query permission error' }
    $failure = [Management.Automation.ErrorRecord]::new([ArgumentException]::new('Synthetic missing PID'),
        'NoProcessFoundForGivenId',[Management.Automation.ErrorCategory]::ObjectNotFound,$Id)
    $PSCmdlet.ThrowTerminatingError($failure)
}
try {
    '12345' | Set-Content -LiteralPath $runnerLock
    $script:processMode = 'Active'
    Must-Fail { Assert-NoActiveLabRunners $scratch } 'An active non-QEMU runner did not block cleanup.'
    Check (Test-Path -LiteralPath $runnerLock) 'The active runner lock was removed.'
    $script:processMode = 'Unknown'
    Must-Fail { Assert-NoActiveLabRunners $scratch } 'An unverifiable runner PID did not block cleanup.'
    $script:processMode = 'Absent'
    Assert-NoActiveLabRunners $scratch
    Check (Test-Path -LiteralPath $runnerLock) 'A proven stale lock was unexpectedly deleted.'
    'invalid lock' | Set-Content -LiteralPath $runnerLock
    Must-Fail { Assert-NoActiveLabRunners $scratch } 'A malformed runner lock was treated as stale.'
    '' | Set-Content -LiteralPath $runnerLock
    Must-Fail { Assert-NoActiveLabRunners $scratch } 'An empty runner lock was treated as stale.'
} finally {
    # This synthetic lock is test data, not a live lease. Preserve its bytes
    # under a distinct name so running these tests cannot block actual cleanup.
    if (Test-Path -LiteralPath $runnerLock) {
        Move-Item -LiteralPath $runnerLock -Destination (Join-Path $runnerDir 'synthetic-runner.lock.txt')
    }
}
foreach ($name in @('image-consumer.lock','runner-linux.lock')) {
    $linuxLock = Join-Path $runnerDir $name
    try {
        # Windows reports every queried PID absent here. Linux leases must
        # still block cleanup and remain available to their actual owner.
        @{pid=2147483647;namespace='Linux'} | ConvertTo-Json | Set-Content -LiteralPath $linuxLock
        $script:processMode = 'Absent'
        Must-Fail { Assert-NoActiveLabRunners $scratch } "Linux lease $name was checked as a Windows PID."
        Check (Test-Path -LiteralPath $linuxLock) "Linux lease $name was removed."
    } finally {
        if (Test-Path -LiteralPath $linuxLock) {
            Move-Item -LiteralPath $linuxLock -Destination (Join-Path $runnerDir ($name + '.synthetic.txt'))
        }
    }
}
Write-Output "$checked cleanup-state checks passed; no actual VM/images/credentials touched. Scratch: $scratch"
