# Lightweight tests: only tiny mock files and mocked Hyper-V/storage commands.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'HyperV-Artifacts.ps1')
$repo=(Get-Item -LiteralPath (Join-Path $PSScriptRoot '../..')).FullName
$testRoot=Join-Path $repo ('build/tests/hyperv-cleanup-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $testRoot -Force
$checks=0; $cases=0
function Check([bool]$Value,[string]$Message) { if (!$Value) { throw $Message }; $script:checks++ }
function Get-VM { [CmdletBinding()]param($Id) if ($Id) { $found=@($script:machines | Where-Object Id -eq $Id); if (!$found.Count) { throw 'Mock VM not found' }; $found } else { $script:machines } }
function Get-VMHardDiskDrive { [CmdletBinding()]param($VM,$VMSnapshot) if ($VMSnapshot) { $VMSnapshot.Disks } else { $VM.Disks } }
function Get-VMDvdDrive { [CmdletBinding()]param($VM,$VMSnapshot) if ($VMSnapshot) { $VMSnapshot.Dvds } else { $VM.Dvds } }
function Get-VMSnapshot { [CmdletBinding()]param($VM) if ($VM.Id -eq $script:id) { $script:snapshots } }
function Get-VMNetworkAdapter { [CmdletBinding()]param($VM) [pscustomobject]@{SwitchName=$VM.SwitchName} }
function Get-VHD { [CmdletBinding()]param($Path) [pscustomobject]@{ParentPath=$script:parents[$Path]} }
function Get-DiskImage { [CmdletBinding()]param($ImagePath) [pscustomobject]@{Attached=($ImagePath -in $script:mounted)} }
function Stop-VM { [CmdletBinding()]param($VM,[switch]$TurnOff,[switch]$Force) $script:stopped += $VM.Id; if ($script:stopFails) { throw 'Mock shutdown busy' }; $VM.State='Off' }
function Remove-VM { [CmdletBinding()]param($VM,[switch]$Force) $script:removed += $VM.Id; $script:machines=@($script:machines | Where-Object Id -ne $VM.Id) }
function Mock-Image([string]$Name,[switch]$Unowned) {
    $path=Join-Path $script:lab $Name
    [IO.File]::WriteAllText($path,'tiny mock; not disk media')
    if (!$Unowned) { Add-HyperVOwnedImage $script:caseRoot $script:id $path }
    $path
}
function Begin-Case([string]$Name) {
    $script:caseRoot=Join-Path $testRoot $Name; $script:lab=Join-Path $script:caseRoot 'build/vm'
    $null=New-Item -ItemType Directory -Path $script:lab,(Join-Path $script:caseRoot 'Ext4Fsd'),(Join-Path $script:caseRoot 'build/downloads'),(Join-Path $script:caseRoot 'build/tests') -Force
    [IO.File]::WriteAllText((Join-Path $script:caseRoot 'Ext4Fsd/Ext4Fsd.vcxproj'),'mock checkout')
    $script:id=[guid]::NewGuid(); $script:marker=Join-Path $script:lab 'machine.json'
    @{Id=$script:id;Name='Ext4Win-Lab';CheckoutRoot=$script:caseRoot;Phase='Complete';OwnedImages=@();FixturePartitionHash=(('AA-'*31)+'AA')} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:marker
    $script:system=Mock-Image 'system.vhdx'; $script:fixture=Mock-Image 'fixture.vhd'; $script:spacer=Mock-Image 'spacer.vhdx'; $script:answer=Mock-Image 'answer.iso'
    foreach ($name in 'administrator.clixml','status.json','evidence.log','hash-report.json') { [IO.File]::WriteAllText((Join-Path $script:lab $name),'evidence') }
    $script:iso=Join-Path $script:caseRoot 'build/downloads/windows-server-2025-evaluation-en-us.iso'; [IO.File]::WriteAllText($script:iso,'shared mock input')
    $script:input=Join-Path $script:caseRoot 'build/tests/ext4-native.vhd'; [IO.File]::WriteAllText($script:input,'shared mock input')
    $script:vm=[pscustomobject]@{Id=$script:id;Name='Ext4Win-Lab';Generation=2;State='Off';Path=$script:lab;ConfigurationLocation=$script:lab;CheckpointFileLocation=$script:lab;SmartPagingFilePath=$script:lab;SwitchName=$null;Disks=@(@{Path=$script:system},@{Path=$script:fixture},@{Path=$script:spacer});Dvds=@(@{Path=$script:iso},@{Path=$script:answer})}
    $script:machines=@($script:vm);$script:parents=@{};$script:mounted=@();$script:snapshots=@();$script:stopped=@();$script:removed=@();$script:stopFails=$false
    $script:cases++
}
try {
    Begin-Case 'success'
    $backup=Mock-Image ('system-before-retry-'+[guid]::NewGuid().ToString('N')+'.vhdx')
    $unowned=Mock-Image ('system-before-retry-'+[guid]::NewGuid().ToString('N')+'.vhdx') -Unowned
    $r=Complete-HyperVTestArtifacts $caseRoot $id
    Check ($r.Policy -eq 'removed' -and $removed.Count -eq 1) 'Verified completed guest was not retired.'
    foreach ($p in $system,$fixture,$spacer,$answer,$backup) { Check (!(Test-Path -LiteralPath $p)) 'Owned image retained after successful cleanup.' }
    foreach ($p in $iso,$input,$unowned,(Join-Path $lab 'evidence.log'),(Join-Path $lab 'hash-report.json')) { Check (Test-Path -LiteralPath $p) 'Shared input or evidence was removed.' }
    Check (!(Test-Path -LiteralPath $marker) -and (Test-Path -LiteralPath (Join-Path $r.StateArchive 'machine.json'))) 'Completed marker was not archived.'

    Begin-Case 'keep'
    $r=Complete-HyperVTestArtifacts $caseRoot $id -KeepImages
    Check ($r.Policy -eq 'kept' -and !$removed.Count -and (Test-Path -LiteralPath $system) -and (Test-Path -LiteralPath $marker)) '-KeepImages failed.'

    Begin-Case 'busy'
    $held=[IO.File]::Open($system,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try { $r=Complete-HyperVTestArtifacts $caseRoot $id } finally { $held.Dispose() }
    Check ($r.Policy -eq 'retained' -and !$removed.Count -and (Test-Path -LiteralPath $marker)) 'Busy guest was made non-resumable.'
    Check ((Complete-HyperVTestArtifacts $caseRoot $id).Policy -eq 'removed') 'Cleanup did not resume after the image was released.'

    Begin-Case 'mounted'
    $script:mounted=@($fixture)
    Check ((Complete-HyperVTestArtifacts $caseRoot $id).Policy -eq 'retained' -and !$removed.Count) 'Mounted image was removed.'

    Begin-Case 'foreign-parent'
    $foreign=Join-Path $caseRoot 'foreign.vhdx';[IO.File]::WriteAllText($foreign,'foreign mock')
    $other=[pscustomobject]@{Id=[guid]::NewGuid();Name='User VM';State='Running';Disks=@(@{Path=$foreign});Dvds=@()}
    $script:machines += $other; $script:parents[$foreign]=$system
    $r=Complete-HyperVTestArtifacts $caseRoot $id
    Check ($r.Policy -eq 'retained' -and !$removed.Count -and (Test-Path -LiteralPath $foreign)) 'Foreign parent reference was ignored.'

    Begin-Case 'failed-guest'
    $vm.State='Running'
    $r=Complete-HyperVTestArtifacts $caseRoot $id -TerminalFailure -OwnsNewGuest
    Check ($r.Policy -eq 'removed' -and $stopped.Count -eq 1 -and $stopped[0] -eq $id) 'Terminal failure did not close only the owned guest.'

    Begin-Case 'shutdown-busy'
    $vm.State='Running';$script:stopFails=$true
    $r=Complete-HyperVTestArtifacts $caseRoot $id -TerminalFailure -OwnsNewGuest
    Check ($r.Policy -eq 'retained' -and !$removed.Count -and (Test-Path -LiteralPath $system) -and (Test-Path -LiteralPath $marker)) 'Unconfirmed shutdown removed resumable state.'

    Begin-Case 'changed-attachment'
    $vm.Disks += @{Path=$input};$vm.State='Running'
    $r=Complete-HyperVTestArtifacts $caseRoot $id -TerminalFailure -OwnsNewGuest
    Check ($r.Policy -eq 'retained' -and !$removed.Count -and !$stopped.Count) 'Unexpected attachment allowed a guest mutation.'

    Begin-Case 'failed-resume'
    $vm.State='Running'
    $r=Complete-HyperVTestArtifacts $caseRoot $id -TerminalFailure
    Check ($r.Policy -eq 'retained' -and !$removed.Count -and !$stopped.Count -and (Test-Path -LiteralPath $marker)) 'A failed resume acquired cleanup custody.'

    Begin-Case 'wrong-guest'
    $vm.Name='User VM';$vm.State='Running'
    $r=Complete-HyperVTestArtifacts $caseRoot $id -TerminalFailure -OwnsNewGuest
    Check ($r.Policy -eq 'retained' -and !$removed.Count -and !$stopped.Count) 'A renamed guest was stopped or removed.'

    Begin-Case 'no-final-digest'
    $record=Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    $record.Phase='Restore';$record.FixturePartitionHash=''
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $marker
    Check ((Complete-HyperVTestArtifacts $caseRoot $id).Policy -eq 'retained' -and !$removed.Count) 'Images were removed before final verification.'

    Begin-Case 'unrelated-guest'
    $foreign=Join-Path $caseRoot 'user.vhdx';[IO.File]::WriteAllText($foreign,'foreign mock')
    $other=[pscustomobject]@{Id=[guid]::NewGuid();Name='User VM';State='Running';Disks=@(@{Path=$foreign});Dvds=@()}
    $script:machines += $other;$vm.State='Running'
    $r=Complete-HyperVTestArtifacts $caseRoot $id -TerminalFailure -OwnsNewGuest
    Check ($r.Policy -eq 'removed' -and $stopped.Count -eq 1 -and $stopped[0] -eq $id -and $machines.Count -eq 1 -and $machines[0].Id -eq $other.Id -and $other.State -eq 'Running' -and (Test-Path -LiteralPath $foreign)) 'Cleanup changed an unrelated guest.'

    Begin-Case 'checkpoint'
    $script:snapshots=@([pscustomobject]@{Disks=@();Dvds=@()})
    Check ((Complete-HyperVTestArtifacts $caseRoot $id).Policy -eq 'retained' -and !$removed.Count) 'Checkpoint ownership was assumed.'

    Begin-Case 'replaced'
    $record=Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    $record.OwnedImages[0].CreatedUtc=[DateTime]::UtcNow.AddDays(-1).ToString('o')
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $marker
    Check ((Complete-HyperVTestArtifacts $caseRoot $id).Policy -eq 'retained' -and !$removed.Count) 'Replaced image identity was ignored.'

    Begin-Case 'escape'
    $record=Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    $record.OwnedImages[0].Name='../../user.vhdx'
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $marker
    Check ((Complete-HyperVTestArtifacts $caseRoot $id).Policy -eq 'retained' -and !$removed.Count) 'Escaping ownership entry allowed cleanup.'

    Begin-Case 'save-step'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Invoke-HyperVTest.ps1'),[ref]$tokens,[ref]$errors)
    Check (!$errors.Count) 'Harness syntax is invalid.'
    $definition=$ast.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Save-Step'},$true)
    . ([scriptblock]::Create($definition.Extent.Text))
    Save-Step 'Complete' (('BB-'*31)+'BB')
    $saved=Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    Check ($saved.OwnedImages.Count -eq 4 -and $saved.CheckoutRoot -eq $caseRoot -and $saved.FixturePartitionHash.StartsWith('BB-')) 'Progress checkpoint dropped image ownership.'
    Write-Output "Hyper-V cleanup mocks passed: $cases cases, $checks assertions; no VM or storage cmdlet ran."
} finally {
    $resolved=(Resolve-Path -LiteralPath $testRoot).Path
    $allowed=[IO.Path]::GetFullPath((Join-Path $repo 'build/tests'))+'\'
    if (!$resolved.StartsWith($allowed,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'hyperv-cleanup-*') { throw 'Unexpected mock cleanup path.' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
