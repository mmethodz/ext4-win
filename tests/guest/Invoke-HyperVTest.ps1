#requires -RunAsAdministrator
#requires -Modules Hyper-V
[CmdletBinding()]
param([switch]$AcceptEvaluationTerms, [switch]$RetrySetup, [int]$PreviousRunnerId, [switch]$RetestDelayedArrival,
      [switch]$KeepImages)
$ErrorActionPreference = 'Stop'
$root = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../..')).FullName
$lab = (Get-Item -LiteralPath (Join-Path $root 'build/vm')).FullName
$iso = Join-Path $root 'build/downloads/windows-server-2025-evaluation-en-us.iso'
$marker = Join-Path $lab 'machine.json'
$stateFile = Join-Path $lab 'status.json'
$credentialFile = Join-Path $lab 'administrator.clixml'
$answer = Join-Path $lab 'answer.iso'
$systemDisk = Join-Path $lab 'system.vhdx'
$fixture = Join-Path $lab 'fixture.vhd'
$spacer = Join-Path $lab 'spacer.vhdx'
$phase = 'Initializing'
. (Join-Path $PSScriptRoot 'HyperV-Artifacts.ps1')
$null = Assert-HyperVLabPath $root $lab
$cleanupVmId = [guid]::Empty
$testCompleted = $false
$failureCleanupOwned = $false
# A resumed harness must not compete with an outstanding owner of this guest.
$lockPath = Assert-HyperVLabPath $root (Join-Path $lab 'hyperv-run.lock')
$runLock = [IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
function Set-Phase([string]$Name, [string]$Detail = '') {
    $script:phase = $Name
    @{Phase=$Name; Detail=$Detail; Time=[DateTime]::UtcNow.ToString('o')} |
        ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding UTF8
    Write-Output "$Name $Detail"
}
function Assert-LabMachine($Machine) {
    if ($Machine.Name -ne 'Ext4Win-Lab' -or
        $Machine.Id -ne [guid](Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json).Id) {
        throw 'Unexpected Hyper-V machine identity.'
    }
    $drives = @(Get-VMHardDiskDrive -VM $Machine)
    if ($systemDisk -notin $drives.Path) { throw 'The lab system disk is missing.' }
    foreach ($drive in $drives) {
        if (!$drive.Path -or $drive.Path -notin $systemDisk,$fixture,$spacer) { throw 'Unexpected disk attached to the lab VM.' }
    }
    if (Get-VMNetworkAdapter -VM $Machine | Where-Object SwitchName) { throw 'The guest must be disconnected from the network.' }
}
function Connect-Lab {
    $deadline = [DateTime]::UtcNow.AddMinutes(25)
    do {
        $connect = $null
        try {
            $connect = New-PSSession -VMId $vm.Id -Credential $credential -ErrorAction Stop
            $ready = Invoke-Command -Session $connect {
                $env:ComputerName -eq 'EXT4LAB' -and (Get-ItemProperty 'HKLM:\SYSTEM\Setup').SystemSetupInProgress -eq 0
            }
            if ($ready) { return $connect }
        } catch { $connectError = $_.Exception.Message }
        if ($connect) { Remove-PSSession $connect }
        Start-Sleep -Seconds 8
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "PowerShell Direct could not reach the installed guest. $connectError"
}
function Start-Setup {
    if (!$AcceptEvaluationTerms) { throw 'Unattended installation requires authorization to accept the evaluation terms.' }
    foreach ($item in $answer,$systemDisk,$credentialFile) {
        if (Test-Path -LiteralPath $item) { throw "Preexisting lab artifact requires review: $item" }
    }
    if (Get-VM -Name Ext4Win-Lab -ErrorAction SilentlyContinue) { throw 'An existing VM has the requested name.' }
    $secret = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $script:credential = [PSCredential]::new('EXT4LAB\Administrator', $secret)
    $credential | Export-Clixml -LiteralPath $credentialFile
    & (Join-Path $PSScriptRoot 'New-AnswerMedia.ps1') -Credential $credential -Destination $answer
    $script:vm = New-VM -Name Ext4Win-Lab -Generation 2 -MemoryStartupBytes 8GB -Path $lab -NewVHDPath $systemDisk -NewVHDSizeBytes 48GB
    @{Id=$vm.Id; Name='Ext4Win-Lab'; CheckoutRoot=$root; Phase='Setup'; OwnedImages=@()} |
        ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $marker -Encoding UTF8
    $script:cleanupVmId = $vm.Id
    Add-HyperVOwnedImage $root $vm.Id $systemDisk
    Add-HyperVOwnedImage $root $vm.Id $answer
    Assert-LabMachine $vm
    $script:failureCleanupOwned = $true
    Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes 8GB
    Set-VM -VM $vm -ProcessorCount 2 -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    $dvd = Add-VMDvdDrive -VM $vm -Path $iso -Passthru
    $null = Add-VMDvdDrive -VM $vm -Path $answer -Passthru
    Set-VMFirmware -VM $vm -EnableSecureBoot Off -BootOrder @((Get-VMHardDiskDrive -VM $vm),$dvd)
    Start-Installer
}
function Start-Installer {
    Set-Phase 'Installing Windows' 'DVD setup has only the newly created guest OS disk.'
    Start-VM -VM $vm
    $guestSystem = Get-CimInstance -Namespace root/virtualization/v2 -ClassName Msvm_ComputerSystem -Filter "Name='$($vm.Id)'"
    $keyboard = Get-CimAssociatedInstance -InputObject $guestSystem -ResultClassName Msvm_Keyboard
    foreach ($i in 1..8) {
        Start-Sleep -Milliseconds 650
        if ($keyboard) { $null = Invoke-CimMethod -InputObject $keyboard -MethodName TypeKey -Arguments @{keyCode=[uint32]32} }
    }
}
function Restart-FailedSetup {
    if (!$AcceptEvaluationTerms -or $record.Phase -ne 'Setup') { throw 'Retry requires an authorized lab setup in progress.' }
    Assert-LabMachine $vm
    $drives = @(Get-VMHardDiskDrive -VM $vm)
    $dvds = @(Get-VMDvdDrive -VM $vm)
    if ($drives.Count -ne 1 -or $drives[0].Path -ne $systemDisk -or $dvds.Count -ne 2 -or
        $iso -notin $dvds.Path -or $answer -notin $dvds.Path) { throw 'Unexpected installation media.' }
    $prior = $null
    if ($PreviousRunnerId -and $PreviousRunnerId -ne $PID) {
        $entry = Get-CimInstance Win32_Process -Filter "ProcessId=$PreviousRunnerId"
        if ($entry -and $entry.Name -eq 'powershell.exe' -and $entry.CommandLine.Contains($PSCommandPath)) {
            $prior = Get-Process -Id $PreviousRunnerId -ErrorAction SilentlyContinue
        }
    }
    $backup = Join-Path $lab ('system-before-retry-' + [guid]::NewGuid().ToString('N') + '.vhdx')
    $null = Assert-HyperVTestImage $root $vm.Id $systemDisk
    if (Test-Path -LiteralPath $backup) { throw 'Retry backup already exists.' }
    if ((Split-Path -LiteralPath (Resolve-Path -LiteralPath $systemDisk).Path) -ne $lab -or
        (Split-Path -LiteralPath $backup) -ne $lab) { throw 'Unexpected lab disk path.' }
    if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
    Remove-VMHardDiskDrive -VMHardDiskDrive $drives[0]
    Rename-Item -LiteralPath $systemDisk -NewName ([IO.Path]::GetFileName($backup))
    Add-HyperVOwnedImage $root $vm.Id $backup
    $null = New-VHD -Path $systemDisk -SizeBytes 48GB -Dynamic
    Add-HyperVOwnedImage $root $vm.Id $systemDisk -Replace
    Add-VMHardDiskDrive -VM $vm -Path $systemDisk -ControllerType SCSI -ControllerNumber $drives[0].ControllerNumber -ControllerLocation $drives[0].ControllerLocation
    Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes 8GB
    Set-VMProcessor -VM $vm -Count 2
    $dvd = $dvds | Where-Object Path -eq $iso
    Set-VMFirmware -VM $vm -BootOrder @((Get-VMHardDiskDrive -VM $vm),$dvd)
    Start-Installer
    if ($prior) { $prior.WaitForExit() }
}
function Save-Step([string]$Step, [string]$FixtureHash = '') {
    $saved = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    if ([guid]$saved.Id -ne $vm.Id) { throw 'The saved guest identity changed.' }
    $saved.Phase = $Step
    if ($FixtureHash) { $saved | Add-Member -NotePropertyName FixturePartitionHash -NotePropertyValue $FixtureHash -Force }
    $saved | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $marker -Encoding UTF8
}
function Install-Payload($Session) {
    $guestDir = 'C:\Ext4Lab'
    Invoke-Command -Session $Session { $null = [IO.Directory]::CreateDirectory('C:\Ext4Lab\package') }
    foreach ($name in 'Ext2Fsd.inf','Ext2Fsd.sys','Ext2Fsd.cat','ext4ctl.exe','Install-Ext4.ps1') {
        Copy-Item -LiteralPath (Join-Path $lab "package\$name") -Destination "$guestDir\package\$name" -ToSession $Session
    }
    foreach ($path in (Join-Path $lab 'python.zip'), (Join-Path $lab 'guest-signing.cer'),
                      (Join-Path $PSScriptRoot '../read_fixture.py'), (Join-Path $PSScriptRoot 'Test-MountedVolume.ps1')) {
        Copy-Item -LiteralPath $path -Destination $guestDir -ToSession $Session
    }
    Invoke-Command -Session $Session {
        if ($env:COMPUTERNAME -ne 'EXT4LAB') { throw 'Expected the test guest.' }
        Expand-Archive -LiteralPath 'C:\Ext4Lab\python.zip' -DestinationPath 'C:\Ext4Lab\python' -Force
        & bcdedit.exe /set '{current}' testsigning on
        if ($LASTEXITCODE) { throw 'Failed enabling test signing in the guest.' }
    }
}
function Stop-Lab {
    Assert-LabMachine $vm
    if ((Get-VM -Id $vm.Id).State -ne 'Off') { Stop-VM -VM $vm -ErrorAction Stop }
    if ((Get-VM -Id $vm.Id).State -ne 'Off') { throw 'Guest shutdown did not complete.' }
}
function Get-FixturePartitionHash([string]$Path) {
    $file = [IO.File]::OpenRead($Path)
    $digest = [Security.Cryptography.SHA256]::Create()
    try {
        if ($file.Length -ne 69632512) { throw 'Unexpected disposable VHD size.' }
        $file.Position = 1MB
        $buffer = New-Object byte[] 1MB
        $left = 64MB
        while ($left -gt 0) {
            $count = $file.Read($buffer, 0, [Math]::Min($left, $buffer.Length))
            if ($count -eq 0) { throw 'Incomplete ext4 fixture partition.' }
            $null = $digest.TransformBlock($buffer, 0, $count, $buffer, 0)
            $left -= $count
        }
        $null = $digest.TransformFinalBlock($buffer, 0, 0)
        [BitConverter]::ToString($digest.Hash)
    } finally { $digest.Dispose(); $file.Dispose() }
}
$transcript = if ($RetrySetup) { 'guest-setup-retry.log' } else { 'guest-run.log' }
Start-Transcript -Path (Join-Path $lab $transcript) -Append | Out-Null
try {
    if ($RetrySetup -and $RetestDelayedArrival) { throw 'Choose either setup retry or delayed-arrival retest.' }
    if (($RetrySetup -or $RetestDelayedArrival) -and !(Test-Path -LiteralPath $marker)) { throw 'Retry/retest requires an existing recorded guest.' }
    $null = Get-Item -LiteralPath $iso
    if (!(Test-Path -LiteralPath $marker)) { Start-Setup }
    $record = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    $vm = Get-VM -Id ([guid]$record.Id)
    $credential = Import-Clixml -LiteralPath $credentialFile
    Assert-LabMachine $vm
    if ($RetrySetup -and (!$AcceptEvaluationTerms -or $record.Phase -ne 'Setup')) { throw 'Retry requires an authorized lab setup in progress.' }
    if ($RetestDelayedArrival -and $record.Phase -ne 'Restore') { throw 'A delayed-arrival retest needs the enrolled, renumbered lab VM.' }
    $cleanupVmId = $vm.Id
    if ($RetrySetup) {
        Restart-FailedSetup
        $record = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    }
    if ($RetestDelayedArrival) {
        if ($record.Phase -ne 'Restore') { throw 'A delayed-arrival retest needs the enrolled, renumbered lab VM.' }
        Set-Phase 'Updating the guest arrival service'
        if ((Get-VM -Id $vm.Id).State -eq 'Off') { Start-VM -VM $vm }
        $session = Connect-Lab
        try {
            Install-Payload $session
            Invoke-Command -Session $session {
                if ($env:COMPUTERNAME -ne 'EXT4LAB' -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine') {
                    throw 'Package update requires the Hyper-V lab guest.'
                }
                Stop-Service Ext4Mount
                Add-Type -Namespace Ext4Lab -Name Setup -MemberDefinition @'
[DllImport("newdev.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
public static extern bool DiInstallDriverW(IntPtr parent, string inf, uint flags, out bool reboot);
'@
                $reboot = $false
                if (![Ext4Lab.Setup]::DiInstallDriverW([IntPtr]::Zero, 'C:\Ext4Lab\package\Ext2Fsd.inf', 2, [ref]$reboot)) {
                    throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
                }
                & 'C:\Ext4Lab\Test-MountedVolume.ps1' PrepareDelayedArrival
            }
        } finally { Remove-PSSession $session }
        Stop-Lab
    }
    if ($record.Phase -eq 'Complete') {
        $finalHash = Get-FixturePartitionHash $fixture
        if ($finalHash -ne (Get-FixturePartitionHash (Join-Path $root 'build/tests/ext4-native.vhd'))) { throw 'The read-only guest changed the ext4 partition.' }
        Save-Step 'Complete' $finalHash
        Set-Phase 'Complete'; $testCompleted=$true; return
    }
    if ($record.Phase -eq 'Setup') {
        Set-Phase 'Waiting for installed Windows'
        if ((Get-VM -Id $vm.Id).State -eq 'Off') { Start-VM -VM $vm }
        $session = Connect-Lab
        try {
            Invoke-Command -Session $session { Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' ProductName }
            Set-Phase 'Staging signed guest package'
            Install-Payload $session
        } finally { Remove-PSSession $session }
        Stop-Lab
        Save-Step 'Attach'
    }
    if ((Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json).Phase -eq 'Attach') {
        Stop-Lab
        Get-VMDvdDrive -VMName $vm.Name | Remove-VMDvdDrive
        # Retire the owned answer media with the guest after all checks; the
        # shared evaluation ISO and source fixture are never cleanup targets.
        $source = Join-Path $root 'build/tests/ext4-native.vhd'
        if (!(Test-Path -LiteralPath $fixture)) { [IO.File]::Copy($source, $fixture) }
        if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $fixture).Hash) { throw 'The fixture copy differs from its source.' }
        Add-HyperVOwnedImage $root $vm.Id $fixture
        if ($fixture -notin (Get-VMHardDiskDrive -VMName $vm.Name).Path) {
            # Use distinct data slots and a fresh VM query after removing the DVDs.
            Add-VMHardDiskDrive -VMName $vm.Name -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 8 -Path $fixture
        }
        Assert-LabMachine (Get-VM -Id $vm.Id)
        Save-Step 'Mount'
    }
    $step = (Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json).Phase
    if ($step -eq 'Mount') {
        Set-Phase 'Testing native mount and accounts'
        if ((Get-VM -Id $vm.Id).State -eq 'Off') { Start-VM -VM $vm }
        $session = Connect-Lab
        try {
            Invoke-Command -Session $session {
                if (!(Test-Path -LiteralPath 'C:\Ext4Lab\mounted-fixture.json')) { & 'C:\Ext4Lab\Test-MountedVolume.ps1' Initial }
            }
        } finally { Remove-PSSession $session }
        Stop-Lab
        Save-Step 'Renumber'
    }
    if ((Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json).Phase -eq 'Renumber') {
        Set-Phase 'Rebooting with changed disk order'
        Stop-Lab
        Get-VMHardDiskDrive -VMName $vm.Name | Where-Object { $_.Path -eq $fixture -and $_.ControllerLocation -ne 9 } | Remove-VMHardDiskDrive
        if (!(Test-Path -LiteralPath $spacer)) {
            $null = New-VHD -Dynamic -Path $spacer -SizeBytes 16MB
            Add-HyperVOwnedImage $root $vm.Id $spacer
        } else { $null = Assert-HyperVTestImage $root $vm.Id $spacer }
        if ($spacer -notin (Get-VMHardDiskDrive -VMName $vm.Name).Path) {
            Add-VMHardDiskDrive -VMName $vm.Name -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 8 -Path $spacer
        }
        if ($fixture -notin (Get-VMHardDiskDrive -VMName $vm.Name).Path) {
            Add-VMHardDiskDrive -VMName $vm.Name -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 9 -Path $fixture
        }
        Assert-LabMachine (Get-VM -Id $vm.Id)
        Save-Step 'Restore'
    }
    Set-Phase 'Testing Mount Manager after reboot'
    if ((Get-VM -Id $vm.Id).State -eq 'Off') { Start-VM -VM $vm }
    $session = Connect-Lab
    try { Invoke-Command -Session $session {
        $service = Get-CimInstance Win32_Service -Filter "Name='Ext4Mount'"
        $path = [Environment]::ExpandEnvironmentVariables($service.PathName.Trim('"'))
        if ($path.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
            $path = Join-Path $env:SystemRoot $path.Substring(12)
        }
        if ((Get-FileHash -LiteralPath $path).Hash -ne (Get-FileHash -LiteralPath 'C:\Ext4Lab\package\ext4ctl.exe').Hash) {
            throw 'Windows is running a different arrival service build.'
        }
        & 'C:\Ext4Lab\Test-MountedVolume.ps1' AfterRestart
    } }
    finally { Remove-PSSession $session }
    Stop-Lab
    $finalHash = Get-FixturePartitionHash $fixture
    if ($finalHash -ne (Get-FixturePartitionHash (Join-Path $root 'build/tests/ext4-native.vhd'))) {
        throw 'The read-only guest changed the ext4 partition.'
    }
    Save-Step 'Complete' $finalHash
    Set-Phase 'Complete'
    $testCompleted=$true
} catch {
    $reason = "$phase - $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    Set-Phase 'Failed' $reason
    throw
} finally {
    try {
        Stop-Transcript | Out-Null
        if ($cleanupVmId -ne [guid]::Empty) {
            try {
                $cleanup = Complete-HyperVTestArtifacts $root $cleanupVmId -KeepImages:$KeepImages -TerminalFailure:(!$testCompleted) -OwnsNewGuest:$failureCleanupOwned
                if ($cleanup.Policy -eq 'retained') { Write-Warning "Hyper-V media retained: $($cleanup.Reason)" }
                elseif ($cleanup.Policy -eq 'removed') { Write-Output 'Retired the disposable guest and removed its owned test images; logs and hashes remain.' }
            } catch { Write-Warning "Hyper-V cleanup retained its remaining state: $($_.Exception.Message)" }
        }
    } finally { $runLock.Dispose() }
}
