# Runs only in the isolated QEMU guest; its target is a generated 64 MiB GPT partition.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'The formatting workload requires the disposable QEMU guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$payload = $dvd.DriveLetter + ':\Ext4Lab'
foreach ($name in 'native_format.py','native_sparse_reads.py','read_fixture.py','native_geometry.py') {
    Copy-Item -LiteralPath (Join-Path $payload $name) -Destination $dir -Force
}
$options = Get-Content -LiteralPath (Join-Path $payload 'native-write-options.json') -Raw | ConvertFrom-Json
$python = Join-Path $dir 'python\python.exe'
$ctl = Join-Path $dir 'package\ext4ctl.exe'
function Invoke-Ctl {
    & $ctl @args
    if ($LASTEXITCODE) { throw "Native ext4 control returned $LASTEXITCODE." }
}
function Invoke-Workload {
    & $env:ComSpec /d /c "$python $dir\native_format.py $args 2>&1"
    if ($LASTEXITCODE) { throw "Native format application check returned $LASTEXITCODE." }
}
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1) { throw 'Expected exactly the generated 66 MiB disposable disk.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$partition = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.Offset -eq 1MB -and $_.Size -eq 64MB })
if ($partition.Count -ne 1 -or $partition[0].Offset -ne 1MB -or $partition[0].Size -ne 64MB -or
    $disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne $options.Physical) {
    throw 'Unexpected disposable format target geometry.'
}
$id = ([guid]$partition[0].Guid).ToString('B')
$raw = '\\?\GLOBALROOT\Device\Harddisk' + $disk[0].Number + '\Partition' + $partition[0].PartitionNumber
$disk[0] | Format-List Number,LogicalSectorSize,PhysicalSectorSize,Size,IsOffline,IsReadOnly
& $env:ComSpec /d /c "$python $dir\native_geometry.py $($disk[0].Number) $($partition[0].PartitionNumber) 2>&1"
if ($LASTEXITCODE) { throw 'The guest storage geometry query failed.' }
if ($options.Mode -eq 'Diagnostic') {
    Start-Service Ext2Fsd
    Start-Service Ext4Mount
    (Get-Service Ext4Mount).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    Invoke-Ctl volumes list
    Invoke-Ctl mount --partition-id $id --letter R --read-write
    Invoke-Workload 'probe R:\'
    Invoke-Ctl unmount 'R:'
    return
} elseif ($options.Mode -in 'Format','RefuseNoncanonical') {
    if ($Phase -ne 'Initial' -or (Get-Service Ext2Fsd -ErrorAction SilentlyContinue)) {
        throw 'Initial formatting requires a fresh disposable Windows overlay.'
    }
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
        if ($LASTEXITCODE) { throw 'Could not trust the disposable certificate.' }
    }
    & "$dir\package\Install-Ext4.ps1"
    if ($LASTEXITCODE) { throw 'Could not install the disposable native driver.' }
    if ($options.Mode -eq 'RefuseNoncanonical') {
        Invoke-Workload "noncanonical-refusal R:\ --ctl $ctl --guid $id"
        return
    }
    & bcdedit.exe /set '{current}' bootstatuspolicy IgnoreAllFailures
    if ($LASTEXITCODE) { throw 'Could not configure the disposable power-cut guest.' }
    & bcdedit.exe /set '{current}' recoveryenabled No
    if ($LASTEXITCODE) { throw 'Could not disable disposable guest recovery UI.' }
    $systemPartition = @(Get-Partition | Where-Object IsBoot)
    if ($systemPartition.Count -ne 1) { throw 'Expected one Windows system partition for refusal testing.' }
    $systemId = ([guid]$systemPartition[0].Guid).ToString('B')
    Invoke-Workload "refusals R:\ --ctl $ctl --guid $id --device $raw --system-guid $systemId"
    # First create a real Windows-recognised data filesystem on this private partition.
    # Formatting back to Linux Data must restore the original GPT type, GUID and extent.
    if ([IO.DriveInfo]::GetDrives().Name -contains 'T:\') { throw 'The disposable NTFS drive letter is already in use.' }
    if ($partition[0].GptType -ne '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}') { throw 'Expected a prepared Microsoft Basic Data target before NTFS setup.' }
    # Windows may assign a letter immediately when the GPT type becomes Basic Data.
    Set-Partition -DiskNumber $disk[0].Number -PartitionNumber $partition[0].PartitionNumber -NewDriveLetter T
    $ntfs = Format-Volume -DriveLetter T -FileSystem NTFS -NewFileSystemLabel OLDFORMAT -Force -Confirm:$false
    if ($ntfs.FileSystem -ne 'NTFS' -or !(Test-Path 'T:\')) { throw 'Could not create the disposable Windows-readable NTFS data volume.' }
    Invoke-Workload "ntfs-refusal T:\ --ctl $ctl --guid $id"
    Write-Output 'FORMAT_WINDOWS_PREEXISTING_NTFS_OK'
    Invoke-Workload "outside T:\ --device \\.\PhysicalDrive$($disk[0].Number)"
    Invoke-Ctl format --partition-id $id --label WINFORMAT --confirm-partition $id
    Invoke-Ctl mount --partition-id $id --letter R --read-write
    Invoke-Workload "write R:\ --ctl $ctl"
    Invoke-Workload "mounted-refusal R:\ --ctl $ctl --guid $id"
} else {
    if ($Phase -ne 'AfterRestart') { throw 'Expected the installed Windows guest after a Linux handoff.' }
    Start-Service Ext2Fsd
    Start-Service Ext4Mount
    (Get-Service Ext4Mount).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    Invoke-Ctl mount --partition-id $id --letter R --read-write
    if ($options.Mode -eq 'DirtyCut') {
        Invoke-Workload 'dirty R:\'
        Write-Output 'EXT4LAB POWER_CUT_READY'
        Start-Sleep -Seconds 600
        throw 'The host failed to cut power at the acknowledged write boundary.'
    }
    if ($options.Mode -ne 'Return') { throw 'Unknown native formatting stage.' }
    $workload = 'return R:\'
    if ($options.CleanOnly) { $workload += ' --clean-only' }
    Invoke-Workload $workload
}
Invoke-Ctl unmount 'R:'
Write-Output "FORMAT_WINDOWS_$($options.Mode.ToUpper())_OK"
