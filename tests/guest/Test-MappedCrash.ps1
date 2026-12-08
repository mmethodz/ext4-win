# Invoked only by the disposable guest's existing startup task.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'The mapped crash check requires the disposable QEMU guest.'
}
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$payload = $dvd.DriveLetter + ':\Ext4Lab'
if ($Phase -eq 'Initial') {
    # This installs and starts the signed package, then performs a clean guest
    # restart before the fault workload. It never mounts ext4 in this phase.
    & "$payload\Test-NativeWrite.ps1" Initial
    return
}
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1) { throw 'Expected the disposable ext4 fixture disk.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
if ($disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne 4096) {
    throw 'Expected the generated 512e fixture device.'
}
$part = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
if ($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB) {
    throw 'Unexpected disposable fixture geometry.'
}
$ctl = 'C:\Ext4Lab\package\ext4ctl.exe'
$python = 'C:\Ext4Lab\python\python.exe'
$id = ([guid]$part[0].Guid).ToString('B')
& $ctl mount --partition-id $id --letter R --read-write
if ($LASTEXITCODE) { throw 'The writable mapped crash mount failed.' }
Copy-Item -LiteralPath "$payload\native_mapped_fault.py" -Destination C:\Ext4Lab -Force
& $env:ComSpec /d /c "$python C:\Ext4Lab\native_mapped_fault.py R:\ 2>&1"
if ($LASTEXITCODE) { throw 'The mapped acknowledgement workload failed.' }
throw 'The mapped crash workload unexpectedly returned.'
