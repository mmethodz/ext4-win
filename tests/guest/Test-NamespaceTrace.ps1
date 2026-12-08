# Executed by the isolated guest startup task.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'The namespace trace requires the isolated Windows guest.'
}
if ($Phase -ne 'Initial' -or (Get-Service Ext2Fsd -ErrorAction SilentlyContinue)) {
    throw 'The trace requires a fresh driver-test overlay.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\namespace_trace.py') -Destination $dir -Force
foreach ($store in 'Root','TrustedPublisher') {
    & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
    if ($LASTEXITCODE) { throw 'Could not trust the disposable signing certificate.' }
}
& "$dir\package\Install-Ext4.ps1"
if ($LASTEXITCODE) { throw 'Native driver installation failed.' }
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1) { throw 'Expected one disposable fixture.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$part = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
if ($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB) {
    throw 'Unexpected fixture partition layout.'
}
$ctl = "$dir\package\ext4ctl.exe"
$python = "$dir\python\python.exe"
& $ctl mount --partition-id ([guid]$part[0].Guid).ToString('B') --letter R --read-write
if ($LASTEXITCODE) { throw 'The namespace trace mount failed.' }
& $env:ComSpec /d /c "$python $dir\namespace_trace.py write R:\ 2>&1"
if ($LASTEXITCODE) { throw 'The ordinary-handle namespace workload failed.' }
& $ctl unmount R:
if ($LASTEXITCODE) { throw 'The namespace trace dismount failed.' }
Write-Output 'Native namespace trace and clean dismount passed.'
