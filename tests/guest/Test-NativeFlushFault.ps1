[CmdletBinding()]
param([string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'The flush fault workload requires the disposable QEMU guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$source = $dvd.DriveLetter + ':\Ext4Lab'
Copy-Item -LiteralPath "$source\native_flush_fault.py" -Destination $dir -Force
$options = Get-Content -LiteralPath "$source\app-fault-options.json" -Raw | ConvertFrom-Json
if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'Use a fresh guest overlay.' }
foreach ($store in 'Root','TrustedPublisher') {
    & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
    if ($LASTEXITCODE) { throw 'Could not trust the disposable signing certificate.' }
}
& "$dir\package\Install-Ext4.ps1"
if ($LASTEXITCODE) { throw 'Native package installation failed.' }
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1) { throw 'Expected the disposable fixture disk.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$part = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}')
if ($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB) { throw 'Unexpected fixture partition.' }
& "$dir\package\ext4ctl.exe" mount --partition-id ([guid]$part[0].Guid).ToString('B') --letter R --read-write
if ($LASTEXITCODE) { throw 'Native writable mount failed.' }
& $env:ComSpec /d /c "$dir\python\python.exe $dir\native_flush_fault.py R:\ --expect $($options.Expect) --disk $($disk[0].Number) --partition $($part[0].PartitionNumber) --partition-guid $($part[0].Guid) 2>&1"
if ($LASTEXITCODE) { throw 'The application received an incorrect durability acknowledgement.' }
Write-Output 'EXT4LAB APP_FAULT_READY'
Start-Sleep -Seconds 180
throw 'The host did not capture the failed application state.'
