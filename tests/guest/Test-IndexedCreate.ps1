[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'The indexed-create workload requires the disposable Windows guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\indexed_create.py') -Destination $dir -Force
$options = Get-Content -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native-write-options.json') -Raw | ConvertFrom-Json
if ($Phase -eq 'Initial') {
    if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'Expected a fresh driver-test overlay.' }
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
        if ($LASTEXITCODE) { throw 'Could not trust the disposable signing certificate.' }
    }
    & "$dir\package\Install-Ext4.ps1"
    if ($LASTEXITCODE) { throw 'Native driver installation failed.' }
} else { Start-Service Ext2Fsd }
$image = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Ext2Fsd').ImagePath
$image = [Environment]::ExpandEnvironmentVariables($image).Trim('"')
if ($image.StartsWith('\??\')) { $image = $image.Substring(4) }
if ($image.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) {
    $image = Join-Path $env:SystemRoot $image.Substring(12)
} elseif (!$image.Contains(':')) { $image = Join-Path $env:SystemRoot $image }
$installed = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant()
$packaged = (Get-FileHash -LiteralPath "$dir\package\Ext2Fsd.sys" -Algorithm SHA256).Hash.ToLowerInvariant()
if ($installed -ne $packaged -or $installed -ne $options.DriverSha256 -or (Get-Service Ext2Fsd).Status -ne 'Running') {
    throw 'Installed/running indexed driver differs from the pinned test package.'
}
Write-Output "INDEXED_DRIVER_SHA256 $installed"
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1 -or $disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne 4096) {
    throw 'Expected one generated 512e fixture on a supported 4 KiB physical device.'
}
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$part = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
if ($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB) {
    throw 'Unexpected generated indexed-create partition layout.'
}
$ctl = "$dir\package\ext4ctl.exe"
$python = "$dir\python\python.exe"
& $ctl mount --partition-id ([guid]$part[0].Guid).ToString('B') --letter R --read-write
if ($LASTEXITCODE) { throw 'Native indexed-create mount failed.' }
try {
    & $env:ComSpec /d /c "$python $dir\indexed_create.py guest R:\ --phase $Phase 2>&1"
    if ($LASTEXITCODE) { throw 'The ordinary-handle indexed-create workload failed.' }
} finally {
    & $ctl unmount R:
    if ($LASTEXITCODE) { throw 'Native indexed-create clean dismount failed.' }
}
Write-Output "Native indexed create/read and clean dismount passed ($Phase)."
