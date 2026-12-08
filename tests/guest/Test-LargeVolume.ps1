[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$system = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $system.Model -ne 'Ext4Win-Lab' -or $system.Manufacturer -ne 'ext4-win') {
    throw 'This workload requires the disposable guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$options = Get-Content -Raw -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native-write-options.json') | ConvertFrom-Json
$ctl = "$dir\package\ext4ctl.exe"
if ($Phase -eq 'Initial') {
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
        if ($LASTEXITCODE) { throw 'Could not trust the disposable certificate.' }
    }
    & "$dir\package\Install-Ext4.ps1"
}
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq ($options.Bytes + 2MB) })
if ($disk.Count -ne 1) { throw 'Missing generated large disk.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$part = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { ([guid]$_.Guid) -eq ([guid]$options.Guid) })
if ($part.Count -ne 1 -or $part[0].Size -ne $options.Bytes -or $part[0].Offset -ne 1MB) { throw 'Unexpected partition layout.' }
if ($Phase -eq 'Initial') {
    Set-Content -LiteralPath "$dir\first-disk-number.txt" -Value $disk[0].Number
    if ($options.ReadOnly) {
        & $ctl mount --partition-id $options.Guid --letter R --permanent
    } else {
        & $ctl mount --partition-id $options.Guid --letter R --permanent --read-write
    }
    if ($LASTEXITCODE) { throw 'Large native mount failed.' }
} else {
    $previous = [int](Get-Content -Raw -LiteralPath "$dir\first-disk-number.txt")
    if ($previous -eq $disk[0].Number) { throw 'The large-disk restore test requires actual disk renumbering.' }
    $deadline = (Get-Date).AddSeconds(90)
    while (!(Test-Path 'R:\linux-seed') -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
}
if ([IO.File]::ReadAllText('R:\linux-seed') -ne 'created on Linux') { throw 'Linux data mismatch.' }
$drive = [IO.DriveInfo]::new('R')
if ($drive.TotalSize -lt $options.Bytes * 0.9 -or $drive.TotalSize -gt $options.Bytes) { throw "Incorrect volume capacity: $($drive.TotalSize)" }
if ($options.ReadOnly -and $Phase -eq 'Initial') {
    try { [IO.File]::WriteAllText('R:\unexpected-write', 'forbidden') }
    catch [System.IO.IOException] {}
    catch [UnauthorizedAccessException] {}
    if ([IO.File]::Exists('R:\unexpected-write')) { throw 'Read-only mount accepted a new file.' }
    Write-Output "LARGE_READ_ONLY_OK $($drive.TotalSize)"
} elseif ($Phase -eq 'Initial') {
    $data = [Text.Encoding]::ASCII.GetBytes('written by the native Windows driver')
    $stream = [IO.File]::Open('R:\windows-temp', 'CreateNew', 'Write', 'None')
    try { $stream.Write($data, 0, $data.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    [IO.File]::Move('R:\windows-temp', 'R:\windows-result')
    Write-Output "LARGE_WINDOWS_WRITE_OK $($drive.TotalSize)"
} else {
    if (!$options.ReadOnly -and [IO.File]::ReadAllText('R:\windows-result') -ne 'written by the native Windows driver') { throw 'Native file mismatch.' }
    & $ctl unmount R:
    if ($LASTEXITCODE) { throw 'Large native dismount failed.' }
    Write-Output 'LARGE_STARTUP_RESTORE_OK'
}
