# Invoked as Test-MountedVolume.ps1 by the existing isolated guest startup task.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'The write workload requires the disposable QEMU guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native_rw.py') -Destination $dir -Force
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native_alias_access.py') -Destination $dir -Force
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native_sparse_reads.py') -Destination $dir -Force
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\read_fixture.py') -Destination $dir -Force
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native_geometry.py') -Destination $dir -Force
$options = Get-Content -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native-write-options.json') -Raw | ConvertFrom-Json
if ($options.Aliases) {
    Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native_alias_writes.py') -Destination $dir -Force
}
if ($options.Mapped) {
    Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native_singlelink_cache.py') -Destination $dir -Force
}
$python = Join-Path $dir 'python\python.exe'
$ctl = Join-Path $dir 'package\ext4ctl.exe'
function Invoke-Ctl {
    & $ctl @args
    if ($LASTEXITCODE) { throw "Native ext4 control returned $LASTEXITCODE." }
}
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1) { throw 'Expected the disposable 66 MiB test disk.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$partition = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
if ($partition.Count -ne 1 -or $partition[0].Offset -ne 1MB -or $partition[0].Size -ne 64MB) {
    throw 'Unexpected fixture partition geometry.'
}
$id = ([guid]$partition[0].Guid).ToString('B')
$disk[0] | Format-List Number,LogicalSectorSize,PhysicalSectorSize,Size,IsOffline,IsReadOnly
& $env:ComSpec /d /c "$python $dir\native_geometry.py $($disk[0].Number) $($partition[0].PartitionNumber) 2>&1"
if ($LASTEXITCODE) { throw 'The guest storage geometry query failed.' }
if ($Phase -eq 'Initial') {
    if ($options.PowerCut) {
        & bcdedit.exe /set '{current}' bootstatuspolicy IgnoreAllFailures
        if ($LASTEXITCODE) { throw 'Could not configure the disposable guest power-cut boot.' }
        & bcdedit.exe /set '{current}' recoveryenabled No
        if ($LASTEXITCODE) { throw 'Could not disable automatic recovery in the disposable power-cut guest.' }
    }
    if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'The write check requires a fresh guest overlay.' }
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
        if ($LASTEXITCODE) { throw 'Could not trust the disposable signing certificate.' }
    }
    & "$dir\package\Install-Ext4.ps1"
    if ($LASTEXITCODE) { throw 'Native driver installation failed.' }
    if ($options.AtomicRefusal) {
        if ($disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne 512) {
            throw 'The atomicity refusal probe requires a Windows-reported 512n test disk.'
        }
        $out = & $env:ComSpec /d /c "$ctl mount --partition-id $id --letter R --read-write 2>&1"
        $code = $LASTEXITCODE
        $out | Write-Output
        $diagnostic = $out -join [Environment]::NewLine
        if (!$code -or $diagnostic -notmatch 'phase=atomic I/O geometry \(5\), NTSTATUS=0xc00000bb' -or
            [IO.DriveInfo]::GetDrives().Name -contains 'R:\') {
            throw 'The checksummed 512n fixture must fail the atomicity check before receiving a letter.'
        }
        if (!$options.DirtyInput) {
            Invoke-Ctl mount --partition-id $id --letter S
            if (![IO.File]::Exists('S:\ext4-win-fixture')) { throw 'The same clean filesystem failed read-only mount.' }
            Invoke-Ctl unmount S:
        }
        Write-Output 'Refused writable access to the disposable 512n disk.'
        return
    }
    if ($options.PowerCut) {
        Write-Output 'Installed the driver. Completing a clean guest restart before the ext4 power-cut workload.'
        return
    }
    $mountArgs = @('mount', '--partition-id', $id, '--letter', 'R', '--read-write')
    if ($options.Permanent) {
        $mountArgs += '--permanent'
        @{ Guid=$id; Disk=$disk[0].Number } | ConvertTo-Json | Set-Content (Join-Path $dir 'rw-identity.json')
    }
    Invoke-Ctl @mountArgs
    $step = 'write'
} else {
    Start-Service Ext2Fsd
    Start-Service Ext4Mount
    (Get-Service Ext4Mount).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    if ($options.Permanent) {
        $before = Get-Content (Join-Path $dir 'rw-identity.json') -Raw | ConvertFrom-Json
        if ($before.Guid -ne $id -or $before.Disk -eq $disk[0].Number) { throw 'Expected the same partition on a different disk number.' }
        $deadline = [DateTime]::UtcNow.AddMinutes(2)
        do {
            $rows = (& $ctl volumes list) -join "`n"
            if ($rows -match '\brw\s' -and [IO.File]::Exists('R:\ext4-win-fixture')) { break }
            Start-Sleep -Seconds 2
        } while ([DateTime]::UtcNow -lt $deadline)
        Write-Output $rows
        & $python -c "import os; f=open(r'R:\private\owner.txt','r+b',buffering=0); b=f.read(1); assert b; f.seek(0); assert f.write(b)==1; os.fsync(f); f.close()"
        if ($LASTEXITCODE) { throw 'The restored drive letter did not accept a native write.' }
        Write-Output "Mount Manager restored writable R: after Disk $($before.Disk) changed to Disk $($disk[0].Number)."
    } else {
        Invoke-Ctl mount --partition-id $id --letter R --read-write
    }
    $step = if ($options.PowerCut -and !(Test-Path (Join-Path $dir 'native-write-done'))) { 'write' } else { 'verify' }
}
$testArgs = @($step, 'R:\')
if ($options.Full) { $testArgs += '--full' }
if ($options.Mapped) { $testArgs += '--mapped' }
if ($options.Aliases) { $testArgs += '--aliases' }
if ($options.Allocation) { $testArgs += '--allocation' }
if ($options.Rename) { $testArgs += '--rename' }
if ($options.Truncate) { $testArgs += '--truncate' }
if ($options.Directory) { $testArgs += '--directory' }
if ($options.Reserve) { $testArgs += '--reserve' }
if ($options.Unlink) { $testArgs += '--unlink' }
if ($options.DirectoryGrowth) { $testArgs += '--directory-growth' }
if ($options.Unicode) { $testArgs += '--unicode' }
if ($options.Cases) { $testArgs += '--case-collisions' }
& $env:ComSpec /d /c "$python $dir\native_rw.py $($testArgs -join ' ') 2>&1"
if ($LASTEXITCODE) {
    Start-Sleep -Seconds 1
    try {
        Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Ext2Fsd']]]" -MaxEvents 8 -ErrorAction Stop |
            ForEach-Object { Write-Output $_.ToXml() }
    } catch {}
    throw "The native write $step workload failed."
}
if ($step -eq 'write' -and $options.PowerCut) {
    Set-Content -LiteralPath (Join-Path $dir 'native-write-done') -Value 'acknowledged'
    $done = [IO.File]::Open((Join-Path $dir 'native-write-done'), 'Open', 'ReadWrite', 'Read')
    try { $done.Flush($true) } finally { $done.Dispose() }
    Set-Content -LiteralPath (Join-Path $dir 'stage.txt') -Value Restore
    $stage = [IO.File]::Open((Join-Path $dir 'stage.txt'), 'Open', 'ReadWrite', 'Read')
    try { $stage.Flush($true) } finally { $stage.Dispose() }
    # Persist the guest's newly installed driver and test-signing prerequisites.
    # The ext4 workload already made its own file flush acknowledgements.
    foreach ($hive in 'SYSTEM','SOFTWARE') {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($hive)
        try { $key.Flush() } finally { $key.Dispose() }
    }
    Write-Output 'EXT4LAB POWER_CUT_READY'
    Start-Sleep -Seconds 120
    throw 'The host did not cut power after the acknowledged writes.'
}
if ($Phase -eq 'Initial' -and $options.Permanent) { return }
Invoke-Ctl unmount R:
if ([IO.File]::Exists('R:\ext4-win-fixture')) { throw 'The write volume remained mounted after dismount.' }
Write-Output "Windows native write $step and clean dismount passed."
