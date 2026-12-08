# Remove generated development images under this checkout's build directory.
[CmdletBinding()]
param(
    [switch]$Apply,
    # Include top-level Hyper-V lab media and downloaded setup ISOs only after
    # their attachments have been checked and the disposable VM unregistered.
    [switch]$IncludeHyperVMedia
)
$ErrorActionPreference = 'Stop'
$repo = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..')).FullName
if (!(Test-Path -LiteralPath (Join-Path $repo 'Ext4Fsd\Ext4Fsd.vcxproj'))) { throw 'Unknown checkout.' }
$dir = Get-Item -LiteralPath (Join-Path $repo 'build')
$prefix = $dir.FullName + [IO.Path]::DirectorySeparatorChar
$vm = Join-Path $dir.FullName 'vm'
$downloads = Join-Path $dir.FullName 'downloads'
$extensions = @('.raw','.vhd','.vhdx','.qcow2','.iso','.dmp')

function Assert-LabBuildPath([string]$Path, [string]$BuildRoot) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $buildPath = [IO.Path]::GetFullPath($BuildRoot)
    $buildPrefix = $buildPath + [IO.Path]::DirectorySeparatorChar
    if (!$item.FullName.StartsWith($buildPrefix, [StringComparison]::OrdinalIgnoreCase) -and
        !$item.FullName.Equals($buildPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Path outside build.'
    }
    for ($entry = $item; $entry; ) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked test path: $($entry.FullName)" }
        if ($entry.FullName.Equals($buildPath, [StringComparison]::OrdinalIgnoreCase)) { break }
        if ($entry -is [IO.FileInfo]) { $entry = $entry.Directory } else { $entry = $entry.Parent }
    }
}

function Assert-NoRecordedHyperV([string]$VmDirectory) {
    $marker = Join-Path $VmDirectory 'machine.json'
    if (!(Test-Path -LiteralPath $marker)) { return }
    $record = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    $identity = [guid]::Empty
    if (![guid]::TryParse([string]$record.Id, [ref]$identity) -or $identity -eq [guid]::Empty) {
        throw 'The recorded Hyper-V machine identity is invalid; inspect it before removing media.'
    }
    try {
        $machines = @(Get-CimInstance -Namespace 'root/virtualization/v2' -ClassName Msvm_ComputerSystem -Filter "Name='$identity'" -ErrorAction Stop)
    } catch {
        throw "Could not verify retirement of the recorded Hyper-V machine; no media was removed. $($_.Exception.Message)"
    }
    # An Off VM is still registered and owns its configured media. Retirement
    # requires unregistering it, not just observing that it currently is Off.
    if ($machines.Count) { throw 'The recorded Hyper-V machine is still registered; retire it before removing its media.' }
}

function Assert-NoActiveLabRunners([string]$BuildRoot) {
    foreach ($name in @('image-consumer.lock','runner-linux.lock')) {
        $consumers = @(Get-ChildItem -LiteralPath $BuildRoot -Recurse -File -Force -Filter $name)
        foreach ($consumer in $consumers) { Assert-LabBuildPath $consumer.FullName $BuildRoot }
        # These leases belong to a Linux PID namespace. A Windows process
        # lookup cannot prove their owners exited, regardless of lock contents.
        if ($consumers.Count) { throw "A Linux image-consumer lock remains; its owner must retire it before cleanup: $($consumers[0].FullName)" }
    }
    foreach ($lock in @(Get-ChildItem -LiteralPath $BuildRoot -Recurse -File -Force -Filter 'runner.lock')) {
        Assert-LabBuildPath $lock.FullName $BuildRoot
        $runnerId = 0
        if (![int]::TryParse(([string](Get-Content -LiteralPath $lock.FullName -Raw)).Trim(), [ref]$runnerId) -or $runnerId -le 0) {
            throw "Cannot prove the lab runner lock is stale: $($lock.FullName)"
        }
        try {
            $process = Get-Process -Id $runnerId -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenId*') { continue }
            throw "Cannot verify lab runner PID $runnerId; no images were removed. $($_.Exception.Message)"
        }
        # A reused PID is deliberately treated as live. The process name alone
        # cannot establish that its old runner has relinquished these images.
        if ($process) { throw "Lab runner PID $runnerId is active: $($lock.FullName)" }
        throw "Cannot prove lab runner PID $runnerId is absent: $($lock.FullName)"
    }
}

function Get-CompletedLabStateArchive([string]$Directory, [string]$BuildRoot,
    [ValidateSet('Qemu','HyperV')][string]$Kind, [switch]$Apply) {
    if (!(Test-Path -LiteralPath $Directory)) { return }
    Assert-LabBuildPath $Directory $BuildRoot
    $imageArgs = @{ LiteralPath=$Directory; File=$true; Force=$true }
    if ($Kind -eq 'Qemu') { $imageArgs.Recurse = $true }
    $remaining = @(Get-ChildItem @imageArgs | Where-Object {
        $_.Extension -in @('.raw','.vhd','.vhdx','.qcow2','.iso','.dmp') -or $_.Name -eq 'uefi-vars.fd'
    })
    if ($remaining.Count) { return }
    if ($Kind -eq 'Qemu') {
        $stage = Join-Path $Directory 'stage.txt'
        if (!(Test-Path -LiteralPath $stage) -or ([string](Get-Content -LiteralPath $stage -Raw)).Trim() -ne 'Complete') { return }
        $names = @('stage.txt','answer.clixml','fixture.sha256','monitor.json')
    } else {
        $stage = Join-Path $Directory 'machine.json'
        if (!(Test-Path -LiteralPath $stage) -or
            (Get-Content -LiteralPath $stage -Raw | ConvertFrom-Json).Phase -ne 'Complete') { return }
        if ($Apply) { Assert-NoRecordedHyperV $Directory }
        $names = @('machine.json','administrator.clixml','status.json')
    }
    # Keep named-run stages/logs as evidence. Only these provisioning records
    # can make a later fresh setup appear to be a completed installation.
    $files = @($names | ForEach-Object { $path = Join-Path $Directory $_; if (Test-Path -LiteralPath $path) { Get-Item -LiteralPath $path } })
    foreach ($file in $files) { Assert-LabBuildPath $file.FullName $BuildRoot }
    $archive = Join-Path $Directory ('retired-state/' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    if ($Apply) {
        $parent = Split-Path -Parent $archive
        if (Test-Path -LiteralPath $parent) { Assert-LabBuildPath $parent $BuildRoot }
        $null = New-Item -ItemType Directory -Path $archive -Force
        Assert-LabBuildPath $archive $BuildRoot
        foreach ($file in $files) {
            Move-Item -LiteralPath $file.FullName -Destination (Join-Path $archive $file.Name) -ErrorAction Stop
        }
        @{ Kind=$Kind; Reason='Completed provisioning state retired after all relevant lab images were removed.';
           Files=@($files.Name); Time=[DateTime]::UtcNow.ToString('o') } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $archive 'retirement.json') -Encoding UTF8
    }
    foreach ($file in $files) { [pscustomobject]@{ Kind=$Kind; Source=$file.FullName; Archive=$archive; Applied=[bool]$Apply } }
}

if ($Apply) {
    Assert-NoActiveLabRunners $dir.FullName
    $running = @(Get-CimInstance Win32_Process -Filter "Name LIKE 'qemu-system%'" |
        Where-Object { $_.CommandLine -like "*$($dir.FullName)*" -or $_.ExecutablePath -like "$vm\*" })
    if ($running.Count) { throw 'A QEMU guest from this checkout is still running.' }
    if ($IncludeHyperVMedia) { Assert-NoRecordedHyperV $vm }
}
$removed = 0
$logical = [long]0
$items = @(Get-ChildItem -LiteralPath $dir.FullName -Recurse -File -Force |
    Where-Object { $extensions -contains $_.Extension -or $_.Name -eq 'uefi-vars.fd' })
foreach ($file in $items) {
    if (!$file.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'Path outside build.' }
    if (!$IncludeHyperVMedia -and ($file.DirectoryName -eq $vm -or $file.DirectoryName -eq $downloads)) { continue }
    # This utility never follows a directory junction or removes a target through a link.
    Assert-LabBuildPath $file.FullName $dir.FullName
    $logical += $file.Length
    if ($Apply) { Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop }
    $removed++
}
$stateArchives = @(Get-CompletedLabStateArchive (Join-Path $vm 'standalone') $dir.FullName Qemu -Apply:$Apply)
if ($IncludeHyperVMedia) { $stateArchives += @(Get-CompletedLabStateArchive $vm $dir.FullName HyperV -Apply:$Apply) }
[pscustomobject]@{
    Action = if ($Apply) { 'Removed' } else { 'Preview' }
    Files = $removed
    LogicalBytes = $logical
    StateFiles = $stateArchives.Count
    FreeBytes = [IO.DriveInfo]::new($dir.Root.Name).AvailableFreeSpace
}
