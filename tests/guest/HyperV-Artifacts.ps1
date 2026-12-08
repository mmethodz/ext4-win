# Functions only: the test harness supplies elevation; mock tests need no VM.
function Get-HyperVArtifactTimeTicks($Value) {
    # PowerShell 7 reads ISO JSON dates as DateTime; Windows PowerShell keeps
    # strings. Compare their UTC instants rather than their display formatting.
    if ($Value -is [DateTime]) { return $Value.ToUniversalTime().Ticks }
    ([DateTime]::Parse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)).ToUniversalTime().Ticks
}
function Assert-HyperVLabPath([string]$Root, [string]$Path) {
    $base = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    if (!(Test-Path -LiteralPath (Join-Path $base 'Ext4Fsd/Ext4Fsd.vcxproj'))) { throw 'Unknown test checkout.' }
    $lab = Join-Path $base 'build/vm'
    $full = [IO.Path]::GetFullPath($Path)
    if (!$full.Equals($lab,[StringComparison]::OrdinalIgnoreCase) -and
        !$full.StartsWith($lab+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Hyper-V artifact outside this checkout lab.' }
    $existing = $full
    while (!(Test-Path -LiteralPath $existing)) { $existing = Split-Path -Parent $existing }
    for ($entry = Get-Item -LiteralPath $existing -Force; $entry; $entry = $entry.Parent) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked Hyper-V artifact path.' }
        if ($entry.FullName.Equals($base,[StringComparison]::OrdinalIgnoreCase)) { break }
        if ($entry -is [IO.FileInfo]) { $entry = $entry.Directory; if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked Hyper-V artifact path.' } }
    }
    $full
}

function Get-HyperVLabOwnership([string]$Root, [guid]$VmId) {
    $marker = Assert-HyperVLabPath $Root (Join-Path $Root 'build/vm/machine.json')
    $record = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    if ($VmId -eq [guid]::Empty -or [guid]$record.Id -ne $VmId -or $record.Name -ne 'Ext4Win-Lab' -or
        ![string]::Equals([IO.Path]::GetFullPath([string]$record.CheckoutRoot),[IO.Path]::GetFullPath($Root),[StringComparison]::OrdinalIgnoreCase) -or
        !$record.OwnedImages) { throw 'Missing or changed Hyper-V image ownership record; retaining the guest and media.' }
    $record
}

function Assert-HyperVTestImage([string]$Root, [guid]$VmId, [string]$Path) {
    $record = Get-HyperVLabOwnership $Root $VmId
    $full = Assert-HyperVLabPath $Root $Path
    $name = [IO.Path]::GetFileName($full)
    if ($full -ne (Join-Path $Root ('build/vm/'+$name)) -or
        $name -notmatch '^(system\.vhdx|fixture\.vhd|spacer\.vhdx|answer\.iso|system-before-retry-[0-9a-f]{32}\.vhdx)$') { throw 'Unexpected Hyper-V image name.' }
    $owned = @($record.OwnedImages | Where-Object Name -eq $name)
    if ($owned.Count -ne 1) { throw 'Image is not owned by this Hyper-V run.' }
    if (Test-Path -LiteralPath $full) {
        $item = Get-Item -LiteralPath $full
        if ($item -isnot [IO.FileInfo] -or $item.CreationTimeUtc.Ticks -ne (Get-HyperVArtifactTimeTicks $owned[0].CreatedUtc)) { throw 'Owned Hyper-V image was replaced.' }
    }
    $full
}

function Add-HyperVOwnedImage([string]$Root, [guid]$VmId, [string]$Path, [switch]$Replace) {
    $marker = Assert-HyperVLabPath $Root (Join-Path $Root 'build/vm/machine.json')
    $record = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    if ([guid]$record.Id -ne $VmId -or $record.Name -ne 'Ext4Win-Lab' -or $record.CheckoutRoot -ne $Root) { throw 'Unexpected image owner.' }
    $full = Assert-HyperVLabPath $Root $Path
    $name = [IO.Path]::GetFileName($full)
    if ($full -ne (Join-Path $Root ('build/vm/'+$name)) -or
        $name -notmatch '^(system\.vhdx|fixture\.vhd|spacer\.vhdx|answer\.iso|system-before-retry-[0-9a-f]{32}\.vhdx)$') { throw 'Unexpected generated image.' }
    if (@($record.OwnedImages | Where-Object Name -eq $name).Count -and !$Replace) { $null = Assert-HyperVTestImage $Root $VmId $full; return }
    $item = Get-Item -LiteralPath $full
    if ($item -isnot [IO.FileInfo]) { throw 'Expected a generated image file.' }
    $record.OwnedImages = @($record.OwnedImages | Where-Object Name -ne $name) + @(@{Name=$name; CreatedUtc=$item.CreationTimeUtc.ToString('o')})
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $marker -Encoding UTF8
}

function Complete-HyperVTestArtifacts([string]$Root, [guid]$VmId, [switch]$KeepImages, [switch]$TerminalFailure, [switch]$OwnsNewGuest) {
    $report = [ordered]@{Kind='HyperV'; VmId=[string]$VmId; Time=[DateTime]::UtcNow.ToString('o'); Policy='retained'; Reason=''; VmRemoved=$false; Images=@(); StateArchive=$null}
    $reportPath = $null
    try {
        $lab = Assert-HyperVLabPath $Root (Join-Path $Root 'build/vm')
        $reportPath = Join-Path $lab ('hyperv-cleanup-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)+'.json')
        $record = Get-HyperVLabOwnership $Root $VmId
        if ($TerminalFailure -and !$OwnsNewGuest) { throw 'A failed resumed run retains its enrolled guest for coordinated recovery.' }
        $paths = @($record.OwnedImages | ForEach-Object { Assert-HyperVTestImage $Root $VmId (Join-Path $lab $_.Name) })
        $machines = @(Get-VM -ErrorAction Stop)
        $target = @($machines | Where-Object Id -eq $VmId)
        if ($target.Count -gt 1) { throw 'Duplicate Hyper-V identity.' }
        if ($target.Count) {
            $vm = $target[0]
            if ($vm.Name -ne 'Ext4Win-Lab' -or $vm.Generation -ne 2) { throw 'Unexpected disposable guest identity.' }
            foreach ($location in @($vm.Path,$vm.ConfigurationLocation,$vm.CheckpointFileLocation,$vm.SmartPagingFilePath)) { if ($location) { $null = Assert-HyperVLabPath $Root $location } }
            if (@(Get-VMSnapshot -VM $vm).Count -or @(Get-VMNetworkAdapter -VM $vm | Where-Object SwitchName).Count) { throw 'Guest checkpoints or network configuration changed.' }
            foreach ($disk in @(Get-VMHardDiskDrive -VM $vm)) { if (!$disk.Path -or $disk.Path -notin $paths) { throw 'Unexpected guest disk attachment.' } }
            foreach ($dvd in @(Get-VMDvdDrive -VM $vm)) {
                if ($dvd.Path -and $dvd.Path -notin @((Join-Path $lab 'answer.iso'),(Join-Path $Root 'build/downloads/windows-server-2025-evaluation-en-us.iso'))) { throw 'Unexpected guest installation media.' }
            }
            if ($TerminalFailure -and $vm.State -ne 'Off') {
                Stop-VM -VM $vm -TurnOff -Force -ErrorAction Stop
                $vm = Get-VM -Id $VmId -ErrorAction Stop
            }
            if ($vm.State -ne 'Off') { throw 'Guest shutdown is unconfirmed; its state and images remain resumable.' }
        }
        if ($KeepImages) { $report.Policy='kept'; $report.Reason='Explicit -KeepImages request.'; return [pscustomobject]$report }
        if (!$TerminalFailure -and ($record.Phase -ne 'Complete' -or $record.FixturePartitionHash -notmatch '^(?:[0-9a-f]{2}-){31}[0-9a-f]{2}$')) { throw 'Final fixture digest has not been verified.' }
        # Inspect current and checkpoint attachments, including parent images.
        foreach ($machine in $machines) {
            $contexts = @(@{Object=$machine; Snapshot=$false})
            foreach ($snapshot in @(Get-VMSnapshot -VM $machine)) { $contexts += @{Object=$snapshot; Snapshot=$true} }
            foreach ($context in $contexts) {
                if ($context.Snapshot) { $disks=@(Get-VMHardDiskDrive -VMSnapshot $context.Object); $dvds=@(Get-VMDvdDrive -VMSnapshot $context.Object) }
                else { $disks=@(Get-VMHardDiskDrive -VM $machine); $dvds=@(Get-VMDvdDrive -VM $machine) }
                foreach ($dvd in $dvds) { if ($machine.Id -ne $VmId -and $dvd.Path -in $paths) { throw 'Another VM uses an owned image.' } }
                foreach ($disk in $disks) {
                    $path=$disk.Path; $seen=@{}
                    while ($path) {
                        if ($seen.ContainsKey($path)) { throw 'Cyclic image parent chain.' }; $seen[$path]=$true
                        if ($machine.Id -ne $VmId -and $path -in $paths) { throw 'Another VM uses an owned image or parent.' }
                        if (!(Test-Path -LiteralPath $path) -and $path -in $paths) { break }
                        $vhd=Get-VHD -Path $path -ErrorAction Stop
                        if ($machine.Id -eq $VmId -and $vhd.ParentPath) { throw 'Unexpected parent image on the disposable guest.' }
                        $path=$vhd.ParentPath
                    }
                }
            }
        }
        foreach ($path in $paths) {
            if (!(Test-Path -LiteralPath $path)) { continue }
            $image=Get-DiskImage -ImagePath $path -ErrorAction Stop
            if ($image.Attached) { throw 'An owned image is still mounted.' }
            $file=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
            $file.Dispose()
        }
        if ($target.Count) {
            $latest=Get-VM -Id $VmId -ErrorAction Stop
            if ($latest.State -ne 'Off' -or $latest.Name -ne 'Ext4Win-Lab') { throw 'Guest state changed before retirement.' }
            if (@(Get-VMSnapshot -VM $latest).Count -or @(Get-VMHardDiskDrive -VM $latest | Where-Object { !$_.Path -or $_.Path -notin $paths }).Count) { throw 'Guest attachments changed before retirement.' }
            Remove-VM -VM $latest -Force -ErrorAction Stop
            if (@(Get-VM -ErrorAction Stop | Where-Object Id -eq $VmId).Count) { throw 'VM retirement was not confirmed.' }
        }
        $report.VmRemoved=$true
        foreach ($path in $paths) {
            $null=Assert-HyperVTestImage $Root $VmId $path
            $present=Test-Path -LiteralPath $path
            if ($present) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
            $report.Images += @{Path=$path; Removed=$present}
        }
        $archive=Assert-HyperVLabPath $Root (Join-Path $lab ('retired-state/'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)))
        $null=New-Item -ItemType Directory -Path $archive -ErrorAction Stop
        # Move the active marker last so an interrupted retirement can retry.
        $names=@('administrator.clixml','status.json','machine.json')
        $moved=@()
        foreach ($name in $names) {
            $state=Assert-HyperVLabPath $Root (Join-Path $lab $name)
            if (Test-Path -LiteralPath $state) { Move-Item -LiteralPath $state -Destination (Join-Path $archive $name) -ErrorAction Stop; $moved += $name }
        }
        @{Kind='HyperV'; Reason='Owned guest retired after its final check or terminal failure.'; Files=$moved; Time=[DateTime]::UtcNow.ToString('o'); VmId=[string]$VmId} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $archive 'retirement.json') -Encoding UTF8
        $report.StateArchive=$archive; $report.Policy='removed'
    } catch { $report.Reason=$_.Exception.Message }
    finally { if ($reportPath) { $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $reportPath -Encoding UTF8 } }
    [pscustomobject]$report
}
