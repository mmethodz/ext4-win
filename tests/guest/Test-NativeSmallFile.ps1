# Invoked by the offline guest startup task; measures a limited mapped account.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'The benchmark requires the generated disposable guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$payload = $dvd.DriveLetter + ':\Ext4Lab'
foreach ($name in 'native_smallfile_bench.py','native_tree_size.py','native_geometry.py','native_identity_remap.py','bench-paths.json') {
    Copy-Item -LiteralPath (Join-Path $payload $name) -Destination $dir -Force
}
$options = Get-Content -LiteralPath (Join-Path $payload 'native-write-options.json') -Raw | ConvertFrom-Json
if ($options.WarmControl) {
    foreach ($name in 'native_warm_probe.py','native_cache_stats.py') {
        Copy-Item -LiteralPath (Join-Path $payload $name) -Destination $dir -Force
    }
}
$python = Join-Path $dir 'python\python.exe'
$ctl = Join-Path $dir 'package\ext4ctl.exe'
function Invoke-Ctl {
    & $ctl @args
    if ($LASTEXITCODE) { throw "Native ext4 control returned $LASTEXITCODE." }
}
function Emit-Json([string]$Kind,[string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    $null = ([Text.Encoding]::UTF8.GetString($bytes)).TrimStart([char]0xfeff) | ConvertFrom-Json
    Write-Output "EXT4SMALLFILE $Kind $Phase $([Convert]::ToBase64String($bytes))"
}
function Save-Resources([string]$Path) {
    $os = Get-CimInstance Win32_OperatingSystem
    $processes = @(Get-Process | ForEach-Object {
        $resourceProcess = $_
        try { @{ Id=$resourceProcess.Id; Name=$resourceProcess.ProcessName; CpuSeconds=$resourceProcess.TotalProcessorTime.TotalSeconds;
                 WorkingSetBytes=$resourceProcess.WorkingSet64; StartUtc=$resourceProcess.StartTime.ToUniversalTime().ToString('o') } }
        catch { @{ Id=$resourceProcess.Id; Name=$resourceProcess.ProcessName; QueryError=$_.Exception.Message } }
    })
    @{ TimeUtc=[DateTime]::UtcNow.ToString('o'); UptimeSeconds=([DateTime]::Now-$os.LastBootUpTime).TotalSeconds;
       FreePhysicalKiB=$os.FreePhysicalMemory; TotalPhysicalKiB=$os.TotalVisibleMemorySize;
       LogicalProcessors=[Environment]::ProcessorCount; Processes=$processes } |
       ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8
}
function Save-CacheStats([string]$Path) {
    $output = @(& $env:ComSpec /d /c "$python $dir\native_cache_stats.py R: 2>&1")
    if ($LASTEXITCODE) {
        @{ supported=$false; error=($output -join [Environment]::NewLine) } |
            ConvertTo-Json | Set-Content -LiteralPath $Path -Encoding UTF8
        if ($options.RequireCacheStats) { throw 'Required cache-stat query failed.' }
    } else {
        $stats = ($output -join [Environment]::NewLine) | ConvertFrom-Json
        $stats | Add-Member -NotePropertyName supported -NotePropertyValue $true
        $stats | ConvertTo-Json | Set-Content -LiteralPath $Path -Encoding UTF8
    }
}
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1) { throw 'Expected one generated 66 MiB test disk.' }
if ($disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne 512) {
    throw 'Performance comparison requires the same Windows-reported512/512 storage geometry.'
}
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$partition = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
if ($partition.Count -ne 1 -or $partition[0].Offset -ne 1MB -or $partition[0].Size -ne 64MB) {
    throw 'Unexpected generated fixture partition geometry.'
}
$id = ([guid]$partition[0].Guid).ToString('B')
$disk[0] | Format-List Number,LogicalSectorSize,PhysicalSectorSize,Size,IsOffline,IsReadOnly
& $python "$dir\native_geometry.py" $disk[0].Number $partition[0].PartitionNumber
if ($LASTEXITCODE) { throw 'Guest geometry query failed.' }
$account = "$env:COMPUTERNAME\benchmapped"
$reports = Join-Path $dir 'bench-reports'
if ($Phase -eq 'Initial') {
    if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'Expected a fresh OS overlay.' }
    $password = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $credential = [PSCredential]::new($account,$password)
    $credential | Export-Clixml -LiteralPath "$dir\bench-credential.clixml"
    $user = New-LocalUser -Name benchmapped -Password $password
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    Add-LocalGroupMember -Name $users.Name -Member $user
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    if (Get-LocalGroupMember -Name $admins.Name | Where-Object SID -eq $user.SID) {
        throw 'Benchmark account unexpectedly has administrator membership.'
    }
    $policy = "$dir\bench-batch.inf"
    & secedit.exe /export /cfg $policy /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE) { throw 'Could not read guest batch logon policy.' }
    $line = Get-Content -LiteralPath $policy | Where-Object { $_ -match '^SeBatchLogonRight\s*=' }
    $holders = @()
    if ($line) { $holders = @(($line -split '=',2)[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    $sid = '*' + $user.SID.Value
    if ($sid -notin $holders) { $holders += $sid }
    @('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1','[Privilege Rights]',
      ('SeBatchLogonRight = ' + ($holders -join ','))) | Set-Content -LiteralPath $policy -Encoding Unicode
    & secedit.exe /configure /db "$dir\bench-batch.sdb" /cfg $policy /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE) { throw 'Could not grant guest benchmark batch logon.' }
    $null = [IO.Directory]::CreateDirectory($reports)
    & icacls.exe $reports /grant ('*' + $user.SID.Value + ':(OI)(CI)M')
    if ($LASTEXITCODE) { throw 'Could not grant report directory access.' }
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
        if ($LASTEXITCODE) { throw 'Could not trust the disposable signing certificate.' }
    }
    & "$dir\package\Install-Ext4.ps1" -MapAccount $account -Uid 1000 -Gid 1000
    if ($LASTEXITCODE) { throw 'Driver installation failed.' }
} else {
    $credential = Import-Clixml -LiteralPath "$dir\bench-credential.clixml"
    Start-Service Ext2Fsd
    Start-Service Ext4Mount
}
$imagePath = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Ext2Fsd').ImagePath
if (!$imagePath) { throw 'Installed driver has no ImagePath.' }
$imagePath = [Environment]::ExpandEnvironmentVariables($imagePath).Trim('"')
if ($imagePath.StartsWith('\??\')) { $imagePath = $imagePath.Substring(4) }
if ($imagePath.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) {
    $imagePath = Join-Path $env:SystemRoot $imagePath.Substring(12)
} elseif (!$imagePath.Contains(':')) { $imagePath = Join-Path $env:SystemRoot $imagePath }
$installedHash = (Get-FileHash -LiteralPath $imagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$packagedHash = (Get-FileHash -LiteralPath "$dir\package\Ext2Fsd.sys" -Algorithm SHA256).Hash.ToLowerInvariant()
if ($installedHash -ne $packagedHash -or (Get-Service Ext2Fsd).Status -ne 'Running') {
    throw 'Installed running driver image does not match the selected signed package.'
}
@{ Service='Ext2Fsd'; ImagePath=$imagePath; InstalledSHA256=$installedHash; PackagedSHA256=$packagedHash;
   Running=$true; Phase=$Phase } | ConvertTo-Json | Set-Content -LiteralPath "$dir\bench-driver.json" -Encoding UTF8
Emit-Json Driver "$dir\bench-driver.json"
Invoke-Ctl users list
$manifest = "$dir\bench-paths.json"
Invoke-Ctl mount --partition-id $id --letter R
try {
    $volumes = (& $ctl volumes list) -join [Environment]::NewLine
    if ($LASTEXITCODE -or $volumes -notmatch '\bro\b' -or $volumes -match '\brw\b') {
        throw "Benchmark mount is not verified read-only: $volumes"
    }
    Write-Output $volumes
    Emit-Json Manifest $manifest
    $bench = Join-Path $reports "$Phase-bench.json"
    $tree = Join-Path $reports "$Phase-tree.json"
    $stdout = Join-Path $reports "$Phase-task.log"
    if ($options.WarmControl) {
        Write-Output 'Settling guest for30 seconds before the first selected-tree operation.'
        Start-Sleep -Seconds 30
        Save-CacheStats "$reports\cache-before.json"
        Emit-Json CacheBefore "$reports\cache-before.json"
        Save-Resources "$reports\resources-before.json"
        Emit-Json ResourcesBefore "$reports\resources-before.json"
        $warm = Join-Path $reports 'warm.json'
        $commands = "$python $dir\native_warm_probe.py --ext4-root R:\private\bench --manifest $manifest --ntfs-root $reports\warm-control --report $warm --count 200 --pairs 4 --tag $($options.Tag) > $stdout 2>&1"
    } else {
        $commands = "$python $dir\native_smallfile_bench.py run R:\private\bench --manifest $manifest --count 200 --passes 3 --workload read-all-hash --seed 7 --require-non-elevated --report $bench --tag $($options.Tag)-$Phase > $stdout 2>&1"
        $commands += " && $python $dir\native_tree_size.py R:\private\bench --expected-files 512 --expected-bytes 2097152 --passes 3 > $tree 2>> $stdout"
    }
    $taskName = 'Ext4-SmallFile-' + [guid]::NewGuid().ToString('N')
    $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/d /c $commands" -WorkingDirectory $dir
    $null = Register-ScheduledTask -TaskName $taskName -Action $action -User $account -Password ($credential.GetNetworkCredential().Password) -RunLevel Limited -Force
    try {
        Start-ScheduledTask -TaskName $taskName
        $deadline = [DateTime]::UtcNow.AddMinutes($(if ($options.WarmControl) { 8 } else { 5 }))
        do {
            Start-Sleep -Milliseconds 250
            $info = Get-ScheduledTaskInfo -TaskName $taskName
            $state = (Get-ScheduledTask -TaskName $taskName).State
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Benchmark task exceeded five minutes.' }
        } while ($state -in 'Queued','Running' -or $info.LastRunTime.Year -lt 2000)
        if ($info.LastTaskResult) {
            Get-Content -LiteralPath $stdout -Tail 35
            throw "Limited benchmark task failed: $($info.LastTaskResult)."
        }
        if ($options.WarmControl) {
            Emit-Json Warm $warm
            Save-CacheStats "$reports\cache-after.json"
            Emit-Json CacheAfter "$reports\cache-after.json"
            Save-Resources "$reports\resources-after.json"
            Emit-Json ResourcesAfter "$reports\resources-after.json"
            if ($options.RequireCacheStats) {
                $stats = Get-Content -LiteralPath "$reports\cache-after.json" -Raw | ConvertFrom-Json
                if (!$stats.supported -or !$stats.slots -or !$stats.bytes -or !$stats.stores -or !$stats.hits) {
                    throw 'The candidate cache was not proven allocated and active.'
                }
            }
        } else {
            Emit-Json Bench $bench
            Emit-Json Tree $tree
            Write-Output "Read-only Linux-preseeded fixture; tree timing followed three matched200-file full-read/hash passes; caches were not reset. Phase=$Phase"
        }
    } finally { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
    if ($options.IdentityRemap -and ($Phase -eq 'AfterRestart' -or $options.WarmControl)) {
        $exchange = Join-Path $reports ('identity-' + [guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($exchange)
        $probeLog = Join-Path $exchange 'process.log'
        $probeTask = 'Ext4-Identity-' + [guid]::NewGuid().ToString('N')
        $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/d /c $python $dir\native_identity_remap.py $exchange > $probeLog 2>&1" -WorkingDirectory $dir
        $null = Register-ScheduledTask -TaskName $probeTask -Action $action -User $account -Password ($credential.GetNetworkCredential().Password) -RunLevel Limited -Force
        function Wait-Probe([string]$Name) {
            $deadline = [DateTime]::UtcNow.AddSeconds(60)
            while (!(Test-Path -LiteralPath (Join-Path $exchange $Name))) {
                if ([DateTime]::UtcNow -gt $deadline) {
                    Get-Content -LiteralPath $probeLog -ErrorAction SilentlyContinue
                    throw "Identity probe did not reach $Name."
                }
                Start-Sleep -Milliseconds 50
            }
        }
        try {
            Start-ScheduledTask -TaskName $probeTask
            Wait-Probe mapped-ready.json
            Invoke-Ctl users unmap $account
            Set-Content -LiteralPath (Join-Path $exchange 'unmapped.signal') -Value proceed
            Wait-Probe unmapped-ready.json
            Invoke-Ctl users map $account --uid 1000 --gid 1000
            Set-Content -LiteralPath (Join-Path $exchange 'remapped.signal') -Value proceed
            Wait-Probe result.json
            Emit-Json Identity (Join-Path $exchange 'result.json')
        } finally {
            Invoke-Ctl users map $account --uid 1000 --gid 1000
            Stop-ScheduledTask -TaskName $probeTask -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $probeTask -Confirm:$false
        }
    }
} finally { Invoke-Ctl unmount R: }
Write-Output "Limited mapped small-file/hash and recursive-size benchmark passed ($Phase)."
