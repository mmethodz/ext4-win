[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'Symlink tests require the disposable QEMU guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$payload = $dvd.DriveLetter + ':\Ext4Lab'
foreach ($name in 'native_symlinks.py','native_lab_replay.py','symlink-manifest.json') {
    Copy-Item -LiteralPath (Join-Path $payload $name) -Destination $dir -Force
}
Copy-Item -LiteralPath (Join-Path $payload 'old-package') -Destination $dir -Recurse -Force
$options = Get-Content -LiteralPath (Join-Path $payload 'symlink-options.json') -Raw | ConvertFrom-Json
$script:roleFailures = @()
$python = Join-Path $dir 'python\python.exe'
$newctl = Join-Path $dir 'package\ext4ctl.exe'
function Invoke-Ctl([string]$Control,[string[]]$Arguments) {
    & $Control @Arguments
    if ($LASTEXITCODE) { throw "Control failed ($LASTEXITCODE): $Arguments" }
}
function Driver-Identity {
    $path = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Ext2Fsd').ImagePath
    $path = [Environment]::ExpandEnvironmentVariables($path).Trim('"')
    if ($path.StartsWith('\??\')) { $path = $path.Substring(4) }
    if ($path.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) { $path = Join-Path $env:SystemRoot $path.Substring(12) }
    elseif (!$path.Contains(':')) { $path = Join-Path $env:SystemRoot $path }
    $v = (Get-Item -LiteralPath $path).VersionInfo
    $version = @($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart) -join '.'
    [pscustomobject]@{path=$path;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant();version=$version}
}
function Initialize-Roles {
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    $policy = "$dir\symlink-batch.inf"
    & secedit.exe /export /cfg $policy /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE) { throw 'Batch policy export failed.' }
    $line = Get-Content -LiteralPath $policy | Where-Object { $_ -match '^SeBatchLogonRight\s*=' }
    $holders = @()
    if ($line) { $holders = @(($line -split '=',2)[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    foreach ($role in 'mapped','unmapped') {
        $name = 'symlink' + $role
        if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'Expected fresh synthetic accounts.' }
        $secret = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
        $user = New-LocalUser -Name $name -Password $secret
        Add-LocalGroupMember -Name $users.Name -Member $user
        if (Get-LocalGroupMember -Name $admins.Name | Where-Object SID -eq $user.SID) { throw 'Test account has administrator membership.' }
        [PSCredential]::new("$env:COMPUTERNAME\$name",$secret) | Export-Clixml -LiteralPath "$dir\symlink-$role.clixml"
        $reports = "$dir\symlink-reports\$role"
        $null = [IO.Directory]::CreateDirectory($reports)
        & icacls.exe $reports /grant ('*' + $user.SID.Value + ':(OI)(CI)M') | Out-Null
        if ($LASTEXITCODE) { throw 'Report directory grant failed.' }
        $holders += '*' + $user.SID.Value
    }
    @('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1','[Privilege Rights]',
        ('SeBatchLogonRight = ' + ($holders -join ','))) | Set-Content -LiteralPath $policy -Encoding Unicode
    & secedit.exe /configure /db "$dir\symlink-batch.sdb" /cfg $policy /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE) { throw 'Limited test batch rights failed.' }
    $null = New-Item -ItemType Directory -Path "$dir\ntfs-target" -Force
    Set-Content -LiteralPath "$dir\ntfs-target\child.txt" -Value 'NTFS reference only'
    $null = New-Item -ItemType SymbolicLink -Path "$dir\ntfs-dirlink" -Target "$dir\ntfs-target"
}
function Invoke-Role([string]$Role,[switch]$Observe) {
    $credential = Import-Clixml -LiteralPath "$dir\symlink-$Role.clixml"
    $task = 'Ext4Symlink-' + [guid]::NewGuid().ToString('N')
    $report = "$dir\symlink-reports\$Role\$task.log"
    $phaseName = if ($Phase -eq 'Initial') { 'initial' } else { 'cold' }
    $extra = if ($options.Mode -eq 'rw') { ' --read-write' } else { '' }
    if ($Observe) { $extra += ' --observe' }
    $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/d /c $python $dir\native_symlinks.py R:\ $dir\symlink-manifest.json --role $Role --phase $phaseName$extra > $report 2>&1" -WorkingDirectory $dir
    $null = Register-ScheduledTask -TaskName $task -Action $action -User $credential.UserName -Password ($credential.GetNetworkCredential().Password) -RunLevel Limited -Force
    try {
        Start-ScheduledTask -TaskName $task
        $deadline = [DateTime]::UtcNow.AddMinutes(4)
        do {
            Start-Sleep -Milliseconds 500
            $info = Get-ScheduledTaskInfo -TaskName $task
            $state = (Get-ScheduledTask -TaskName $task).State
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Timed out waiting for limited test task.' }
            if ($state -ne 'Running' -and $info.LastTaskResult -ge 2147483648) { throw 'Limited task failed to launch.' }
        } while ($state -in 'Queued','Running' -or $info.LastRunTime.Year -lt 2000)
        $text = Get-Content -LiteralPath $report -Raw
        Write-Output $text
        if ($info.LastTaskResult) {
            if ($Observe) { throw "Old observation task $Role failed." }
            $script:roleFailures += $Role
            return
        }
        $json = @($text -split '\r?\n' | Where-Object { $_.StartsWith('{') })
        if ($json.Count -ne 1) { throw 'Expected one final role result, separate from navigation smoke markers.' }
        $result = $json[0] | ConvertFrom-Json
        if ($result.token.elevated -or $result.token.administrators_enabled) { throw 'Expected genuinely limited token.' }
        if (!$Observe -and $result.result -ne 'passed') { throw 'Missing symlink success proof.' }
    } finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false }
}
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1 -or $disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne 4096) { throw 'Expected generated 512e fixture only.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$part = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}')
if ($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB) { throw 'Unexpected fixture partition.' }
$id = ([guid]$part[0].Guid).ToString('B')
if ($Phase -eq 'Initial') {
    Initialize-Roles
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\old-package\guest-signing.cer" | Out-Null
        if ($LASTEXITCODE) { throw 'Guest trust initialization failed.' }
    }
    if ($options.Mode -eq 'upgrade') {
        $oldctl = "$dir\old-package\ext4ctl.exe"
        & "$dir\old-package\Install-Ext4.ps1" -MapAccount "$env:COMPUTERNAME\symlinkmapped" -Uid 1000 -Gid 1000
        $old = Driver-Identity
        if ($old.sha256 -ne $options.OldDriverSha256 -or $old.version -ne '0.71.1.3') { throw 'Old running install path/version differs from pinned public .3.' }
        Write-Output ('OLD_DRIVER ' + ($old | ConvertTo-Json -Compress))
        Invoke-Ctl $oldctl @('mount','--partition-id',$id,'--letter','R','--permanent')
        Invoke-Role mapped -Observe
        Invoke-Ctl $oldctl @('users','list')
        Write-Output 'UPGRADE_STAGING_BEGIN'
        & "$dir\package\Install-Ext4.ps1" -Upgrade
        Write-Output 'UPGRADE_STAGING_SUCCEEDED_RESTART_REQUIRED'
        if (!(Test-Path -LiteralPath 'R:\ext4-win-fixture')) { throw 'Upgrade staging lost existing letter before restart.' }
        return
    }
    & "$dir\package\Install-Ext4.ps1" -MapAccount "$env:COMPUTERNAME\symlinkmapped" -Uid 1000 -Gid 1000
} else {
    Start-Service Ext2Fsd
    Start-Service Ext4Mount
}
$current = Driver-Identity
if ($current.sha256 -ne $options.DriverSha256) { throw 'Fixed installed driver path differs from pinned .6.' }
Write-Output ('FIXED_DRIVER ' + ($current | ConvertTo-Json -Compress))
Invoke-Ctl $newctl @('users','list')
if ($options.Mode -eq 'upgrade') {
    $deadline = [DateTime]::UtcNow.AddSeconds(40)
    while (!(Test-Path -LiteralPath 'R:\ext4-win-fixture') -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 500 }
    if (!(Test-Path -LiteralPath 'R:\ext4-win-fixture')) { throw 'Permanent RO letter failed to survive upgrade/cold renumber.' }
    Write-Output 'UPGRADE_PRESERVED_PERMANENT_LETTER_WITHOUT_EXPLICIT_MOUNT'
} else { Invoke-Ctl $newctl @('mount','--partition-id',$id,'--letter','R','--read-write') }
if ($options.Mode -eq 'rw' -and $Phase -eq 'AfterRestart') {
    Invoke-Role unmapped
    Invoke-Role mapped
} else {
    Invoke-Role mapped
    Invoke-Role unmapped
}
Invoke-Ctl $newctl @('unmount','R:')
if ($script:roleFailures.Count) { throw ('Limited symlink role failures: ' + ($script:roleFailures -join ',')) }
Write-Output 'SYMLINK_PHASE_PASSED'
