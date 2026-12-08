# Isolated signed research driver, never the production package.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'Guarded replay requires the disposable QEMU guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$payload = $dvd.DriveLetter + ':\Ext4Lab'
foreach ($name in 'native_lab_replay.py','native_geometry.py') {
    Copy-Item -LiteralPath (Join-Path $payload $name) -Destination $dir -Force
}
$options = Get-Content -LiteralPath (Join-Path $payload 'native-write-options.json') -Raw | ConvertFrom-Json
if ($options.BootManifest) {
    Copy-Item -LiteralPath (Join-Path $payload 'lab-boot-manifest.json') -Destination $dir -Force
}
if (!(Test-Path -LiteralPath "$dir\package\LAB-512N-DO-NOT-INSTALL.txt")) { throw 'Expected separately marked research package.' }
$python = Join-Path $dir 'python\python.exe'
$ctl = Join-Path $dir 'package\ext4ctl.exe'
function Invoke-Ctl {
    & $ctl @args
    if ($LASTEXITCODE) {
        Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Ext2Fsd']]]" -MaxEvents 8 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Output $_.ToXml() }
        throw "Native replay control returned $LASTEXITCODE."
    }
}
function Initialize-ReplayRoles {
    $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
    $adminsGroup = Get-LocalGroup -SID 'S-1-5-32-544'
    $holders = @()
    $policy = "$dir\replay-batch.inf"
    & secedit.exe /export /cfg $policy /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE) { throw 'Could not read guest batch logon policy.' }
    $line = Get-Content -LiteralPath $policy | Where-Object { $_ -match '^SeBatchLogonRight\s*=' }
    if ($line) { $holders = @(($line -split '=',2)[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    foreach ($role in 'mapped','unmapped') {
        $name = 'replay' + $role
        if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'Expected fresh disposable replay accounts.' }
        $secret = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
        $user = New-LocalUser -Name $name -Password $secret
        Add-LocalGroupMember -Name $usersGroup.Name -Member $user
        if (Get-LocalGroupMember -Name $adminsGroup.Name | Where-Object SID -eq $user.SID) { throw 'Replay account unexpectedly has admin membership.' }
        [PSCredential]::new("$env:COMPUTERNAME\$name",$secret) | Export-Clixml -LiteralPath "$dir\replay-$role.clixml"
        $reports = "$dir\replay-reports\$role"
        $null = [IO.Directory]::CreateDirectory($reports)
        & icacls.exe $reports /grant ('*' + $user.SID.Value + ':(OI)(CI)M')
        if ($LASTEXITCODE) { throw 'Could not grant private guest report directory access.' }
        $sid = '*' + $user.SID.Value
        if ($sid -notin $holders) { $holders += $sid }
    }
    @('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1','[Privilege Rights]',
        ('SeBatchLogonRight = ' + ($holders -join ','))) | Set-Content -LiteralPath $policy -Encoding Unicode
    & secedit.exe /configure /db "$dir\replay-batch.sdb" /cfg $policy /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE) { throw 'Could not grant limited replay task logon.' }
}
function Invoke-ReplayRole([string]$Role,[string]$Step) {
    $credential = Import-Clixml -LiteralPath "$dir\replay-$Role.clixml"
    $taskName = 'Ext4Replay-' + [guid]::NewGuid().ToString('N')
    $report = "$dir\replay-reports\$Role\$taskName.log"
    $extra = if ($options.CreateOwnedFile) { ' --create' } else { '' }
    if ($options.BootManifest) { $extra += " --boot-manifest $dir\lab-boot-manifest.json" }
    $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/d /c $python $dir\native_lab_replay.py $Step R:\$extra > $report 2>&1" -WorkingDirectory $dir
    $null = Register-ScheduledTask -TaskName $taskName -Action $action -User $credential.UserName -Password ($credential.GetNetworkCredential().Password) -RunLevel Limited -Force
    try {
        Start-ScheduledTask -TaskName $taskName
        $deadline = [DateTime]::UtcNow.AddMinutes(4)
        do {
            Start-Sleep -Milliseconds 500
            $info = Get-ScheduledTaskInfo -TaskName $taskName
            $state = (Get-ScheduledTask -TaskName $taskName).State
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Timed out waiting for non-elevated replay task.' }
            if ($state -ne 'Running' -and $info.LastTaskResult -ge 2147483648) { throw 'Non-elevated replay task failed to launch.' }
        } while ($state -in 'Queued','Running' -or $info.LastRunTime.Year -lt 2000)
        $output = @(Get-Content -LiteralPath $report)
        $output | Write-Output
        if ($info.LastTaskResult) { throw 'Non-elevated replay task failed its data/access checks.' }
        $result = ($output -join [Environment]::NewLine) | ConvertFrom-Json
        if ($result.result -ne 'passed' -or $result.role -ne $Role -or $result.token.elevated -or $result.token.administrators_enabled) {
            throw 'Replay task did not prove the expected limited token and result.'
        }
    } finally { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
}
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1 -or $disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne 512) {
    throw 'Expected the disposable true512n fixture.'
}
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
if ($disk[0].IsReadOnly) { $disk[0] | Set-Disk -IsReadOnly $false }
$part = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
if ($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB) { throw 'Unexpected generated partition.' }
& $python "$dir\native_geometry.py" ($disk[0].Number) ($part[0].PartitionNumber)
if ($LASTEXITCODE) { throw 'Geometry query failed.' }
if ($Phase -eq 'Initial') {
    if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'Replay test needs a fresh guest overlay.' }
    Initialize-ReplayRoles
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
        if ($LASTEXITCODE) { throw 'Could not trust disposable signing certificate.' }
    }
    & "$dir\package\Install-Ext4.ps1" -MapAccount "$env:COMPUTERNAME\replaymapped" -Uid 1000 -Gid 1000
    if ($LASTEXITCODE) { throw 'Research driver installation failed.' }
} else {
    Start-Service Ext2Fsd
    Start-Service Ext4Mount
}
$image = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Ext2Fsd').ImagePath
$image = [Environment]::ExpandEnvironmentVariables($image).Trim('"')
if ($image.StartsWith('\??\')) { $image = $image.Substring(4) }
if ($image.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) {
    $image = Join-Path $env:SystemRoot $image.Substring(12)
} elseif (!$image.Contains(':')) { $image = Join-Path $env:SystemRoot $image }
$installed = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant()
$packaged = (Get-FileHash -LiteralPath "$dir\package\Ext2Fsd.sys" -Algorithm SHA256).Hash.ToLowerInvariant()
if ($installed -ne $packaged -or $installed -ne $options.DriverSha256 -or (Get-Service Ext2Fsd).Status -ne 'Running') {
    throw 'Installed/running research binary differs from pinned package.'
}
Write-Output "REPLAY_DRIVER_SHA256 $installed"
$id = ([guid]$part[0].Guid).ToString('B')
Invoke-Ctl mount --partition-id $id --letter R --read-write
Invoke-Ctl volumes list
Invoke-Ctl users list
$step = if ($Phase -eq 'Initial') { 'write' } else { 'verify' }
Invoke-ReplayRole mapped $step
Invoke-ReplayRole unmapped deny
Invoke-Ctl unmount R:
Write-Output "Guarded Linux journal replay $step passed and cleanly dismounted."
