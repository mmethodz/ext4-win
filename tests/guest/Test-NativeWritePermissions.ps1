# Invoked through the disposable guest startup task.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'Write permission testing requires the disposable QEMU guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native_write_permissions.py') -Destination $dir -Force
$python = Join-Path $dir 'python\python.exe'
$ctl = Join-Path $dir 'package\ext4ctl.exe'
function Invoke-Ctl {
    try { & $ctl @args }
    catch {
        & $ctl volumes list
        Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Ext2Fsd'} -MaxEvents 5 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Output $_.ToXml() }
        throw
    }
    if ($LASTEXITCODE) { throw "Native ext4 control returned $LASTEXITCODE." }
}
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1) { throw 'Expected the disposable recovery fixture.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$partition = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
if ($partition.Count -ne 1 -or $partition[0].Offset -ne 1MB -or $partition[0].Size -ne 64MB) {
    throw 'Unexpected recovery partition geometry.'
}
$id = ([guid]$partition[0].Guid).ToString('B')
function Initialize-RoleLogons {
    $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
    $roles = @(Get-LocalUser -Name mapped,unmapped)
    foreach ($user in $roles) {
        if (!(Get-LocalGroupMember -Name $usersGroup.Name | Where-Object SID -eq $user.SID)) {
            Add-LocalGroupMember -Name $usersGroup.Name -Member $user
        }
        $reports = Join-Path $dir ('reports\' + $user.Name)
        $null = [IO.Directory]::CreateDirectory($reports)
        $null = & icacls.exe $reports /grant ('*' + $user.SID.Value + ':(OI)(CI)M')
        if ($LASTEXITCODE) { throw "Could not grant $($user.Name) access to its report directory." }
    }
    $policy = Join-Path $dir 'batch-rights.inf'
    $null = & secedit.exe /export /cfg $policy /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE) { throw "Could not read the guest's batch logon policy." }
    $line = Get-Content -LiteralPath $policy | Where-Object { $_ -match '^SeBatchLogonRight\s*=' }
    $holders = @()
    if ($line) { $holders = @(($line -split '=', 2)[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    foreach ($user in $roles) {
        $sid = '*' + $user.SID.Value
        if ($sid -notin $holders) { $holders += $sid }
    }
    @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]',
        ('SeBatchLogonRight = ' + ($holders -join ','))) | Set-Content -LiteralPath $policy -Encoding Unicode
    $null = & secedit.exe /configure /db "$dir\batch-rights.sdb" /cfg $policy /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE) { throw "Could not grant batch logon to the disposable test accounts." }
}
function Wait-ReadTask([string]$name, [string]$report) {
    try {
        $timeout = [DateTime]::UtcNow.AddMinutes(4)
        do {
            Start-Sleep -Milliseconds 500
            $info = Get-ScheduledTaskInfo -TaskName $name
            $state = (Get-ScheduledTask -TaskName $name).State
            if ($state -ne 'Running' -and $info.LastTaskResult -ge 2147483648) {
                throw "$name failed to launch, state $state, scheduler result $($info.LastTaskResult)."
            }
            if ([DateTime]::UtcNow -gt $timeout) {
                throw "Timed out checking $name, state $state, last run $($info.LastRunTime), result $($info.LastTaskResult)."
            }
        } while ($state -in 'Queued','Running' -or $info.LastRunTime.Year -lt 2000)
        $output = @(if (Test-Path -LiteralPath $report) { Get-Content -LiteralPath $report })
        $output
        if ($info.LastTaskResult -ne 0) { throw "$name permission or data checks failed with result $($info.LastTaskResult)." }
        if (!($output -like '*access checks passed.')) { throw "$name did not produce its permission report." }
    } finally { Unregister-ScheduledTask -TaskName $name -Confirm:$false }
}
function Test-WriteRole([string]$Role, [string]$Password) {
    $name = "Ext4-Write-$Role-" + [guid]::NewGuid().ToString('N')
    $report = "$dir\reports\$Role\$name.log"
    $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/d /c $python $dir\native_write_permissions.py $Role R:\ > $report 2>&1" -WorkingDirectory $dir
    $null = Register-ScheduledTask -TaskName $name -Action $action -User "$env:COMPUTERNAME\$Role" -Password $Password -RunLevel Limited -Force
    Start-ScheduledTask -TaskName $name
    Wait-ReadTask $name $report
}
$step = 'verify' 
if ($Phase -eq 'Initial') {
    if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'Write permission tests need a fresh guest overlay.' }
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
        if ($LASTEXITCODE) { throw 'Could not trust the disposable signing certificate.' }
    }
    & "$dir\package\Install-Ext4.ps1"
    if ($LASTEXITCODE) { throw 'Native driver installation failed.' }
    $rolePassword = 'Aa1!' + [guid]::NewGuid().ToString('N')
    foreach ($role in 'mapped','unmapped') {
        $secret = ConvertTo-SecureString $rolePassword -AsPlainText -Force
        $user = Get-LocalUser -Name $role -ErrorAction SilentlyContinue
        if ($user) { Set-LocalUser -Name $role -Password $secret }
        else { $user = New-LocalUser -Name $role -Password $secret }
        $admins = Get-LocalGroup -SID 'S-1-5-32-544'
        if (Get-LocalGroupMember -Name $admins.Name | Where-Object SID -eq $user.SID) {
            Remove-LocalGroupMember -Name $admins.Name -Member $user
        }
    }
    Initialize-RoleLogons
    Invoke-Ctl users map "$env:COMPUTERNAME\mapped" --uid 1000 --gid 1000
    $step = 'write' 
}
if ($Phase -eq 'AfterRestart') {
    Start-Service Ext2Fsd
    Start-Service Ext4Mount
    (Get-Service Ext4Mount).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
}
Invoke-Ctl mount --partition-id $id --letter R --read-write
if ($step -eq 'write') {
    Test-WriteRole mapped $rolePassword
    Test-WriteRole unmapped $rolePassword
    & $python "$dir\native_write_permissions.py" admin 'R:\'
    if ($LASTEXITCODE) { throw 'Elevated root write failed.' }
}
& $python "$dir\native_write_permissions.py" verify 'R:\'
if ($LASTEXITCODE) { throw 'Native write permissions did not persist.' }
Invoke-Ctl unmount R:
Write-Output "Native mapped/unmapped/root write permissions verified through $step and clean dismount."
