# Executed through PowerShell Direct inside the isolated EXT4LAB guest.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart','PrepareDelayedArrival')][string]$Phase)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or (Get-CimInstance Win32_ComputerSystem).Model -notin 'Virtual Machine','Ext4Win-Lab') {
    throw 'This check requires the disposable Windows guest.'
}
$dir = 'C:\Ext4Lab'
$ctl = Join-Path $dir 'package\ext4ctl.exe'
$python = Join-Path $dir 'python\python.exe'
$testMedia = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction SilentlyContinue
if ($testMedia -and $testMedia.DriveLetter) {
    Copy-Item -LiteralPath ($testMedia.DriveLetter + ':\Ext4Lab\read_fixture.py') -Destination $dir -Force
}
$root = 'R:\'
function Invoke-Ctl {
    $result = & $ctl @args
    if ($LASTEXITCODE) { throw "ext4ctl $($args -join ' ') failed with $LASTEXITCODE." }
    $result
}
function Get-Fixture {
    $disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
    if ($disk.Count -ne 1) { throw 'Expected one disposable 66 MiB fixture disk.' }
    if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
    $linuxType = [guid]'0FC63DAF-8483-4772-8E79-3D69D8477DE4'
    $part = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -and [guid]$_.GptType -eq $linuxType })
    if ($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB) { throw 'Unexpected fixture partition layout.' }
    $part[0]
}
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
function Test-Role([string]$Role, [string]$Password) {
    $name = "Ext4-$Role-" + [guid]::NewGuid().ToString('N')
    $account = "$env:COMPUTERNAME\$Role"
    $report = "$dir\reports\$Role\$name.log"
    $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/d /c $python $dir\read_fixture.py R:\ --role $Role > $report 2>&1" -WorkingDirectory $dir
    $null = Register-ScheduledTask -TaskName $name -Action $action -User $account -Password $Password -RunLevel Limited -Force
    Start-ScheduledTask -TaskName $name
    Wait-ReadTask $name $report
}
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$splitReport = "$dir\reports\mapped\split.log"
function Set-SplitLogon([string]$Password) {
    $account = "$env:COMPUTERNAME\mapped"
    if (Get-ScheduledTask -TaskName Ext4-Split -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName Ext4-Split -Confirm:$false
    }
    if (Test-Path -LiteralPath $splitReport) { Remove-Item -LiteralPath $splitReport }
    $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/d /c $python $dir\read_fixture.py R:\ --role mapped --split-token > $splitReport 2>&1"
    $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
    $null = Register-ScheduledTask -TaskName Ext4-Split -Action $action -Principal $principal -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $account) -Force
    Set-ItemProperty $winlogon DefaultUserName 'mapped'
    Set-ItemProperty $winlogon DefaultDomainName $env:COMPUTERNAME
    Set-ItemProperty $winlogon DefaultPassword $Password
    Set-ItemProperty $winlogon AutoAdminLogon '1'
    $null = New-ItemProperty $winlogon AutoLogonCount -PropertyType DWord -Value 1 -Force
}
$delayMarker = Join-Path $dir 'delay-fixture-online'
if ($Phase -eq 'AfterRestart' -and (Test-Path -LiteralPath $delayMarker)) {
    (Get-Service Ext4Mount).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    Start-Sleep -Seconds 20
    $offline = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 -and $_.IsOffline })
    if ($offline.Count -ne 1) { throw 'The delayed-arrival check requires the fixture to start offline.' }
    Write-Output 'Bringing the fixture online 20 seconds after the arrival service started.'
}
$part = Get-Fixture
$id = ([guid]$part.Guid).ToString('B')
$record = Join-Path $dir 'mounted-fixture.json'
if ($Phase -eq 'PrepareDelayedArrival') {
    $before = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
    if ($before.Guid -ne $id -or $before.Disk -eq $part.DiskNumber) { throw 'Expected the enrolled, renumbered lab partition.' }
    $password = 'Aa1!' + [guid]::NewGuid().ToString('N')
    Set-LocalUser -Name mapped -Password (ConvertTo-SecureString $password -AsPlainText -Force)
    Set-SplitLogon $password
    Set-Disk -Number $part.DiskNumber -IsOffline $true
    Set-Content -LiteralPath $delayMarker -Value $id
    return
}
if ($Phase -eq 'Initial') {
    if (Test-Path -LiteralPath $record) { throw 'The initial check already completed for this guest.' }
    $rolePassword = 'Aa1!' + [guid]::NewGuid().ToString('N')
    $secret = ConvertTo-SecureString $rolePassword -AsPlainText -Force
    foreach ($role in 'mapped','unmapped') {
        if (!(Get-LocalUser -Name $role -ErrorAction SilentlyContinue)) {
            $null = New-LocalUser -Name $role -Password $secret
        } else { Set-LocalUser -Name $role -Password $secret }
    }
    $group = Get-LocalGroup -SID 'S-1-5-32-544'
    $mapped = Get-LocalUser -Name mapped
    if (Get-LocalGroupMember -Name $group.Name | Where-Object SID -eq $mapped.SID) {
        Remove-LocalGroupMember -Name $group.Name -Member $mapped
    }
    Initialize-RoleLogons
    if (!(Get-Service -Name Ext2Fsd -ErrorAction SilentlyContinue)) {
        Write-Output "Installing the test signing certificate as $([Security.Principal.WindowsIdentity]::GetCurrent().Name)."
        foreach ($store in 'Root','TrustedPublisher') {
            & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
            if ($LASTEXITCODE) { throw "Guest certificate store $store returned $LASTEXITCODE." }
        }
        Write-Output 'Installing the native filesystem driver package.'
        & "$dir\package\Install-Ext4.ps1" -MapAccount "$env:COMPUTERNAME\mapped" -Uid 1000 -Gid 1000 -Verbose
    } else {
        Start-Service Ext2Fsd
        Start-Service Ext4Mount
        Invoke-Ctl users map "$env:COMPUTERNAME\mapped" --uid 1000 --gid 1000
    }
    Get-Service Ext2Fsd,Ext4Mount | Format-Table Name,Status
    Invoke-Ctl users list
    Invoke-Ctl volumes list
    Invoke-Ctl mount --partition-id $id --letter R
    & $env:ComSpec /d /c "$python $dir\read_fixture.py $root --role admin --read-only 2>&1"
    if ($LASTEXITCODE) { throw 'Elevated read checks failed.' }
    Test-Role mapped $rolePassword
    Test-Role unmapped $rolePassword
    $holder = [IO.File]::OpenRead((Join-Path $root 'payload.bin'))
    try {
        & $env:ComSpec /d /c "$ctl unmount R: 2>&1"
        if ($LASTEXITCODE -eq 0) { throw 'Dismounted while a data handle remained open.' }
    } finally { $holder.Dispose() }
    Invoke-Ctl unmount R:
    if (Test-Path -LiteralPath $root) { throw 'Temporary drive letter survived unmount.' }
    Invoke-Ctl mount --partition-id $id --letter S --permanent
    if (![IO.File]::Exists('S:\ext4-win-fixture')) { throw 'First permanent letter is inaccessible.' }
    Invoke-Ctl mount --partition-id $id --letter R --permanent
    if ([IO.File]::Exists('S:\ext4-win-fixture') -or ![IO.File]::Exists('R:\ext4-win-fixture')) {
        throw 'Mount Manager did not move the permanent letter to R:.'
    }
    # Windows Server can issue a full admin token for a batch logon. Test
    # Explorer's actual split token at the next interactive Winlogon instead.
    Add-LocalGroupMember -Name $group.Name -Member $mapped
    Set-SplitLogon $rolePassword
    @{ Guid=$id; Disk=$part.DiskNumber } | ConvertTo-Json | Set-Content -LiteralPath $record
    return
}
$before = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
if ($before.Guid -ne $id -or $before.Disk -eq $part.DiskNumber) { throw 'The reboot test requires the same partition on a different disk number.' }
$deadline = [DateTime]::UtcNow.AddMinutes(2)
while (![IO.File]::Exists('R:\ext4-win-fixture') -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Seconds 2 }
if (![IO.File]::Exists('R:\ext4-win-fixture')) {
    Get-Service Ext2Fsd,Ext4Mount | Format-Table Name,Status
    Invoke-Ctl volumes list
    Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Ext4Mount'} -MaxEvents 5 -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Output ($_.Properties.Value -join ' ') }
    throw 'The enrolled ext4 partition did not regain R:.'
}
& $env:ComSpec /d /c "$python $dir\read_fixture.py $root --role admin --read-only 2>&1"
if ($LASTEXITCODE) { throw 'Read through the restored letter failed.' }
Invoke-Ctl users list
Invoke-Ctl volumes list
try { Wait-ReadTask 'Ext4-Split' $splitReport }
finally {
    Set-ItemProperty $winlogon AutoAdminLogon '0'
    Remove-ItemProperty $winlogon DefaultPassword -ErrorAction SilentlyContinue
}
Invoke-Ctl unmount R:
Write-Output "Mount Manager restored R: for $id after the disk number changed from $($before.Disk) to $($part.DiskNumber)."
