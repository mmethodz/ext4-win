# Invoked through the disposable guest startup task.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win') {
    throw 'Recovery testing requires the disposable QEMU guest.'
}
$dir = 'C:\Ext4Lab'
$dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
Copy-Item -LiteralPath ($dvd.DriveLetter + ':\Ext4Lab\native_recovery.py') -Destination $dir -Force
$python = Join-Path $dir 'python\python.exe'
$ctl = Join-Path $dir 'package\ext4ctl.exe'
function Invoke-Ctl {
    try { & $ctl @args }
    catch {
        $failure = $_
        & $ctl volumes list
        try {
            Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Ext2Fsd']]]" -MaxEvents 5 -ErrorAction Stop |
                ForEach-Object { Write-Output $_.ToXml() }
        } catch { Write-Output "Guest event diagnostics failed with $($_.Exception.Message)" }
        throw $failure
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
$step = 'verify'
$testArgs = @()
$optionsPath = $dvd.DriveLetter + ':\Ext4Lab\native-recovery-options.json'
if (Test-Path -LiteralPath $optionsPath) {
    $options = Get-Content -LiteralPath $optionsPath -Raw | ConvertFrom-Json
    if ($options.WindowsJournal) { $testArgs += '--windows-journal' }
}
if ($Phase -eq 'Initial') {
    if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'Recovery needs a fresh guest overlay.' }
    foreach ($store in 'Root','TrustedPublisher') {
        & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
        if ($LASTEXITCODE) { throw 'Could not trust the disposable signing certificate.' }
    }
    & "$dir\package\Install-Ext4.ps1"
    if ($LASTEXITCODE) { throw 'Native driver installation failed.' }
    $step = 'write'
}
Invoke-Ctl mount --partition-id $id --letter R --read-write
& $python "$dir\native_recovery.py" $step 'R:\' @testArgs
if ($LASTEXITCODE) { throw 'The native Linux journal recovery workload failed.' }
Invoke-Ctl unmount R:
Write-Output "Windows recovered the journal, completed $step checks, and dismounted cleanly."
