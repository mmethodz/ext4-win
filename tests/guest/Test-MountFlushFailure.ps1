# Invoked only inside a fresh, isolated QEMU Windows guest.
[CmdletBinding()]
param([ValidateSet('Initial','AfterRestart')][string]$Phase)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win' -or $Phase -ne 'Initial') {
    throw 'The flush refusal probe requires a fresh disposable QEMU guest.'
}
$dir = 'C:\Ext4Lab'
$ctl = Join-Path $dir 'package\ext4ctl.exe'
$disk = @(Get-Disk | Where-Object { !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000 })
if ($disk.Count -ne 1 -or $disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne 4096) { throw 'Expected the private 512e fixture.' }
if ($disk[0].IsOffline) { $disk[0] | Set-Disk -IsOffline $false }
$partition = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
if ($partition.Count -ne 1 -or $partition[0].Offset -ne 1MB -or $partition[0].Size -ne 64MB) { throw 'Unexpected fixture partition.' }
$id = ([guid]$partition[0].Guid).ToString('B')
if ([IO.DriveInfo]::GetDrives().Name -contains 'R:\') { throw 'R: was already present.' }
if (Get-Service Ext2Fsd -ErrorAction SilentlyContinue) { throw 'Expected a fresh driver installation.' }
foreach ($store in 'Root','TrustedPublisher') {
    & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
    if ($LASTEXITCODE) { throw 'Could not trust guest certificate.' }
}
& "$dir\package\Install-Ext4.ps1"
if ($LASTEXITCODE) { throw 'Driver installation failed.' }
$out = Join-Path $dir 'flush-mount-output.txt'
$err = Join-Path $dir 'flush-mount-error.txt'
$exitFile = Join-Path $dir 'flush-mount-exit.txt'
$batch = Join-Path $dir 'flush-mount.cmd'
# Persist cmd's actual native exit code: Windows PowerShell Process.ExitCode
# can become null after Refresh/HasExited closes a short-lived process handle.
@(('"' + $ctl + '" mount --partition-id ' + $id + ' --letter R --read-write > "' + $out + '" 2> "' + $err + '"'),
  ('echo %errorlevel% > "' + $exitFile + '"')) | Set-Content -LiteralPath $batch -Encoding Ascii
$process = Start-Process -FilePath $env:ComSpec -ArgumentList @('/d','/c',$batch) -WindowStyle Hidden -PassThru
$deadline = [DateTime]::UtcNow.AddMinutes(3)
do {
    if ([IO.DriveInfo]::GetDrives().Name -contains 'R:\') { throw 'Failed-flush mount exposed R:.' }
    Start-Sleep -Milliseconds 50
    $process.Refresh()
    if ([DateTime]::UtcNow -gt $deadline) { throw 'Mount did not return after persistent flush EIO.' }
} while (!$process.HasExited)
$process.WaitForExit()
$code = [int](Get-Content -LiteralPath $exitFile -Raw).Trim()
Get-Content $out,$err | Write-Output
if (!$code) { throw 'Writable admission succeeded despite persistent flush EIO.' }
# Keep the guest alive for host-side QMP counters after admission has failed.
Write-Output "EXT4LAB FLUSH_REFUSAL code=$code"
for ($i=0; $i -lt 100; $i++) {
    if ([IO.DriveInfo]::GetDrives().Name -contains 'R:\') { throw 'Failed-flush mount later exposed R:.' }
    Start-Sleep -Milliseconds 100
}
& $ctl volumes list
if ($LASTEXITCODE) { throw 'Volume query failed.' }
Write-Output 'EXT4LAB FLUSH_NO_LETTER_CONFIRMED'
