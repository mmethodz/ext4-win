# Startup entry point for the standalone, offline Windows guest.
[CmdletBinding()]
param([switch]$Bootstrap)
$ErrorActionPreference = 'Stop'
$system = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $system.Model -ne 'Ext4Win-Lab' -or $system.Manufacturer -ne 'ext4-win') {
    throw 'This program runs only inside the standalone ext4 test VM.'
}
$serial = [IO.Ports.SerialPort]::new('COM1', 115200)
$serial.Open()
$dir = 'C:\Ext4Lab'
$stageFile = Join-Path $dir 'stage.txt'
try {
    if ($Bootstrap) {
        $serial.WriteLine('EXT4LAB STAGING')
        $null = [IO.Directory]::CreateDirectory($dir)
        foreach ($file in (Get-ChildItem -LiteralPath $PSScriptRoot)) {
            Copy-Item -LiteralPath $file.FullName -Destination $dir -Recurse -Force
        }
        Expand-Archive -LiteralPath "$dir\python.zip" -DestinationPath "$dir\python" -Force
        & bcdedit.exe /set '{current}' testsigning on
        if ($LASTEXITCODE) { throw 'Could not enable guest test signing.' }
        Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -Name AutoReboot -Value 0
        $task = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Ext4Lab\Start-GuestTest.ps1'
        $null = Register-ScheduledTask -TaskName Ext4LabRun -Action $task -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force
        Set-Content -LiteralPath $stageFile -Value Mount
        $serial.WriteLine('EXT4LAB READY_FOR_FIXTURE')
    } else {
        $stage = (Get-Content -LiteralPath $stageFile -Raw).Trim()
        $serial.WriteLine("EXT4LAB STAGE $stage")
        # Send ordinary guest PowerShell and native output to the host serial log.
        if ($stage -eq 'Mount') { $phase = 'Initial' }
        elseif ($stage -eq 'Restore') { $phase = 'AfterRestart' }
        else { throw "Unexpected guest stage $stage." }
        # A fresh read-only lab DVD lets a cold boot pick up a repaired test
        # script or signed package while preserving the installed Windows guest.
        $dvd = Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction SilentlyContinue
        if ($dvd -and $dvd.DriveLetter) {
            $payload = $dvd.DriveLetter + ':\Ext4Lab'
            Copy-Item -LiteralPath "$payload\Test-MountedVolume.ps1" -Destination $dir -Force
            Copy-Item -LiteralPath "$payload\package" -Destination $dir -Recurse -Force
        }
        & "$dir\Test-MountedVolume.ps1" $phase *>&1 | Out-String -Stream | ForEach-Object { $serial.WriteLine($_) }
        if ($stage -eq 'Mount') {
            Set-Content -LiteralPath $stageFile -Value Restore
            $serial.WriteLine('EXT4LAB READY_FOR_RENUMBER')
        } else {
            Unregister-ScheduledTask -TaskName Ext4LabRun -Confirm:$false
            $serial.WriteLine('EXT4LAB COMPLETE')
        }
    }
} catch {
    $serial.WriteLine("EXT4LAB FAILED $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)")
} finally {
    $serial.Close()
}
Stop-Computer -Force
