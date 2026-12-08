[CmdletBinding()]
param([string]$Phase)
$ErrorActionPreference='Stop'
$computer=Get-CimInstance Win32_ComputerSystem
if($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win'){throw 'Only the disposable USB lab guest may be inspected.'}
Get-Disk | Format-List Number,FriendlyName,Size,BusType,LogicalSectorSize,PhysicalSectorSize
Get-CimInstance Win32_PnPEntity | Where-Object PNPDeviceID -Like 'USB*' | Select-Object Name,Status,ConfigManagerErrorCode,PNPDeviceID | Format-List
try { Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Ext2Fsd']]]" -MaxEvents 10 -ErrorAction Stop | ForEach-Object { $_.ToXml() } }
catch { Write-Output "No ext4 driver error events: $($_.Exception.Message)" }
Write-Output 'EXT4LAB USB_DIAGNOSTICS_CAPTURED'
