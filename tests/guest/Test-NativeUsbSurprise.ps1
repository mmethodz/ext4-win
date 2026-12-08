[CmdletBinding()]
param([string]$Phase)
$ErrorActionPreference='Stop'
$computer=Get-CimInstance Win32_ComputerSystem
if($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win' -or $Phase -ne 'Initial'){throw 'Surprise removal requires a fresh disposable QEMU guest.'}
$dir='C:\Ext4Lab'
$dvd=Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$source=$dvd.DriveLetter+':\Ext4Lab'
Copy-Item -LiteralPath "$source\native_usb_surprise.py" -Destination $dir -Force
Copy-Item -LiteralPath "$source\usb-options.json" -Destination $dir -Force
$options=Get-Content -LiteralPath "$dir\usb-options.json" -Raw | ConvertFrom-Json
if(Get-Service Ext2Fsd -ErrorAction SilentlyContinue){throw 'Use a fresh guest overlay.'}
foreach($store in 'Root','TrustedPublisher'){
    & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
    if($LASTEXITCODE){throw 'Guest certificate trust failed.'}
}
& "$dir\package\Install-Ext4.ps1"
if($LASTEXITCODE){throw 'Driver installation failed.'}
$disk=@(Get-Disk | Where-Object{!$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000})
if($disk.Count -ne 1 -or $disk[0].BusType -ne 'USB' -or $disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne 512){throw 'Expected the private USB512n fixture.'}
if($disk[0].IsOffline){$disk[0] | Set-Disk -IsOffline $false}
$part=@(Get-Partition -DiskNumber $disk[0].Number | Where-Object GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}')
if($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB -or ([guid]$part[0].Guid).ToString() -ne $options.OriginalPartition){throw 'Original private GPT identity mismatch.'}
if($disk[0].IsReadOnly){$disk[0] | Set-Disk -IsReadOnly $false}
& "$dir\package\ext4ctl.exe" mount --partition-id ([guid]$options.OriginalPartition).ToString('B') --letter R --read-write
if($LASTEXITCODE){throw 'Original native USB mount failed.'}
& $env:ComSpec /d /c "$dir\python\python.exe $dir\native_usb_surprise.py $dir\usb-options.json --ctl $dir\package\ext4ctl.exe 2>&1"
if($LASTEXITCODE){
    try{Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Ext2Fsd']]]" -MaxEvents 8 -ErrorAction Stop | ForEach-Object{$_.ToXml()}}catch{}
    throw 'Surprise removal or replacement fencing failed.'
}
Write-Output 'EXT4LAB USB_SURPRISE_PASSED'
