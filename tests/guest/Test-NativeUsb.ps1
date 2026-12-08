[CmdletBinding()]
param([string]$Phase)
$ErrorActionPreference='Stop'
$computer=Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -ne 'EXT4LAB' -or $computer.Model -ne 'Ext4Win-Lab' -or $computer.Manufacturer -ne 'ext4-win' -or $Phase -ne 'Initial') { throw 'USB tests require a fresh disposable QEMU guest.' }
$dir='C:\Ext4Lab'
$dvd=Get-Volume -FileSystemLabel EXT4LABSETUP -ErrorAction Stop
$source=$dvd.DriveLetter+':\Ext4Lab'
foreach($name in 'native_usb.py','native_flush_fault.py','native_geometry.py'){Copy-Item -LiteralPath "$source\$name" -Destination $dir -Force}
$options=Get-Content -LiteralPath "$source\usb-options.json" -Raw | ConvertFrom-Json
$ctl="$dir\package\ext4ctl.exe"
function Invoke-Ctl {
    try { & $ctl @args; if($LASTEXITCODE){throw "ext4ctl failed $LASTEXITCODE"} }
    catch {
        try { Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Ext2Fsd']]]" -MaxEvents 8 -ErrorAction Stop | ForEach-Object { Write-Host $_.ToXml() } }
        catch { Write-Host "Could not capture USB driver event diagnostics: $($_.Exception.Message)" }
        throw
    }
}
function Fixture {
    $disk=@(Get-Disk | Where-Object{!$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000})
    if($disk.Count -ne 1){
        Get-Disk | Format-List Number,FriendlyName,Size,BusType,LogicalSectorSize,PhysicalSectorSize | Out-String | Write-Host
        Get-CimInstance Win32_PnPEntity | Where-Object PNPDeviceID -Like 'USB*' | Select-Object Name,Status,ConfigManagerErrorCode,PNPDeviceID | Format-List | Out-String | Write-Host
        throw 'Expected one private 66MiB fixture.'
    }
    if($disk[0].IsOffline){$disk[0] | Set-Disk -IsOffline $false}
    $part=@(Get-Partition -DiskNumber $disk[0].Number | Where-Object GptType -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}')
    if($part.Count -ne 1 -or $part[0].Offset -ne 1MB -or $part[0].Size -ne 64MB){throw 'Unexpected USB fixture partition.'}
    # Windows Server SAN policy can mark an emulated SAS disk read-only.
    # This applies solely to the identified private 66MiB fixture in EXT4LAB.
    if($disk[0].IsReadOnly){
        Write-Host "USB_CLEAR_PRIVATE_READONLY disk=$($disk[0].Number)"
        $disk[0] | Set-Disk -IsReadOnly $false
    }
    Write-Host "USB_GEOMETRY disk=$($disk[0].Number) bus=$($disk[0].BusType) logical=$($disk[0].LogicalSectorSize) physical=$($disk[0].PhysicalSectorSize)"
    & $env:ComSpec /d /c "$dir\python\python.exe $dir\native_geometry.py $($disk[0].Number) $($part[0].PartitionNumber) 2>&1" | Write-Host
    if($LASTEXITCODE){throw 'USB alignment descriptor query failed.'}
    if($disk[0].LogicalSectorSize -ne 512 -or $disk[0].PhysicalSectorSize -ne $options.PhysicalSector){throw 'Unexpected reported USB atomicity geometry.'}
    return @{Disk=$disk[0];Part=$part[0]}
}
if(Get-Service Ext2Fsd -ErrorAction SilentlyContinue){throw 'Expected a fresh driver package installation.'}
foreach($store in 'Root','TrustedPublisher'){
    & certutil.exe -f -addstore $store "$dir\guest-signing.cer"
    if($LASTEXITCODE){throw 'Guest certificate trust failed.'}
}
& "$dir\package\Install-Ext4.ps1"
if($LASTEXITCODE){throw 'Driver installation failed.'}
# Return a single hashtable; diagnostics go to the host stream.
$row=Fixture
$id=([guid]$row.Part.Guid).ToString('B')
Invoke-Ctl mount --partition-id $id --letter R --read-write
if($options.Case -eq 'flush'){
    & $env:ComSpec /d /c "$dir\python\python.exe $dir\native_flush_fault.py R:\ --expect journal-flush --disk $($row.Disk.Number) --partition $($row.Part.PartitionNumber) --partition-guid $($row.Part.Guid) 2>&1"
    if($LASTEXITCODE){throw 'USB lower flush failure was incorrectly acknowledged.'}
    & $env:ComSpec /d /c "$dir\python\python.exe $dir\native_usb.py probe R:\ --disk $($row.Disk.Number) --partition $($row.Part.PartitionNumber) --partition-guid $($row.Part.Guid) 2>&1"
    if($LASTEXITCODE){throw 'Guarded SCSI flush result capture failed.'}
    Write-Output 'EXT4LAB USB_FLUSH_READY'
    Start-Sleep -Seconds 180
    throw 'Host did not preserve the USB failed-flush capture.'
}
& $env:ComSpec /d /c "$dir\python\python.exe $dir\native_usb.py write R:\ 2>&1"
if($LASTEXITCODE){throw 'USB native namespace workload failed.'}
Invoke-Ctl unmount R:
if([IO.DriveInfo]::GetDrives().Name -contains 'R:\'){throw 'USB dismount left R: visible.'}
if($options.Case -eq 'reattach'){
    Write-Output 'EXT4LAB USB_DETACH_READY'
    $deadline=[DateTime]::UtcNow.AddSeconds(90)
    do {
        $gone=@(Get-Disk | Where-Object{!$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000}).Count -eq 0
        if($gone){break}
        Start-Sleep -Milliseconds 250
    } while([DateTime]::UtcNow -lt $deadline)
    if(!$gone){throw 'Windows never observed physical USB detach.'}
    Write-Output 'EXT4LAB USB_DETACHED'
    $deadline=[DateTime]::UtcNow.AddSeconds(90)
    do {
        $present=@(Get-Disk | Where-Object{!$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 69632000}).Count -eq 1
        if($present){break}
        Start-Sleep -Milliseconds 250
    } while([DateTime]::UtcNow -lt $deadline)
    if(!$present){throw 'Windows never observed physical USB reattach.'}
    $again=Fixture
    if(([guid]$again.Part.Guid).ToString('B') -ne $id){throw 'Partition identity changed on USB reattach.'}
    Invoke-Ctl mount --partition-id $id --letter R --read-write
    & $env:ComSpec /d /c "$dir\python\python.exe $dir\native_usb.py reattach R:\ 2>&1"
    if($LASTEXITCODE){throw 'USB reattach data/append test failed.'}
    Invoke-Ctl unmount R:
    Write-Output 'EXT4LAB USB_REATTACH_PASSED'
}
Write-Output 'EXT4LAB USB_HEALTHY_PASSED'
