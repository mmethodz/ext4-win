#requires -RunAsAdministrator
#requires -Modules Hyper-V
[CmdletBinding()]
param([ValidateRange(1,60)][int]$Samples = 1)
$ErrorActionPreference = 'Stop'
$lab = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../../build/vm')).FullName
$id = [guid](Get-Content -LiteralPath "$lab\machine.json" -Raw | ConvertFrom-Json).Id
$ns = 'root\virtualization\v2'
try {
    $vm = Get-VM -Id $id
    if ($vm.Name -ne 'Ext4Win-Lab') { throw 'Unexpected lab machine.' }
    $svc = Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService
    $computer = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "Name='$id'"
    $settings = Get-CimAssociatedInstance -InputObject $computer -Association Msvm_SettingsDefineState -ResultClassName Msvm_VirtualSystemSettingData | Select-Object -First 1
    for ($i = 0; $i -lt $Samples; $i++) {
        $vm = Get-VM -Id $id
        $vm | Select-Object Name,State,Status,Uptime,CPUUsage | Out-String | Set-Content -LiteralPath "$lab\hyperv-console.txt"
        if ($vm.State -eq 'Running') {
            $thumb = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -Arguments @{
                TargetSystem=$settings; WidthPixels=[uint16]800; HeightPixels=[uint16]600
            }
            if ($thumb.ReturnValue -ne 0) { throw "Hyper-V thumbnail returned $($thumb.ReturnValue)." }
            [IO.File]::WriteAllBytes("$lab\hyperv-console.rgb565", $thumb.ImageData)
        }
        if ($i + 1 -lt $Samples) { Start-Sleep -Seconds 20 }
    }
} catch {
    $_.Exception.Message | Add-Content -LiteralPath "$lab\hyperv-console.txt"
    throw
}
