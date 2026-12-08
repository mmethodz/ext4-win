#requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName='Driver')]
param(
    [Parameter(ParameterSetName='Map', Mandatory)][ValidateNotNullOrEmpty()][string]$MapAccount,
    [Parameter(ParameterSetName='Map', Mandatory)][ValidateRange(1,4294967294)][long]$Uid,
    [Parameter(ParameterSetName='Map', Mandatory)][ValidateRange(0,4294967294)][long]$Gid,
    [string]$PackageDirectory = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
$inf = Get-Item -LiteralPath (Join-Path $PackageDirectory 'Ext2Fsd.inf')
$ctl = Get-Item -LiteralPath (Join-Path $PackageDirectory 'ext4ctl.exe')
if ($PSCmdlet.ParameterSetName -eq 'Map') {
    $account = [Security.Principal.NTAccount]::new($MapAccount)
    $null = $account.Translate([Security.Principal.SecurityIdentifier])
}
$serviceNames = 'Ext2Fsd','Ext4Mount'
$pendingRemoval = @(foreach ($name in $serviceNames) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    if ((Get-ItemPropertyValue -LiteralPath $key -Name DeleteFlag -ErrorAction SilentlyContinue) -eq 1) { $name }
})
if ($pendingRemoval.Count) {
    throw "Windows is still removing $($pendingRemoval -join ', '). Close any open Services or Computer Management windows. If removal is still pending, restart Windows, then run this installer again."
}
$existingServices = @(Get-Service -Name $serviceNames -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
if ($existingServices.Count) {
    throw "Setup found an existing service ($($existingServices -join ', ')). For a driver replacement, uninstall the existing package first. To change only the account mapping, use ext4ctl users map."
}
if (![Environment]::Is64BitProcess) { throw 'Run this installer with 64-bit PowerShell.' }
if (-not ('Ext4Win.PrimitivePackage' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace Ext4Win {
    public static class PrimitivePackage {
        [DllImport("newdev.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        public static extern bool DiInstallDriverW(IntPtr parent, string inf, uint flags, out bool reboot);
    }
}
'@
}
$reboot = $false
Write-Verbose 'Staging the primitive driver package with Windows SetupAPI.'
if (![Ext4Win.PrimitivePackage]::DiInstallDriverW([IntPtr]::Zero, $inf.FullName, 0, [ref]$reboot)) {
    $installError = [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
    if ($installError.NativeErrorCode -eq [int]0x800B0100) {
        throw 'Windows could not find a driver package signature (0x800B0100). The default build is unsigned. A normal host needs a production-signed package. The test-signed build is for the disposable Windows guest.'
    }
    throw $installError
}
if ($reboot) { throw 'Windows requires a restart. After restarting, start Ext2Fsd and apply the account mapping with ext4ctl.' }
Write-Verbose 'Starting the Ext2Fsd kernel filesystem driver.'
Start-Service -Name Ext2Fsd
Write-Verbose 'Starting the Ext4Mount arrival service.'
Start-Service -Name Ext4Mount
if ($PSCmdlet.ParameterSetName -eq 'Map') {
    & $ctl.FullName users map $MapAccount --uid $Uid --gid $Gid
    if ($LASTEXITCODE -ne 0) { throw 'The driver is installed. Account mapping failed. Correct the account or IDs and repeat ext4ctl users map.' }
}
