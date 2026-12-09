#requires -RunAsAdministrator
<#
.SYNOPSIS
Installs ext4-win, or upgrades a validated existing same-signer package.
.EXAMPLE
.\Install-Ext4.ps1 -Upgrade
Run from the newer package in elevated 64-bit PowerShell. Windows validates
the package; save your work and restart Windows after it is accepted. Setup
does not unmount volumes, remove mappings/enrollment, import trust, or reboot.
#>
[CmdletBinding(DefaultParameterSetName='Driver')]
param(
    [Parameter(ParameterSetName='Map', Mandatory)][ValidateNotNullOrEmpty()][string]$MapAccount,
    [Parameter(ParameterSetName='Map', Mandatory)][ValidateRange(1,4294967294)][long]$Uid,
    [Parameter(ParameterSetName='Map', Mandatory)][ValidateRange(0,4294967294)][long]$Gid,
    [Parameter(ParameterSetName='Upgrade', Mandatory)][switch]$Upgrade,
    [string]$PackageDirectory = $PSScriptRoot
)

# Upgrade accepts the same primitive package layout and signing identity only.
# No services, mappings, mount points or certificate stores are changed here.
function Get-Ext4InfIdentity([string]$Path) {
    $sections = @{}
    $canonical = [Collections.Generic.List[string]]::new()
    $section = ''
    foreach ($raw in Get-Content -LiteralPath $Path) {
        $line = ($raw -replace ';(?=(?:[^"]*"[^"]*")*[^"]*$).*$', '').Trim()
        if (!$line -or $line.StartsWith(';')) { continue }
        if ($line -match '^\[([^\]]+)\]$') {
            $section = $Matches[1]
            if ($sections.ContainsKey($section)) { throw 'Duplicate upgrade INF section.' }
            $sections[$section] = [Collections.Generic.List[string]]::new()
        } else {
            if (!$section) { throw 'Invalid upgrade INF structure.' }
            $sections[$section].Add($line)
        }
        if ($section -ne 'Version' -or $line -notmatch '^DriverVer\s*=') {
            $canonical.Add(($line -replace '\s*=\s*','=' -replace '\s*,\s*',',').ToLowerInvariant())
        }
    }
    function Value([string]$SectionName,[string]$Name) {
        $values = @($sections[$SectionName] | Where-Object { $_ -match ('^' + [regex]::Escape($Name) + '\s*=') })
        if ($values.Count -ne 1) { throw "Upgrade INF requires one $SectionName/$Name value." }
        return ($values[0] -split '=',2)[1].Trim()
    }
    $provider = Value 'Version' 'Provider'
    if ($provider -match '^%([^%]+)%$') { $provider = Value 'Strings' $Matches[1] }
    if ($provider.Trim('"') -ne 'ext4-win' -or
        (Value 'Version' 'Class') -ne 'ExtendedFileSystem' -or
        (Value 'Version' 'ClassGuid') -ne '{19290421-C680-482C-9068-E87D5FE49CA4}' -or
        (Value 'Version' 'CatalogFile') -ne 'Ext2Fsd.cat' -or
        (Value 'Service' 'ServiceBinary') -ne '%13%\Ext2Fsd.sys' -or
        (Value 'Service' 'ServiceType') -ne '2' -or
        (Value 'MountService' 'ServiceBinary') -ne '%13%\ext4ctl.exe' -or
        (Value 'MountService' 'ServiceType') -ne '16' -or
        (Value 'MountService' 'Dependencies') -ne 'Ext2Fsd' -or
        !$sections.ContainsKey('DefaultInstall.NTamd64.Services') -or
        $sections.ContainsKey('Manufacturer')) {
        throw 'Upgrade requires the ext4-win x64 primitive driver package.'
    }
    $services = @($sections['DefaultInstall.NTamd64.Services'])
    if ($services.Count -ne 2 -or
        $services[0] -notmatch '^AddService\s*=\s*Ext2Fsd,0x00000000,Service$' -or
        $services[1] -notmatch '^AddService\s*=\s*Ext4Mount,0x00000000,MountService$') {
        throw 'Unexpected upgrade INF services.'
    }
    $version = (Value 'Version' 'DriverVer') -split ','
    if ($version.Count -ne 2) { throw 'Invalid upgrade DriverVer.' }
    [pscustomobject]@{
        Version = [version]$version[1].Trim()
        Date = [DateTime]::ParseExact($version[0].Trim(),'MM/dd/yyyy',[Globalization.CultureInfo]::InvariantCulture)
        Canonical = $canonical -join "`n"
    }
}

function Resolve-Ext4ServiceBinary([string]$ImagePath,[string]$Name) {
    $path = [Environment]::ExpandEnvironmentVariables($ImagePath).Trim('"')
    if ($path.StartsWith('\??\')) { $path = $path.Substring(4) }
    if ($path.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) {
        $path = Join-Path $env:SystemRoot $path.Substring(12)
    }
    $path = [IO.Path]::GetFullPath($path)
    $repository = Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository'
    $pattern = '^' + [regex]::Escape($repository) + '\\ext2fsd\.inf_amd64_[0-9a-f]{16,64}\\' + [regex]::Escape($Name) + '$'
    if ($path -notmatch $pattern) { throw 'Existing service does not use the expected ext4-win Driver Store path.' }
    $file = Get-Item -LiteralPath $path
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ((Get-Item -LiteralPath $file.DirectoryName).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Redirected service files cannot be upgraded.'
    }
    return $file.FullName
}

function Get-Ext4PackageSigner([string]$Directory) {
    $certificate = $null
    foreach ($name in 'Ext2Fsd.sys','ext4ctl.exe','Ext2Fsd.cat') {
        $path = Join-Path $Directory $name
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -notin 'Valid','UnknownError','NotTrusted' -or !$signature.SignerCertificate) {
            throw "Upgrade rejected the $name signature ($($signature.Status)): $($signature.StatusMessage)"
        }
        $status = [Ext4Win.PrimitivePackageV2]::VerifyFile($path)
        if (![Ext4Win.PrimitivePackageV2]::AcceptIdentityStatus($status)) {
            throw ('Windows rejected the {0} signature (0x{1:X8}). No certificate trust was changed.' -f $name, ([long]$status -band 0xffffffffL))
        }
        if ($status) { Write-Verbose "$name has an untrusted root. Only identity preflight accepts this exact status; Windows installation policy remains authoritative." }
        $signer = [Convert]::ToBase64String($signature.SignerCertificate.RawData)
        if ($certificate -and $signer -cne $certificate) { throw 'Upgrade package files have different signer certificates.' }
        $certificate = $signer
    }
    return $certificate
}

function Get-Ext4ServiceRegistryState([string]$Name,[switch]$AllowMissingKey) {
    try {
        Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -ErrorAction Stop
    } catch [System.Management.Automation.ItemNotFoundException] {
        if (!$AllowMissingKey) { throw }
        return $null
    }
}

function Test-Ext4ServicePendingDeletion([object]$State) {
    if ($null -eq $State) { return $false }
    # DeleteFlag is optional. Do not query a missing registry value or use
    # direct member access, which throws under Windows PowerShell strict mode.
    $flag = $State.PSObject.Properties['DeleteFlag']
    return ($null -ne $flag -and $flag.Value -eq 1)
}

function Get-Ext4UpgradePlan([string]$Directory) {
    $driverService = Get-Ext4ServiceRegistryState 'Ext2Fsd'
    $mountService = Get-Ext4ServiceRegistryState 'Ext4Mount'
    if ($driverService.Type -ne 2 -or $mountService.Type -ne 16 -or
        (Test-Ext4ServicePendingDeletion $driverService) -or (Test-Ext4ServicePendingDeletion $mountService) -or
        @($mountService.DependOnService).Count -ne 1 -or $mountService.DependOnService[0] -ne 'Ext2Fsd') {
        throw 'Upgrade requires the existing ext4-win filesystem and arrival services without pending deletion.'
    }
    $driver = Resolve-Ext4ServiceBinary $driverService.ImagePath 'Ext2Fsd.sys'
    $arrival = Resolve-Ext4ServiceBinary $mountService.ImagePath 'ext4ctl.exe'
    $installed = Split-Path -Parent $driver
    if ((Split-Path -Parent $arrival) -ne $installed) { throw 'Existing ext4-win services belong to different packages.' }
    Get-Ext4PackageUpgrade $installed $Directory
}

function Get-Ext4PackageUpgrade([string]$Installed,[string]$Directory) {
    $driver = Join-Path $Installed 'Ext2Fsd.sys'
    $candidate = (Get-Item -LiteralPath $Directory).FullName
    foreach ($folder in $Installed,$candidate) {
        if (Test-Path -LiteralPath (Join-Path $folder 'LAB-512N-DO-NOT-INSTALL.txt')) { throw 'Research packages cannot use -Upgrade.' }
        foreach ($name in 'Ext2Fsd.inf','Ext2Fsd.sys','ext4ctl.exe','Ext2Fsd.cat') {
            $file = Get-Item -LiteralPath (Join-Path $folder $name)
            if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Upgrade requires plain package files.' }
        }
        if ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Join-Path $folder 'Ext2Fsd.sys'))).Contains('EXT4LAB512N_TEST')) {
            throw 'The binary identifies a research driver; -Upgrade accepts normal packages only.'
        }
    }
    $old = Get-Ext4InfIdentity (Join-Path $Installed 'Ext2Fsd.inf')
    $new = Get-Ext4InfIdentity (Join-Path $candidate 'Ext2Fsd.inf')
    if ($old.Canonical -cne $new.Canonical) { throw 'Upgrade changes the INF service/configuration layout; review and install that change separately.' }
    if ($new.Version -le $old.Version -or $new.Date -lt $old.Date) { throw 'Upgrade requires a strictly newer driver version and no older INF date.' }
    if ([version](Get-Item -LiteralPath $driver).VersionInfo.FileVersion -ne $old.Version -or
        [version](Get-Item -LiteralPath (Join-Path $candidate 'Ext2Fsd.sys')).VersionInfo.FileVersion -ne $new.Version) {
        throw 'The INF and SYS versions disagree.'
    }
    $expectedSigner = Get-Ext4PackageSigner $Installed
    if ((Get-Ext4PackageSigner $candidate) -ne $expectedSigner) { throw 'Upgrade signer differs from the validated installed package.' }
    [pscustomobject]@{ OldVersion=$old.Version; NewVersion=$new.Version; Signer=$expectedSigner; Inf=(Join-Path $candidate 'Ext2Fsd.inf') }
}

$ErrorActionPreference = 'Stop'
$inf = Get-Item -LiteralPath (Join-Path $PackageDirectory 'Ext2Fsd.inf')
$ctl = Get-Item -LiteralPath (Join-Path $PackageDirectory 'ext4ctl.exe')
if ($PSCmdlet.ParameterSetName -eq 'Map') {
    $account = [Security.Principal.NTAccount]::new($MapAccount)
    $null = $account.Translate([Security.Principal.SecurityIdentifier])
}
$serviceNames = 'Ext2Fsd','Ext4Mount'
$pendingRemoval = @(foreach ($name in $serviceNames) {
    $state = Get-Ext4ServiceRegistryState $name -AllowMissingKey
    if (Test-Ext4ServicePendingDeletion $state) { $name }
})
if ($pendingRemoval.Count) {
    throw "Windows is still removing $($pendingRemoval -join ', '). Close any open Services or Computer Management windows. If removal is still pending, restart Windows, then run this installer again."
}
$existingServices = @(Get-Service -Name $serviceNames -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
if ($existingServices.Count -and !$Upgrade) {
    throw "Setup found an existing service ($($existingServices -join ', ')). Use -Upgrade with a newer same-signer ext4-win package for an in-place update. To change only the account mapping, use ext4ctl users map."
}
if (![Environment]::Is64BitProcess) { throw 'Run this installer with 64-bit PowerShell.' }
# A previous installer may have loaded PrimitivePackage in this same process.
# CLR types cannot be extended/replaced; keep the extended helper distinct.
if (-not ('Ext4Win.PrimitivePackageV2' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace Ext4Win {
    public static class PrimitivePackageV2 {
        [DllImport("newdev.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        public static extern bool DiInstallDriverW(IntPtr parent, string inf, uint flags, out bool reboot);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TrustFile {
            public uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] public string Path;
            public IntPtr File, Subject;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData {
            public uint Size;
            public IntPtr Policy, Client;
            public uint Ui, Revocation, Choice;
            public IntPtr File;
            public uint Action;
            public IntPtr State, Url;
            public uint Flags, Context;
            public IntPtr SignatureSettings;
        }
        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

        public static bool AcceptIdentityStatus(int status) {
            // Same-signer identity is not installation permission. SetupAPI
            // still verifies the catalog and enforces machine signing policy.
            return status == 0 || status == unchecked((int)0x800B0109); // CERT_E_UNTRUSTEDROOT only
        }
        public static int VerifyFile(string path) {
            TrustFile file = new TrustFile();
            file.Size = (uint)Marshal.SizeOf(typeof(TrustFile));
            file.Path = path;
            IntPtr buffer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(TrustFile)));
            Marshal.StructureToPtr(file, buffer, false);
            TrustData data = new TrustData();
            data.Size = (uint)Marshal.SizeOf(typeof(TrustData));
            data.Ui = 2; // WTD_UI_NONE
            data.Choice = 1; // WTD_CHOICE_FILE
            data.File = buffer;
            data.Action = 1; // WTD_STATEACTION_VERIFY
            Guid action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            try { return WinVerifyTrust(new IntPtr(-1), ref action, ref data); }
            finally {
                data.Action = 2; // WTD_STATEACTION_CLOSE
                WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                Marshal.DestroyStructure(buffer, typeof(TrustFile));
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}
'@
}
$upgradePlan = $null
if ($Upgrade) {
    if ($existingServices.Count -ne 2) { throw '-Upgrade requires both existing ext4-win services; omit it for a fresh installation.' }
    $upgradePlan = Get-Ext4UpgradePlan $PackageDirectory
    Write-Output "Verified ext4-win upgrade $($upgradePlan.OldVersion) -> $($upgradePlan.NewVersion)."
}
$reboot = $false
Write-Verbose 'Staging the primitive driver package with Windows SetupAPI.'
if (![Ext4Win.PrimitivePackageV2]::DiInstallDriverW([IntPtr]::Zero, $inf.FullName, 0, [ref]$reboot)) {
    $installError = [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
    if ($Upgrade -and $installError.NativeErrorCode -eq [int]0x800B0109) {
        throw 'Windows rejected the upgrade because its signing chain ends in an untrusted root (0x800B0109). Matching the installed signer does not grant installation trust. Review the verified public signing certificate and Windows driver-signing policy; setup did not import certificates or override that policy.'
    }
    if ($installError.NativeErrorCode -eq [int]0x800B0100) {
        throw 'Windows could not find a driver package signature (0x800B0100). The default build is unsigned. A normal host needs a production-signed package. The test-signed build is for the disposable Windows guest.'
    }
    throw $installError
}
if ($Upgrade) {
    Write-Output 'Windows accepted the package upgrade. Save your work and restart Windows before testing the new driver. The loaded filesystem driver cannot be replaced by restarting its service. Existing mappings and permanent enrollments were not removed. Setup did not restart Windows or change certificate trust.'
    return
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
