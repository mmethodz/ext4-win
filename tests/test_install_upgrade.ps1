# Read-only installer preflight tests. No driver installation or service calls.
[CmdletBinding()]
param([string]$SignedPackage)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$source = Join-Path $root 'tools/Install-Ext4.ps1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors) { throw ($errors | Out-String) }
foreach ($function in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ne 'Value'},$false)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
$native = $ast.Find({param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.Contains('public static extern bool DiInstallDriverW')},$true)
Add-Type -TypeDefinition $native.Value
$work = Join-Path $root ('build/upgrade-check/unit-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$cases = [Collections.Generic.List[string]]::new()
function Pass([string]$Name,[scriptblock]$Body) { & $Body; $cases.Add($Name) }
function Reject([string]$Name,[scriptblock]$Body) {
    $failed = $false
    try { & $Body | Out-Null } catch { $failed = $true }
    if (!$failed) { throw "Expected refusal: $Name" }
    $cases.Add($Name)
}
function Require([bool]$Value,[string]$Message) { if (!$Value) { throw $Message } }
try {
    Pass 'native HRESULT policy' {
        foreach ($code in 0,-2146762487) { Require ([Ext4Win.PrimitivePackage]::AcceptIdentityStatus($code)) 'Valid/untrusted-root identity unexpectedly rejected.' }
        foreach ($code in -2146869232,-2146762496,-2146762495,-2146762748,5) {
            Require (![Ext4Win.PrimitivePackage]::AcceptIdentityStatus($code)) 'Invalid native signature status accepted.'
        }
    }
    if ($SignedPackage) {
        $signed = (Resolve-Path -LiteralPath $SignedPackage).Path
        Pass 'signed package identity without trust import' { $null = Get-Ext4PackageSigner $signed }
        $bad = Join-Path $work 'tampered'; $null = New-Item -ItemType Directory -Path $bad
        foreach ($name in 'Ext2Fsd.sys','ext4ctl.exe','Ext2Fsd.cat') { Copy-Item -LiteralPath (Join-Path $signed $name) -Destination $bad }
        $path = Join-Path $bad 'Ext2Fsd.sys'; $bytes = [IO.File]::ReadAllBytes($path)
        $pe = [BitConverter]::ToInt32($bytes,60)
        $section = $pe + 24 + [BitConverter]::ToUInt16($bytes,$pe+20)
        $offset = [BitConverter]::ToUInt32($bytes,$section+20) + 16
        $bytes[$offset] = $bytes[$offset] -bxor 1; [IO.File]::WriteAllBytes($path,$bytes)
        Pass 'changed PE digest is detected by Windows' {
            Require ([Ext4Win.PrimitivePackage]::VerifyFile($path) -eq -2146869232) 'Expected TRUST_E_BAD_DIGEST.'
        }
        Reject 'changed signed SYS preflight' { Get-Ext4PackageSigner $bad }
    }
    $old = Join-Path $work 'old'; $new = Join-Path $work 'new'
    $script:OldDirectory=$old; $script:NewDirectory=$new
    foreach ($directory in $old,$new) {
        $null = New-Item -ItemType Directory -Path $directory
        foreach ($name in 'Ext2Fsd.sys','ext4ctl.exe','Ext2Fsd.cat') { [IO.File]::WriteAllText((Join-Path $directory $name),'synthetic policy fixture') }
    }
    $template = Get-Content -LiteralPath (Join-Path $root 'package/Ext2Fsd.inf') -Raw
    $oldInf = $template -replace '(?m)^DriverVer\s*=.*$','DriverVer = 12/01/2026,0.71.1.3'
    $newInf = $template -replace '(?m)^DriverVer\s*=.*$','DriverVer = 12/09/2026,0.71.1.6'
    [IO.File]::WriteAllText((Join-Path $old 'Ext2Fsd.inf'),$oldInf)
    function Reset-New { [IO.File]::WriteAllText((Join-Path $new 'Ext2Fsd.inf'),$newInf); $script:CandidateVersion='0.71.1.6'; $script:DifferentSigner=$false }
    # Mock only policy fixtures; real WinVerifyTrust was tested above.
    function Get-Item([string]$LiteralPath) {
        $file = Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath
        if ($file.Name -eq 'Ext2Fsd.sys' -and $file.DirectoryName -in $script:OldDirectory,$script:NewDirectory) {
            $version = if ($file.DirectoryName -eq $script:OldDirectory) { '0.71.1.3' } else { $script:CandidateVersion }
            return [pscustomobject]@{FullName=$file.FullName;DirectoryName=$file.DirectoryName;PSIsContainer=$false;Attributes=$file.Attributes;VersionInfo=[pscustomobject]@{FileVersion=$version}}
        }
        return $file
    }
    function Get-Ext4PackageSigner([string]$Directory) {
        if ($script:DifferentSigner -and $Directory -eq $script:NewDirectory) { return 'other-certificate' }
        return 'same-certificate'
    }
    Reset-New
    Pass 'same-layout newer package' { Require ((Get-Ext4PackageUpgrade $old $new).NewVersion -eq [version]'0.71.1.6') 'Wrong planned version.' }
    Pass 'INF whitespace and comments' {
        [IO.File]::WriteAllText((Join-Path $new 'Ext2Fsd.inf'),($newInf.Replace('CopyFiles = DriverFiles','CopyFiles=DriverFiles ; harmless comment')))
        $null = Get-Ext4PackageUpgrade $old $new
    }
    Reset-New
    $script:DifferentSigner=$true
    Reject 'different signer' { Get-Ext4PackageUpgrade $old $new }; Reset-New
    [IO.File]::WriteAllText((Join-Path $new 'Ext2Fsd.inf'),$newInf.Replace('ext4-win','other-provider'))
    Reject 'wrong provider' { Get-Ext4PackageUpgrade $old $new }; Reset-New
    [IO.File]::WriteAllText((Join-Path $new 'Ext2Fsd.inf'),$newInf.Replace('CodePage,0x00000000,"utf8"','CodePage,0x00000000,"other"'))
    Reject 'service configuration change' { Get-Ext4PackageUpgrade $old $new }; Reset-New
    [IO.File]::WriteAllText((Join-Path $new 'Ext2Fsd.inf'),$oldInf); $script:CandidateVersion='0.71.1.3'
    Reject 'same version' { Get-Ext4PackageUpgrade $old $new }; Reset-New
    [IO.File]::WriteAllText((Join-Path $new 'Ext2Fsd.inf'),$newInf.Replace('0.71.1.6','0.71.1.2')); $script:CandidateVersion='0.71.1.2'
    Reject 'downgrade' { Get-Ext4PackageUpgrade $old $new }; Reset-New
    $script:CandidateVersion='0.71.1.5'
    Reject 'SYS and INF disagree' { Get-Ext4PackageUpgrade $old $new }; Reset-New
    $marker=Join-Path $new 'LAB-512N-DO-NOT-INSTALL.txt'; [IO.File]::WriteAllText($marker,'lab')
    Reject 'research marker' { Get-Ext4PackageUpgrade $old $new }; Remove-Item -LiteralPath $marker
    [IO.File]::WriteAllText((Join-Path $new 'Ext2Fsd.sys'),'EXT4LAB512N_TEST')
    Reject 'research binary without marker' { Get-Ext4PackageUpgrade $old $new }
    Reject 'service outside Driver Store' { Resolve-Ext4ServiceBinary 'C:\Other\Ext2Fsd.sys' 'Ext2Fsd.sys' }
    $report = [pscustomobject]@{Passed=$true; Cases=$cases.ToArray(); NativeInstallCalls=0; ServiceMutations=0; CertificateImports=0}
    $report | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $work 'report.json')
    $report | ConvertTo-Json -Depth 3
} finally {
    # Only the small generated fixtures, never external package or host state.
    foreach ($directory in 'old','new','tampered') {
        $path=Join-Path $work $directory
        if (Test-Path -LiteralPath $path) {
            if ([IO.Path]::GetFullPath($path).StartsWith([IO.Path]::GetFullPath($work)+'\',[StringComparison]::OrdinalIgnoreCase)) {
                Remove-Item -LiteralPath $path -Recurse -Force
            } else { throw 'Unexpected test cleanup path.' }
        }
    }
}
