# Build a package for this disposable VM. Its private key stays in the build tree.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../..')).FullName
$lab = [IO.Directory]::CreateDirectory((Join-Path $root 'build/vm')).FullName
$pfx = Join-Path $lab 'guest-signing.pfx'
$cer = Join-Path $lab 'guest-signing.cer'
if (!(Test-Path -LiteralPath $pfx) -and !(Test-Path -LiteralPath $cer)) {
    $key = [Security.Cryptography.RSA]::Create(3072)
    try {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=ext4-win disposable guest', $key, [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $usages = [Security.Cryptography.OidCollection]::new()
        $null = $usages.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($usages, $true))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
        $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-2), [DateTimeOffset]::UtcNow.AddDays(30))
        try {
            [IO.File]::WriteAllBytes($pfx, $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, ''))
            [IO.File]::WriteAllBytes($cer, $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
        } finally { $cert.Dispose() }
    } finally { $key.Dispose() }
}
if (!(Test-Path -LiteralPath $cer) -or !(Test-Path -LiteralPath $pfx)) { throw 'Incomplete guest signing identity.' }
& python (Join-Path $root 'tools/build.py') --sign-pfx $pfx --output-dir (Join-Path $lab 'package')
if ($LASTEXITCODE) { throw 'Guest package build failed.' }
& python (Join-Path $PSScriptRoot 'pack_runtime.py') (Join-Path $lab 'python.zip')
if ($LASTEXITCODE) { throw 'Guest test runtime build failed.' }
