# The ISO contains a password unique to this offline VM.
[CmdletBinding()]
param([PSCredential]$Credential, [Parameter(Mandatory)][string]$Destination, [string]$CredentialFile,
      [string]$Payload)
$ErrorActionPreference = 'Stop'
if ($CredentialFile) {
    if ($Credential) { throw 'Choose one credential source.' }
    $Credential = Import-Clixml -LiteralPath $CredentialFile
}
if (!$Credential) {
    $protected = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $Credential = [PSCredential]::new('EXT4LAB\Administrator', $protected)
    $Credential | Export-Clixml -LiteralPath ([IO.Path]::ChangeExtension($Destination, '.clixml'))
}
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class Ext4GuestIso {
    public static void Save(object source, string destination) {
        var stream = (IStream)source;
        var count = Marshal.AllocHGlobal(sizeof(int));
        try {
            using (var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write)) {
                var buffer = new byte[65536];
                for (;;) {
                    stream.Read(buffer, buffer.Length, count);
                    int n = Marshal.ReadInt32(count);
                    if (n == 0) break;
                    file.Write(buffer, 0, n);
                }
            }
        } finally { Marshal.FreeHGlobal(count); }
    }
}
'@
$source = New-Object -ComObject ADODB.Stream
$image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
try {
    $image.FileSystemsToCreate = 3  # ISO 9660 and Joliet
    $image.VolumeName = 'EXT4LABSETUP'
    $template = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Autounattend.xml.in'))
    $actions = ''
    if ($Payload) {
        $folder = Get-Item -LiteralPath $Payload
        if ($folder.Name -ne 'Ext4Lab' -or !(Test-Path -LiteralPath (Join-Path $folder.FullName 'Start-GuestTest.ps1'))) {
            throw 'Expected an Ext4Lab payload directory.'
        }
        $image.Root.AddTree($folder.FullName, $true)
        $actions = @'
<AutoLogon><Enabled>true</Enabled><LogonCount>1</LogonCount><Username>Administrator</Username><Password><Value>__GUEST_PASSWORD__</Value><PlainText>true</PlainText></Password></AutoLogon>
<FirstLogonCommands><SynchronousCommand wcm:action="add"><Order>1</Order><Description>Start offline ext4 driver lab</Description>
<CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$v=Get-Volume -FileSystemLabel EXT4LABSETUP; &amp; ($v.DriveLetter + ':\Ext4Lab\Start-GuestTest.ps1') -Bootstrap"</CommandLine>
</SynchronousCommand></FirstLogonCommands>
'@
    }
    $xml = $template.Replace('__LAB_COMMANDS__', $actions).Replace('__GUEST_PASSWORD__', [Security.SecurityElement]::Escape($Credential.GetNetworkCredential().Password))
    $source.Type = 1
    $source.Open()
    $source.Write([Text.Encoding]::UTF8.GetBytes($xml))
    $source.Position = 0
    $image.Root.AddFile('Autounattend.xml', $source)
    [Ext4GuestIso]::Save($image.CreateResultImage().ImageStream, $Destination)
} finally {
    $source.Close()
}
