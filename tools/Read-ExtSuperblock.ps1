# Read one filesystem header from an explicitly selected physical partition.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][uint32]$DiskNumber,
    [Parameter(Mandatory)][uint32]$PartitionNumber,
    [string]$ExpectedModel,
    [string]$Report
)
$ErrorActionPreference = 'Stop'
try {
    $disk = Get-Disk -Number $DiskNumber
    $part = Get-Partition -DiskNumber $DiskNumber -PartitionNumber $PartitionNumber
    if ($ExpectedModel -and $disk.FriendlyName -ne $ExpectedModel) { throw 'Disk model changed.' }
    if ($part.Size -lt 4096 -or $disk.LogicalSectorSize -notin 512, 1024, 2048, 4096) {
        throw 'Unsupported partition size or logical sector size.'
    }

    Add-Type -TypeDefinition @'
using Microsoft.Win32.SafeHandles;
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class ExtSuperblockReader {
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle h, long offset, out long position, uint method);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, [Out] byte[] bytes, uint count,
        out uint read, IntPtr overlapped);

    public static byte[] Read(uint disk, long offset) {
        using (var h = CreateFile(@"\\.\PhysicalDrive" + disk, 0x80000000, 3,
                                  IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            long position;
            uint read;
            var sector = new byte[4096];
            if (h.IsInvalid || !SetFilePointerEx(h, offset, out position, 0)
                    || !ReadFile(h, sector, 4096, out read, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (read != sector.Length) throw new InvalidOperationException("Short partition read.");
            var super = new byte[1024];
            Array.Copy(sector, 1024, super, 0, 1024);
            return super;
        }
    }
}
'@
    $sb = [ExtSuperblockReader]::Read($DiskNumber, $part.Offset)
    $result = [ordered]@{
        Model = $disk.FriendlyName
        DiskNumber = $DiskNumber
        PartitionNumber = $PartitionNumber
        PartitionBytes = $part.Size
        SectorBytes = $disk.LogicalSectorSize
        Magic = '0x{0:x4}' -f [BitConverter]::ToUInt16($sb, 56)
        Compat = '0x{0:x8}' -f [BitConverter]::ToUInt32($sb, 92)
        Incompat = '0x{0:x8}' -f [BitConverter]::ToUInt32($sb, 96)
        ReadOnlyCompat = '0x{0:x8}' -f [BitConverter]::ToUInt32($sb, 100)
    }
    if ($Report) {
        # The unprivileged mount-check tests can validate the original header offline.
        $result.SuperblockBase64 = [Convert]::ToBase64String($sb)
        $result | ConvertTo-Json | Set-Content -LiteralPath $Report -Encoding UTF8
    } else {
        [pscustomobject]$result
    }
} catch {
    if ($Report) {
        @{ Error = $_.Exception.Message } | ConvertTo-Json | Set-Content -LiteralPath $Report -Encoding UTF8
    }
    throw
}
