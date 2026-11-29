<#
.SYNOPSIS
  Safely flash a NulKast-FW hybrid UEFI+BIOS ISO to a Windows USB flash drive (raw DD mode).
.EXAMPLE
  # List connected USB drives first:
  .\scripts\win-flash-usb.ps1 -List

  # Flash ISO to USB Disk 2 (run PowerShell as Administrator):
  .\scripts\win-flash-usb.ps1 -DiskNumber 2 -IsoPath .\dist\nulkast-fw-debian13-unattended-amd64.iso
#>
param(
    [switch]$List,
    [int]$DiskNumber = -1,
    [string]$IsoPath = ""
)

$ErrorActionPreference = "Stop"

if ($List) {
    $usbDisks = Get-Disk | Where-Object { $_.BusType -eq 'USB' }
    if (-not $usbDisks) {
        Write-Host "No USB flash drives detected. Plug in a 2 GB+ USB stick and re-run with -List." -ForegroundColor Yellow
        exit 0
    }
    $usbDisks | Select-Object Number, FriendlyName, @{N='SizeGB';E={[math]::Round($_.Size/1GB,2)}}, PartitionStyle, OperationalStatus | Format-Table -AutoSize
    exit 0
}

if ($DiskNumber -lt 0 -or [string]::IsNullOrWhiteSpace($IsoPath)) {
    Write-Host "Usage: .\scripts\win-flash-usb.ps1 -List" -ForegroundColor Cyan
    Write-Host "       .\scripts\win-flash-usb.ps1 -DiskNumber <N> -IsoPath <path\to\nulkast-fw.iso>" -ForegroundColor Cyan
    exit 1
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Please run this PowerShell terminal as Administrator to write raw sectors to a USB drive."
}

$resolvedIso = (Resolve-Path -Path $IsoPath -ErrorAction Stop).Path
$isoLen = (Get-Item $resolvedIso).Length
$disk = Get-Disk -Number $DiskNumber -ErrorAction Stop

# Safety guardrails: NEVER allow flashing a system/boot or non-USB disk
if ($disk.IsSystem -or $disk.IsBoot) {
    throw "SAFETY LOCK: Disk $DiskNumber is a Windows System/Boot disk! Aborting."
}
if ($disk.BusType -ne 'USB') {
    throw "SAFETY LOCK: Disk $DiskNumber has BusType '$($disk.BusType)' (expected 'USB'). Aborting."
}
if ($disk.IsReadOnly) {
    throw "Disk $DiskNumber is write-protected (Read-Only)."
}
if ($disk.Size -lt $isoLen) {
    throw "USB drive ($([math]::Round($disk.Size/1MB,0)) MB) is smaller than ISO ($([math]::Round($isoLen/1MB,0)) MB)."
}

Write-Host "Target USB : Disk $DiskNumber - $($disk.FriendlyName) ($([math]::Round($disk.Size/1GB,2)) GB)" -ForegroundColor Yellow
Write-Host "Source ISO : $resolvedIso ($([math]::Round($isoLen/1MB,1)) MB)" -ForegroundColor Cyan

# Unmount drive letters and clear existing partitions
Get-Partition -DiskNumber $DiskNumber -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object {
    $dl = $_.DriveLetter
    Write-Host "Unmounting ${dl}:\ ..."
    Remove-PartitionAccessPath -DiskNumber $DiskNumber -PartitionNumber $_.PartitionNumber -AccessPath "${dl}:\" -ErrorAction SilentlyContinue
}
try {
    Clear-Disk -Number $DiskNumber -RemoveData -RemoveOEM -Confirm:$false -ErrorAction SilentlyContinue
} catch {}
Set-Disk -Number $DiskNumber -IsOffline $false -ErrorAction SilentlyContinue
Set-Disk -Number $DiskNumber -IsReadOnly $false -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800

$rawPath = "\\.\PhysicalDrive$DiskNumber"
Write-Host "Streaming ISO raw to $rawPath (DD mode, 4 MB chunks)..." -ForegroundColor Green

$diskStream = New-Object System.IO.FileStream($rawPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
$isoStream = [System.IO.File]::OpenRead($resolvedIso)

try {
    $chunkSize = 4 * 1024 * 1024
    $buffer = New-Object byte[] $chunkSize
    $total = [int64]0
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastReport = [int64]0

    while ($true) {
        $read = $isoStream.Read($buffer, 0, $chunkSize)
        if ($read -le 0) { break }

        $writeLen = $read
        $rem = $writeLen % 4096
        if ($rem -ne 0) {
            $pad = 4096 - $rem
            [System.Array]::Clear($buffer, $writeLen, $pad)
            $writeLen += $pad
        }

        $diskStream.Write($buffer, 0, $writeLen)
        $total += $read

        if (($sw.ElapsedMilliseconds - $lastReport) -ge 1500 -or $total -eq $isoLen) {
            $lastReport = $sw.ElapsedMilliseconds
            $pct = [math]::Round(($total * 100.0) / $isoLen, 1)
            $mb = [math]::Round($total / 1MB, 1)
            $totMb = [math]::Round($isoLen / 1MB, 1)
            $spd = [math]::Round(($total / 1MB) / [math]::Max(0.1, $sw.Elapsed.TotalSeconds), 1)
            Write-Host ("  {0,6:N1} / {1:N1} MB ({2,5:N1}%) @ {3:N1} MB/s" -f $mb, $totMb, $pct, $spd)
        }
    }

    $diskStream.Flush()
    Write-Host "SUCCESS! Flashed $([math]::Round($total/1MB,1)) MB in $([math]::Round($sw.Elapsed.TotalSeconds,1))s." -ForegroundColor Green
    Write-Host "You can now safely unplug the USB drive and boot the GEEKOM iX12 from it." -ForegroundColor Cyan
} finally {
    $isoStream.Dispose()
    $diskStream.Dispose()
}
