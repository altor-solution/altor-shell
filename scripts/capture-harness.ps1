<#
Captures the debug build's screenshot-harness pages (see src/screenshot_harness.rs) as PNGs, one per page and theme,
so they can be compared with the design boards. Windows only: it grabs the app's own window with PrintWindow (no
desktop capture, no synthetic input).

Runs the already built target\debug\altor-shell.exe (cargo build first). Every launch sets ALTOR_DATA_DIR to a scratch
directory under $env:TEMP\altor-shell-captures, which is what keeps the harness off the real config and keyring.

  -Pages   comma-separated harness pages; default: all of them
  -Themes  dark,light
  -Out     output directory; default $env:TEMP\altor-shell-captures\<timestamp>
  -Wait    seconds to let a page settle before it is captured
  -X, -Y   move the window's top-left corner to this desktop point (virtual-screen pixels) as soon as it exists,
           without resizing, raising or activating it; without them the window stays where the system opened it

Exits 1 when a page produced no PNG or one under 10 KB, and lists those pages.
#>
param(
    [string]$Pages = '',
    [string]$Themes = 'dark,light',
    [string]$Out = '',
    [int]$Wait = 7,
    [Nullable[int]]$X = $null,
    [Nullable[int]]$Y = $null
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public class W {
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr v);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint f);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  public struct RECT { public int L, T, R, B; }
}
"@
[void][W]::SetProcessDpiAwarenessContext([IntPtr](-4))

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$exe = Join-Path $repo 'target\debug\altor-shell.exe'
if (-not (Test-Path $exe)) { Write-Error "missing $exe (run cargo build first)"; exit 1 }

$all = 'hosts', 'hosts-list', 'hosts-narrow', 'keychain', 'forwards', 'known-hosts', 'settings', 'terminal',
    'sidebar-hidden', 'sidebar-group', 'sidebar-custom', 'sidebar-drag', 'hostkey-new', 'hostkey-mismatch',
    'menu-host', 'menu-tab', 'confirm', 'select', 'unlock', 'quick-connect', 'keygen', 'group-dialog'
# -File hands a comma list over as one string with the commas turned into spaces.
$pageList = if ($Pages) { $Pages -split '[,\s]+' | Where-Object { $_ } } else { $all }

$root = Join-Path $env:TEMP 'altor-shell-captures'
if (-not $Out) { $Out = Join-Path $root (Get-Date -Format 'yyyyMMdd-HHmmss') }
New-Item -ItemType Directory -Force -Path $Out | Out-Null

function Capture([string]$page, [string]$theme, [string]$png) {
    $data = Join-Path $root "data-$theme"
    New-Item -ItemType Directory -Force -Path $data | Out-Null
    # The app moves settings.json into the vault on unlock, and the lock screen only reads the file: write it back
    # before every light page.
    if ($theme -eq 'light') { Set-Content -Path (Join-Path $data 'settings.json') -Value '{"app_theme":"light"}' -Encoding ascii }
    $psi = New-Object System.Diagnostics.ProcessStartInfo $exe
    $psi.WorkingDirectory = $repo
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['ALTOR_DATA_DIR'] = $data
    $psi.EnvironmentVariables['ALTOR_START_PAGE'] = $page
    $psi.EnvironmentVariables['SLINT_SCALE_FACTOR'] = '1'
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        if ($null -ne $X -and $null -ne $Y) {
            # Move the window as soon as it exists, so it spends as little time as possible where it opened.
            # The app shows its window after creating it, at a place of its own: keep moving it (SWP_NOSIZE |
            # SWP_NOZORDER | SWP_NOACTIVATE, never raising or focusing it) until it is visible and stays at X, Y.
            $at = New-Object W+RECT
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            for ($i = 0; $i -lt 200; $i++) {
                $p.Refresh()
                $eh = $p.MainWindowHandle
                if ($eh -ne [IntPtr]::Zero -and [W]::IsWindowVisible($eh)) {
                    [void][W]::SetWindowPos($eh, [IntPtr]::Zero, [int]$X, [int]$Y, 0, 0, 0x0001 -bor 0x0004 -bor 0x0010)
                    Start-Sleep -Milliseconds 300
                    [void][W]::GetWindowRect($eh, [ref]$at)
                    if ($at.L -eq $X -and $at.T -eq $Y) { Write-Host "moved to $X,$Y after $($sw.ElapsedMilliseconds) ms"; break }
                } else {
                    Start-Sleep -Milliseconds 50
                }
            }
        }
        Start-Sleep -Seconds $Wait
        $p.Refresh()
        for ($i = 0; $i -lt 10 -and $p.MainWindowHandle -eq [IntPtr]::Zero; $i++) { Start-Sleep -Seconds 1; $p.Refresh() }
        $h = $p.MainWindowHandle
        if ($h -eq [IntPtr]::Zero) { throw 'no window' }
        if ($null -ne $X -and $null -ne $Y) {
            # Again on the settled window: the early handle can be replaced, or the app can place itself, while it starts.
            [void][W]::SetWindowPos($h, [IntPtr]::Zero, [int]$X, [int]$Y, 0, 0, 0x0001 -bor 0x0004 -bor 0x0010)
            Start-Sleep -Milliseconds 300
        }
        $r = New-Object W+RECT
        [void][W]::GetWindowRect($h, [ref]$r)
        $w = $r.R - $r.L; $ht = $r.B - $r.T
        $bmp = New-Object System.Drawing.Bitmap $w, $ht
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $hdc = $g.GetHdc()
        [void][W]::PrintWindow($h, $hdc, 2)
        $g.ReleaseHdc($hdc); $g.Dispose()
        $bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
        "$png ${w}x${ht} at $($r.L),$($r.T) dpi $([W]::GetDpiForWindow($h))"
    } finally {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        $p.WaitForExit(5000) | Out-Null
    }
}

$bad = @()
foreach ($theme in ($Themes -split '[,\s]+' | Where-Object { $_ })) {
    foreach ($page in $pageList) {
        $png = Join-Path $Out "$page-$theme.png"
        try { Capture $page $theme $png } catch { Write-Host "FAIL $page $theme $_" }
        if (-not (Test-Path $png) -or (Get-Item $png).Length -lt 10KB) { $bad += "$page-$theme" }
    }
}
if ($bad.Count -gt 0) {
    Write-Host "no usable capture for: $($bad -join ', ')"
    exit 1
}
Write-Host "captures in $Out"
exit 0
