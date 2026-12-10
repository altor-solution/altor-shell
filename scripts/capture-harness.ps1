<#
Captures the debug build's screenshot-harness pages (see src/screenshot_harness.rs) as PNGs, one per page and theme,
so they can be compared with the design boards. Windows only: it grabs the app's own window with PrintWindow (no
desktop capture, no synthetic input).

Runs the already built altor-shell.exe (cargo build first): -Exe, else debug\altor-shell.exe under $env:CARGO_TARGET_DIR
when that is set (where cargo builds then), else target\debug of this checkout. Every launch sets ALTOR_DATA_DIR to a scratch
directory under $env:TEMP\altor-shell-captures (or -DataRoot), which is what keeps the harness off the real config and
keyring.

  -Pages       comma-separated harness pages; default: every page scripts/visual-gate.scenes.json names
  -Themes      dark,light
  -Out         output directory; default $env:TEMP\altor-shell-captures\<timestamp>
  -Wait        seconds to let a page settle before it is captured
  -X, -Y       move the window's top-left corner to this desktop point (virtual-screen pixels) as soon as it exists,
               without resizing, raising or activating it; without them the window stays where the system opened it
  -ClientOnly  keep only the window's client area (GetClientRect + ClientToScreen), the part the boards draw
  -DataRoot    parent of the per-theme data directories; give each concurrent run its own, a fresh one starts from a
               newly seeded vault
  -Pointer     x,y[,down]: once the page has settled the harness moves the pointer there (window logical pixels),
               the left button held with "down" (ALTOR_POINTER)
  -Frames      comma-separated ms: capture a motion page at these offsets from the moment its transition fires,
               each multiplied by -MotionScale, as <page>-<theme>-f<ms>.png (ALTOR_MOTION_MARK); -Wait is not used;
               each frame's output line gives how late its grab began and how long the grab took (wall ms)
  -MotionScale every transition of the app runs this many times slower (ALTOR_MOTION_SCALE)
  -BeforeFire  comma-separated ms out of -Frames (a leg's 0 % frame): grabbed $BeforeFireMs wall ms before their time,
               while the app is idle; a grab at the fire is served on the app's UI thread behind the transition's
               first frame and returns a frame 64-73 ms after the fire
  -Exe         the altor-shell.exe to run

A page that a scene of scripts/visual-gate.scenes.json marks "fresh" launches as a first run: with ALTOR_NO_SEED=1
(no demo vault) from its own data directory (fresh-<theme>), emptied before every launch.

Exits 1 when a page produced no PNG or one under 10 KB, and lists those pages; 2 when a frame was captured more than
80 ms after its time.
#>
param(
    [string]$Pages = '',
    [string]$Themes = 'dark,light',
    [string]$Out = '',
    [int]$Wait = 7,
    [Nullable[int]]$X = $null,
    [Nullable[int]]$Y = $null,
    [switch]$ClientOnly,
    [string]$DataRoot = '',
    [string]$Pointer = '',
    [string]$Frames = '',
    [double]$MotionScale = 1,
    [string]$BeforeFire = '',
    [string]$Exe = ''
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public class W {
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr v);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint f);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  public struct RECT { public int L, T, R, B; }
  public struct POINT { public int X, Y; }
}
"@
[void][W]::SetProcessDpiAwarenessContext([IntPtr](-4))

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$exe = if ($Exe) { $Exe } elseif ($env:CARGO_TARGET_DIR) { Join-Path $env:CARGO_TARGET_DIR 'debug\altor-shell.exe' } else { Join-Path $repo 'target\debug\altor-shell.exe' }
if (-not (Test-Path $exe)) { Write-Error "missing $exe (run cargo build first)"; exit 1 }

# -File hands a comma list over as one string with the commas turned into spaces.
$split = { param($text) @($text -split '[,\s]+' | Where-Object { $_ }) }
$manifest = Get-Content -Raw -Path (Join-Path $PSScriptRoot 'visual-gate.scenes.json') | ConvertFrom-Json
if ($Pages) {
    $pageList = & $split $Pages
} else {
    $pageList = @($manifest.scenes | ForEach-Object { $_.page } | Select-Object -Unique)
}
$freshPages = @($manifest.scenes | Where-Object { $_.fresh } | ForEach-Object { $_.page } | Select-Object -Unique)
$frameList = @(& $split $Frames | ForEach-Object { [int]$_ })
$beforeList = @(& $split $BeforeFire | ForEach-Object { [int]$_ })
$BeforeFireMs = 150
$pointerEnv = (& $split $Pointer) -join ','
$FrameLateMs = 80

$root = Join-Path $env:TEMP 'altor-shell-captures'
if (-not $Out) { $Out = Join-Path $root (Get-Date -Format 'yyyyMMdd-HHmmss') }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$dataBase = if ($DataRoot) { $DataRoot } else { $root }

function NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }

# The part of the window to keep, as an offset into the PrintWindow bitmap and a size.
function CropOf([IntPtr]$h) {
    $r = New-Object W+RECT
    [void][W]::GetWindowRect($h, [ref]$r)
    if (-not $ClientOnly) { return @{ X = 0; Y = 0; W = $r.R - $r.L; H = $r.B - $r.T; Window = $r } }
    $c = New-Object W+RECT
    [void][W]::GetClientRect($h, [ref]$c)
    $p = New-Object W+POINT
    [void][W]::ClientToScreen($h, [ref]$p)
    @{ X = $p.X - $r.L; Y = $p.Y - $r.T; W = $c.R - $c.L; H = $c.B - $c.T; Window = $r }
}

function Grab([IntPtr]$h, $win) {
    $bmp = [System.Drawing.Bitmap]::new($win.R - $win.L, $win.B - $win.T)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    [void][W]::PrintWindow($h, $hdc, 2)
    $g.ReleaseHdc($hdc); $g.Dispose()
    $bmp
}

function Save($bmp, $crop, [string]$png) {
    $rect = New-Object System.Drawing.Rectangle $crop.X, $crop.Y, $crop.W, $crop.H
    $part = $bmp.Clone($rect, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $part.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
    $part.Dispose(); $bmp.Dispose()
}

# Takes the frames of a motion page from the time the harness wrote into $mark, and returns their bitmaps.
function GrabFrames($p, [IntPtr]$h, $crop, [string]$mark, [string]$label) {
    $deadline = (NowMs) + 60000
    while (-not (Test-Path $mark)) {
        if ($p.HasExited) { throw "app exited with code $($p.ExitCode) before its transition fired" }
        if ((NowMs) -gt $deadline) { throw 'no motion marker within 60 s (is this a motion page?)' }
        Start-Sleep -Milliseconds 20
    }
    $fireAt = [long](Get-Content -Raw -Path $mark).Trim()
    $shots = @()
    foreach ($ms in $frameList) {
        $due = $fireAt + [long][math]::Round($ms * $MotionScale)
        if ($beforeList -contains $ms) { $due -= $BeforeFireMs }
        $left = $due - (NowMs)
        if ($left -gt 20) { Start-Sleep -Milliseconds ($left - 15) }
        while ((NowMs) -lt $due) { }
        $late = (NowMs) - $due
        if ($late -gt $FrameLateMs) { throw "frame late: $label f$ms captured $late ms after its time" }
        $bmp = Grab $h $crop.Window
        # How late the grab began and how long PrintWindow took, both wall ms: written into the capture output.
        $shots += , @($ms, $bmp, $late, ((NowMs) - $due - $late))
    }
    , $shots
}

function Capture([string]$page, [string]$theme, [string]$png) {
    $fresh = $freshPages -contains $page
    $data = Join-Path $dataBase $(if ($fresh) { "fresh-$theme" } else { "data-$theme" })
    if ($fresh) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $data }
    New-Item -ItemType Directory -Force -Path $data | Out-Null
    # The app moves settings.json into the vault on unlock, and the lock screen only reads the file: write it back
    # before every light page.
    if ($theme -eq 'light') { Set-Content -Path (Join-Path $data 'settings.json') -Value '{"app_theme":"light"}' -Encoding ascii }
    $mark = Join-Path $data 'motion-mark'
    Remove-Item -Force -ErrorAction SilentlyContinue $mark
    $psi = New-Object System.Diagnostics.ProcessStartInfo $exe
    $psi.WorkingDirectory = $repo
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['ALTOR_DATA_DIR'] = $data
    $psi.EnvironmentVariables['ALTOR_START_PAGE'] = $page
    $psi.EnvironmentVariables['SLINT_SCALE_FACTOR'] = '1'
    if ($fresh) { $psi.EnvironmentVariables['ALTOR_NO_SEED'] = '1' }
    if ($pointerEnv) { $psi.EnvironmentVariables['ALTOR_POINTER'] = $pointerEnv }
    if ($MotionScale -ne 1) { $psi.EnvironmentVariables['ALTOR_MOTION_SCALE'] = [string]$MotionScale }
    if ($frameList.Count) { $psi.EnvironmentVariables['ALTOR_MOTION_MARK'] = $mark }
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
        if (-not $frameList.Count) { Start-Sleep -Seconds $Wait }
        $p.Refresh()
        for ($i = 0; $i -lt 10 -and $p.MainWindowHandle -eq [IntPtr]::Zero; $i++) {
            if ($p.HasExited) { break }
            Start-Sleep -Seconds 1; $p.Refresh()
        }
        if ($p.HasExited) { throw "app exited with code $($p.ExitCode)" }
        $h = $p.MainWindowHandle
        if ($h -eq [IntPtr]::Zero) { throw 'no window' }
        if ($null -ne $X -and $null -ne $Y) {
            # Again on the settled window: the early handle can be replaced, or the app can place itself, while it starts.
            [void][W]::SetWindowPos($h, [IntPtr]::Zero, [int]$X, [int]$Y, 0, 0, 0x0001 -bor 0x0004 -bor 0x0010)
            Start-Sleep -Milliseconds 300
        }
        $crop = CropOf $h
        # A motion page is cropped as soon as its window exists, which can be before it has a size (a 0x0 client rect
        # that Clone then refuses): ask again on a refreshed handle until it has one.
        for ($i = 0; $i -lt 50 -and ($crop.W -le 0 -or $crop.H -le 0); $i++) {
            if ($p.HasExited) { throw "app exited with code $($p.ExitCode)" }
            Start-Sleep -Milliseconds 100
            $p.Refresh()
            if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $h = $p.MainWindowHandle }
            $crop = CropOf $h
        }
        if ($crop.W -le 0 -or $crop.H -le 0) { throw "window client area still $($crop.W)x$($crop.H) after 5 s" }
        $where = "at $($crop.Window.L),$($crop.Window.T) dpi $([W]::GetDpiForWindow($h))"
        # Whether the window was the foreground one when grabbed: an inactive window has no keyboard focus, so focus
        # rings and focused fields differ from an active one's.
        $active = { if ([W]::GetForegroundWindow() -eq $h) { 'active' } else { 'inactive' } }
        if ($frameList.Count) {
            # Frames are grabbed first and encoded afterwards, so encoding never delays the next frame.
            $shots = GrabFrames $p $h $crop $mark "$page-$theme"
            $where += " $(& $active)"
            foreach ($s in $shots) {
                $file = $png -replace '\.png$', "-f$($s[0]).png"
                Save $s[1] $crop $file
                $early = if ($beforeList -contains $s[0]) { " ($BeforeFireMs ms before the fire)" } else { '' }
                "$file $($crop.W)x$($crop.H) $where late $($s[2]) ms grab $($s[3]) ms$early"
            }
        } else {
            $bmp = Grab $h $crop.Window
            $where += " $(& $active)"
            Save $bmp $crop $png
            "$png $($crop.W)x$($crop.H) $where"
        }
        if ($p.HasExited) { throw "app exited with code $($p.ExitCode) while it was captured" }
    } finally {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        $p.WaitForExit(5000) | Out-Null
        Remove-Item -Force -ErrorAction SilentlyContinue $mark
    }
}

$bad = @()
$late = $false
foreach ($theme in ($Themes -split '[,\s]+' | Where-Object { $_ })) {
    foreach ($page in $pageList) {
        $png = Join-Path $Out "$page-$theme.png"
        try { Capture $page $theme $png } catch { Write-Host "FAIL $page $theme $_"; if ("$_" -like 'frame late*') { $late = $true } }
        $files = if ($frameList.Count) { $frameList | ForEach-Object { $png -replace '\.png$', "-f$_.png" } } else { @($png) }
        foreach ($f in $files) {
            if (-not (Test-Path $f) -or (Get-Item $f).Length -lt 10KB) { $bad += [IO.Path]::GetFileNameWithoutExtension($f) }
        }
    }
}
if ($late) { exit 2 }
if ($bad.Count -gt 0) {
    Write-Host "no usable capture for: $($bad -join ', ')"
    exit 1
}
Write-Host "captures in $Out"
exit 0
