<#
Captures the debug build's screenshot-harness pages (see src/screenshot_harness.rs) as PNGs, one per page and theme,
so they can be compared with the design boards. Windows only: it grabs the app's own window with PrintWindow (no
desktop capture). The window is made the foreground one as soon as it shows (a released Alt key is the only synthetic
input, sent when Windows refuses the switch otherwise), so it has keyboard focus as the board's page has.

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
  -FrameSource where a motion page's frames come from: printwindow (the script grabs the window at each frame's time)
               or snapshot (the app renders each frame itself at its time, ALTOR_MOTION_SNAPSHOTS, and the script
               saves them; a grab is served on the app's UI thread behind the frame it is drawing, a rendered frame
               is not); snapshot needs -ClientOnly, the part the app renders
  -Exe         the altor-shell.exe to run
  -Tries       captures of a page whose window lost the foreground while it settled or was grabbed are taken again,
               this many times in all; the last one stands (its output line says "inactive")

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
    [ValidateSet('printwindow', 'snapshot')]
    [string]$FrameSource = 'printwindow',
    [string]$Exe = '',
    [int]$Tries = 3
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
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, IntPtr pid);
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint a, uint b, bool attach);
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
  [DllImport("user32.dll", EntryPoint = "GetWindowThreadProcessId")] public static extern uint WindowProcess(IntPtr h, out uint pid);
  public struct RECT { public int L, T, R, B; }
  public struct POINT { public int X, Y; }
}
"@
Add-Type -ReferencedAssemblies System.Drawing @"
using System; using System.Drawing; using System.Drawing.Imaging; using System.Runtime.InteropServices;
public static class Frame {
  // The app's RGBA rows (ALTOR_MOTION_SNAPSHOTS) as a PNG.
  public static void SavePng(string raw, int w, int h, string png) {
    byte[] b = System.IO.File.ReadAllBytes(raw);
    if (b.Length != w * h * 4) throw new Exception(raw + " holds " + b.Length + " bytes, not " + w + "x" + h + " RGBA");
    for (int i = 0; i < b.Length; i += 4) { byte r = b[i]; b[i] = b[i + 2]; b[i + 2] = r; }
    using (Bitmap bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb)) {
      BitmapData d = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
      for (int y = 0; y < h; y++) Marshal.Copy(b, y * w * 4, d.Scan0 + y * d.Stride, w * 4);
      bmp.UnlockBits(d);
      bmp.Save(png, ImageFormat.Png);
    }
  }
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
$snapshot = $FrameSource -eq 'snapshot' -and $frameList.Count -gt 0
if ($snapshot -and -not $ClientOnly) { Write-Error '-FrameSource snapshot needs -ClientOnly: the app renders its client area only'; exit 1 }
$pointerEnv = (& $split $Pointer) -join ','
$FrameLateMs = 80

$root = Join-Path $env:TEMP 'altor-shell-captures'
if (-not $Out) { $Out = Join-Path $root (Get-Date -Format 'yyyyMMdd-HHmmss') }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$dataBase = if ($DataRoot) { $DataRoot } else { $root }

function NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }

# Makes the app's window the foreground one, so it has keyboard focus as the board's page always has (focus rings,
# focused fields). Windows lets a process take the foreground only while it shares the foreground thread's input, or
# when it sent the last input event: first with the input attached, then once more after a released Alt key.
function Raise([IntPtr]$h) {
    foreach ($alt in @($false, $true)) {
        if ([W]::GetForegroundWindow() -eq $h) { Write-Host "foreground: $(if ($alt) { 'attached' } else { 'already' })"; return $true }
        $fg = [W]::GetForegroundWindow()
        $them = if ($fg -ne [IntPtr]::Zero) { [W]::GetWindowThreadProcessId($fg, [IntPtr]::Zero) } else { 0 }
        $me = [W]::GetCurrentThreadId()
        if ($alt) {
            [W]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero); [W]::keybd_event(0x12, 0, 2, [UIntPtr]::Zero)
            # Let the old foreground window take the key before the switch, so the app never hears it.
            Start-Sleep -Milliseconds 50
        }
        $attached = $them -and $them -ne $me -and [W]::AttachThreadInput($me, $them, $true)
        [void][W]::BringWindowToTop($h)
        [void][W]::SetForegroundWindow($h)
        if ($attached) { [void][W]::AttachThreadInput($me, $them, $false) }
        Start-Sleep -Milliseconds 100
    }
    $ok = [W]::GetForegroundWindow() -eq $h
    Write-Host "foreground: $(if ($ok) { 'after Alt' } else { 'refused' })"
    $ok
}

# Notes in $script:lost when the foreground window is not the app's (process $id): a window that lost the foreground
# once has lost its keyboard focus once, and a field that ends its edit on focus loss (the Files address) stays ended.
function Watch([int]$id) {
    $owner = 0
    [void][W]::WindowProcess([W]::GetForegroundWindow(), [ref]$owner)
    if ($owner -ne $id) { $script:lost = $true }
}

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

# Takes the frames of a motion page from the time the harness wrote into $mark, and returns their bitmaps; with $snaps,
# the frames the app rendered into that directory at their times instead (their RGBA files).
function GrabFrames($p, [IntPtr]$h, $crop, [string]$mark, [string]$label, [string]$snaps = '') {
    $deadline = (NowMs) + 60000
    while (-not (Test-Path $mark)) {
        if ($p.HasExited) { throw "app exited with code $($p.ExitCode) before its transition fired" }
        if ((NowMs) -gt $deadline) { throw 'no motion marker within 60 s (is this a motion page?)' }
        Watch $p.Id
        Start-Sleep -Milliseconds 20
    }
    $fireAt = [long](Get-Content -Raw -Path $mark).Trim()
    $shots = @()
    foreach ($ms in $frameList) {
        $due = $fireAt + [long][math]::Round($ms * $MotionScale)
        if ($beforeList -contains $ms) { $due -= $BeforeFireMs }
        if ($snaps) {
            $txt = Join-Path $snaps "f$ms.txt"
            while (-not (Test-Path $txt)) {
                if ($p.HasExited) { throw "app exited with code $($p.ExitCode) before it rendered $label f$ms" }
                if ((NowMs) -gt $due + 30000) { throw "the app rendered no $label f$ms within 30 s of its time" }
                Watch $p.Id
                Start-Sleep -Milliseconds 20
            }
            # "<width> <height> late <ms> render <ms>": how late the app began rendering the frame, how long it took.
            $f = (Get-Content -Raw -Path $txt).Trim() -split ' '
            if ([int]$f[0] -ne $crop.W -or [int]$f[1] -ne $crop.H) { throw "$label f$ms rendered $($f[0])x$($f[1]), the client area is $($crop.W)x$($crop.H)" }
            if ([int]$f[3] -gt $FrameLateMs) { throw "frame late: $label f$ms rendered $($f[3]) ms after its time" }
            $shots += , @($ms, (Join-Path $snaps "f$ms.rgba"), [int]$f[3], [int]$f[5])
            continue
        }
        $left = $due - (NowMs)
        if ($left -gt 20) { Start-Sleep -Milliseconds ($left - 15) }
        while ((NowMs) -lt $due) { }
        $late = (NowMs) - $due
        if ($late -gt $FrameLateMs) { throw "frame late: $label f$ms captured $late ms after its time" }
        $bmp = Grab $h $crop.Window
        # How late the grab began and how long PrintWindow took, both wall ms: written into the capture output.
        $shots += , @($ms, $bmp, $late, ((NowMs) - $due - $late))
        Watch $p.Id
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
    $script:lost = $false
    $psi =New-Object System.Diagnostics.ProcessStartInfo $exe
    $psi.WorkingDirectory = $repo
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['ALTOR_DATA_DIR'] = $data
    $psi.EnvironmentVariables['ALTOR_START_PAGE'] = $page
    $psi.EnvironmentVariables['SLINT_SCALE_FACTOR'] = '1'
    if ($fresh) { $psi.EnvironmentVariables['ALTOR_NO_SEED'] = '1' }
    if ($pointerEnv) { $psi.EnvironmentVariables['ALTOR_POINTER'] = $pointerEnv }
    if ($MotionScale -ne 1) { $psi.EnvironmentVariables['ALTOR_MOTION_SCALE'] = [string]$MotionScale }
    if ($frameList.Count) { $psi.EnvironmentVariables['ALTOR_MOTION_MARK'] = $mark }
    $snaps = ''
    if ($snapshot) {
        # Each frame at the time the grab would take it: its ms slowed, a 0 % frame of -BeforeFire that much earlier.
        $snaps = Join-Path $data 'motion-frames'
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $snaps
        New-Item -ItemType Directory -Force -Path $snaps | Out-Null
        $frameAt = $frameList | ForEach-Object { "${_}:$([long][math]::Round($_ * $MotionScale) - $(if ($beforeList -contains $_) { $BeforeFireMs } else { 0 }))" }
        $psi.EnvironmentVariables['ALTOR_MOTION_SNAPSHOTS'] = $snaps
        $psi.EnvironmentVariables['ALTOR_MOTION_SNAPSHOT_AT'] = $frameAt -join ','
    }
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
        # Foreground as soon as the window shows, long before the page settles or its transition fires, so whatever
        # activation changes has ended by the grab. The app first shows a 16x16 window with no client area: raising
        # that one would keep it ahead of the real window, so only a window with a client area is raised.
        for ($i = 0; $i -lt 200; $i++) {
            $p.Refresh()
            $eh = $p.MainWindowHandle
            if ($eh -ne [IntPtr]::Zero -and [W]::IsWindowVisible($eh)) {
                $ec = New-Object W+RECT
                [void][W]::GetClientRect($eh, [ref]$ec)
                if ($ec.R -gt $ec.L -and $ec.B -gt $ec.T) { [void](Raise $eh); break }
            }
            if ($p.HasExited) { break }
            Start-Sleep -Milliseconds 50
        }
        if (-not $frameList.Count) {
            $settled = (NowMs) + $Wait * 1000
            while ((NowMs) -lt $settled) { Watch $p.Id; Start-Sleep -Milliseconds 100 }
        }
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
        # Whether the window was the foreground one when grabbed, and stayed so since it was raised: an inactive window
        # has no keyboard focus, so focus rings and focused fields differ from an active one's.
        $active = { if ([W]::GetForegroundWindow() -eq $h -and -not $script:lost) { 'active' } else { 'inactive' } }
        if ($frameList.Count) {
            # Before the fire, should the window have lost the foreground (or been replaced) since it showed.
            [void](Raise $h)
            # Frames are grabbed first and encoded afterwards, so encoding never delays the next frame.
            $shots = GrabFrames $p $h $crop $mark "$page-$theme" $snaps
            $where += " $(& $active)"
            foreach ($s in $shots) {
                $file = $png -replace '\.png$', "-f$($s[0]).png"
                $early = if ($beforeList -contains $s[0]) { " ($BeforeFireMs ms before the fire)" } else { '' }
                if ($snaps) {
                    [Frame]::SavePng($s[1], $crop.W, $crop.H, $file)
                    "$file $($crop.W)x$($crop.H) $where late $($s[2]) ms render $($s[3]) ms$early (rendered by the app)"
                } else {
                    Save $s[1] $crop $file
                    "$file $($crop.W)x$($crop.H) $where late $($s[2]) ms grab $($s[3]) ms$early"
                }
            }
        } else {
            # A window that lost the foreground while it settled is raised again and given time to draw its focus.
            if ([W]::GetForegroundWindow() -ne $h -and (Raise $h)) { Start-Sleep -Milliseconds 1000; $where += ' raised again' }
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
$captureLock = New-Object System.Threading.Mutex($false, 'Global\altor-shell-visual-capture')
foreach ($theme in ($Themes -split '[,\s]+' | Where-Object { $_ })) {
    foreach ($page in $pageList) {
        $png = Join-Path $Out "$page-$theme.png"
        $files = if ($frameList.Count) { $frameList | ForEach-Object { $png -replace '\.png$', "-f$_.png" } } else { @($png) }
        # A capture whose window lost the foreground while it settled or was grabbed is taken again, up to $Tries times;
        # the last one stands, marked inactive.
        for ($try = 1; $try -le $Tries; $try++) {
            # One capture at a time on this machine: every capture raises its window to the foreground, so two gate runs
            # (other worktrees) would take it from each other.
            # The wait is announced, so the gate does not count it against the capture's own time limit.
            $held = $false
            try {
                $held = $captureLock.WaitOne(0)
                if (-not $held) {
                    Write-Host 'capture lock: waiting'
                    $held = $captureLock.WaitOne([TimeSpan]::FromMinutes(15))
                    Write-Host "capture lock: held$(if (-not $held) { ' (not acquired)' })"
                }
            } catch [System.Threading.AbandonedMutexException] { $held = $true; Write-Host 'capture lock: held (abandoned)' }
            if (-not $held) { Write-Host "warning: another capture held the machine-wide capture lock for 15 min; capturing anyway" }
            try { $lines = Capture $page $theme $png } catch { Write-Host "FAIL $page $theme $_"; if ("$_" -like 'frame late*') { $late = $true }; break }
            finally { if ($held) { $captureLock.ReleaseMutex() } }
            if (-not $script:lost -or $try -eq $Tries) { $lines; break }
            Write-Host "$page $theme lost the foreground while captured: capturing again ($($try + 1)/$Tries)"
            Remove-Item -Force -ErrorAction SilentlyContinue $files
        }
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
