# Pictures of the Windows desktop app with made-up traffic: the
# connections, rules and proxies pages, in the light and the dark look.
#
# The app runs with its own temporary settings folders and talks to a
# stand-in control interface on 127.0.0.1 that this script serves from
# ci/sample/state.json. Your own configuration, the zigproxy core and the
# WinDivert driver are not touched, and nothing is intercepted. Works with
# Windows PowerShell 5.1 and PowerShell 7 on Windows 10 and 11.
#
# By hand, to check a display scale: set it in Windows (Settings > System >
# Display > Scale), then run from the repository root
#   powershell -ExecutionPolicy Bypass -File ci\windows-desktop-sample.ps1 -AppPath path\to\zigproxy-app.exe
# The pictures and dpi.txt land in .\zigproxy-shots. dpi.txt records the
# DPI the window really had (96 is 100%, 144 is 150%).
# Each page is saved twice: from the window itself (PrintWindow) and as the
# desktop shows it (*-screen.png), and dpi.txt also records where the window,
# its client area and the work area were.
#
# -TryScale is for throwaway GitHub Actions machines only and refuses to run
# anywhere else: it changes the main display's scale for the run, checks that
# the window really gets the matching DPI, and puts the scale back afterwards.
param(
  [Parameter(Mandatory)][string] $AppPath,
  [string] $OutDir = 'zigproxy-shots',
  [int] $TryScale = 0,
  [int] $Port = 47123
)

$ErrorActionPreference = 'Stop'
if ($TryScale -gt 0 -and $env:GITHUB_ACTIONS -ne 'true') {
  throw '-TryScale changes the display scale of this computer and is only for throwaway GitHub Actions machines. Choose the scale in Settings > System > Display instead, then run this script without -TryScale.'
}
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class Win {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hwnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr context);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int index);

  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
  [StructLayout(LayoutKind.Sequential)] public struct MONITORINFO { public int Size; public RECT Monitor; public RECT Work; public uint Flags; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hwnd, ref POINT point);
  [DllImport("user32.dll")] public static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool GetMonitorInfoW(IntPtr monitor, ref MONITORINFO info);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int w, int h, uint flags);

  public static MONITORINFO Monitor(IntPtr hwnd) {
    MONITORINFO info = new MONITORINFO();
    info.Size = Marshal.SizeOf(typeof(MONITORINFO));
    GetMonitorInfoW(MonitorFromWindow(hwnd, 2), ref info); // MONITOR_DEFAULTTONEAREST
    return info;
  }

  public static POINT ClientOrigin(IntPtr hwnd) {
    POINT p = new POINT();
    ClientToScreen(hwnd, ref p);
    return p;
  }

  public static void Click(IntPtr hwnd, int x, int y) {
    IntPtr lp = (IntPtr)((y << 16) | (x & 0xFFFF));
    PostMessage(hwnd, 0x0200, IntPtr.Zero, lp);   // WM_MOUSEMOVE
    PostMessage(hwnd, 0x0201, (IntPtr)1, lp);     // WM_LBUTTONDOWN
    PostMessage(hwnd, 0x0202, IntPtr.Zero, lp);   // WM_LBUTTONUP
  }
}

// The display scale, as Settings > Display sets it: per source, relative
// to the scale Windows recommends for that display.
public static class Scale {
  [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint Low; public int High; }
  [StructLayout(LayoutKind.Sequential)] public struct Header { public int Type; public int Size; public LUID Adapter; public uint Id; }
  [StructLayout(LayoutKind.Sequential)] public struct Get { public Header H; public int Min; public int Cur; public int Max; }
  [StructLayout(LayoutKind.Sequential)] public struct Set { public Header H; public int Rel; }
  [DllImport("user32.dll")] static extern int GetDisplayConfigBufferSizes(uint flags, out uint paths, out uint modes);
  [DllImport("user32.dll")] static extern int QueryDisplayConfig(uint flags, ref uint paths, IntPtr pathArray, ref uint modes, IntPtr modeArray, IntPtr topology);
  [DllImport("user32.dll", EntryPoint = "DisplayConfigGetDeviceInfo")] static extern int GetInfo(ref Get info);
  [DllImport("user32.dll", EntryPoint = "DisplayConfigSetDeviceInfo")] static extern int SetInfo(ref Set info);

  public static readonly int[] Steps = { 100, 125, 150, 175, 200, 225, 250, 300, 350, 400, 450, 500 };
  public static string Note = "";
  public static int MinPct, CurPct, MaxPct;

  static bool Source(out LUID adapter, out uint id) {
    adapter = new LUID(); id = 0;
    uint np, nm;
    int r = GetDisplayConfigBufferSizes(2, out np, out nm); // QDC_ONLY_ACTIVE_PATHS
    if (r != 0) { Note = "GetDisplayConfigBufferSizes failed: " + r; return false; }
    IntPtr paths = Marshal.AllocHGlobal((int)Math.Max(np, 1) * 72);
    IntPtr modes = Marshal.AllocHGlobal((int)Math.Max(nm, 1) * 64);
    try {
      r = QueryDisplayConfig(2, ref np, paths, ref nm, modes, IntPtr.Zero);
      if (r != 0) { Note = "QueryDisplayConfig failed: " + r; return false; }
      if (np == 0) { Note = "no active display"; return false; }
      adapter.Low = (uint)Marshal.ReadInt32(paths, 0);
      adapter.High = Marshal.ReadInt32(paths, 4);
      id = (uint)Marshal.ReadInt32(paths, 8);
      return true;
    } finally {
      Marshal.FreeHGlobal(paths);
      Marshal.FreeHGlobal(modes);
    }
  }

  static bool Query(out Get g, out LUID adapter, out uint id) {
    g = new Get();
    if (!Source(out adapter, out id)) return false;
    g.H.Type = -3; // DISPLAYCONFIG_DEVICE_INFO_GET_DPI_SCALE
    g.H.Size = Marshal.SizeOf(typeof(Get));
    g.H.Adapter = adapter; g.H.Id = id;
    int r = GetInfo(ref g);
    if (r != 0) { Note = "reading the display scale failed: " + r; return false; }
    return true;
  }

  static int Pct(int index) { return Steps[Math.Max(0, Math.Min(Steps.Length - 1, index))]; }

  // Reads the main display's scale range and current scale, in percent.
  public static bool Read() {
    Get g; LUID adapter; uint id;
    if (!Query(out g, out adapter, out id)) return false;
    int rec = Math.Abs(g.Min);
    MinPct = Pct(rec + g.Min);
    CurPct = Pct(rec + g.Cur);
    MaxPct = Pct(rec + g.Max);
    return true;
  }

  public static bool Change(int pct) {
    Get g; LUID adapter; uint id;
    if (!Query(out g, out adapter, out id)) return false;
    int target = Array.IndexOf(Steps, pct);
    if (target < 0) { Note = pct + "% is not a Windows scale step"; return false; }
    int rec = Math.Abs(g.Min);
    int rel = target - rec;
    if (rel < g.Min || rel > g.Max) {
      Note = "this display offers " + Pct(rec + g.Min) + "% to " + Pct(rec + g.Max) + "%";
      return false;
    }
    Set s = new Set();
    s.H.Type = -4; // DISPLAYCONFIG_DEVICE_INFO_SET_DPI_SCALE
    s.H.Size = Marshal.SizeOf(typeof(Set));
    s.H.Adapter = adapter; s.H.Id = id;
    s.Rel = rel;
    int r = SetInfo(ref s);
    if (r != 0) { Note = "setting the display scale failed: " + r; return false; }
    return true;
  }
}
'@
# Per-monitor aware, so sizes and coordinates are the window's real pixels.
[void][Win]::SetProcessDpiAwarenessContext([IntPtr](-4))

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$AppPath = (Resolve-Path $AppPath).Path
$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$scratch = Join-Path $tempRoot ('zigproxy-sample-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $scratch | Out-Null
$report = New-Object System.Collections.Generic.List[string]
function Say([string] $line) { Write-Host $line; $report.Add($line) }

# ------------------------------------------------------------- pictures ---

function Capture([IntPtr] $hwnd) {
  $rect = New-Object Win+RECT
  [void][Win]::GetClientRect($hwnd, [ref]$rect)
  $bitmap = New-Object System.Drawing.Bitmap ($rect.Right - $rect.Left), ($rect.Bottom - $rect.Top)
  $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
  $hdc = $graphics.GetHdc()
  # PW_CLIENTONLY | PW_RENDERFULLCONTENT: the window's own pixels.
  $ok = [Win]::PrintWindow($hwnd, $hdc, 3)
  $graphics.ReleaseHdc($hdc)
  $graphics.Dispose()
  if (-not $ok) { $bitmap.Dispose(); throw 'PrintWindow failed.' }
  return $bitmap
}

# Where the selected tab's underline starts, or -1: the first pixel on the
# underline's row, left of the middle, that differs from the background.
function UnderlineStart([System.Drawing.Bitmap] $bitmap, [double] $s) {
  $y = [int][math]::Floor(213 * $s)
  if ($y -ge $bitmap.Height) { return -1 }
  $bg = $bitmap.GetPixel(2, $y)
  $end = [math]::Min($bitmap.Width - 1, [int](600 * $s))
  for ($x = [int](20 * $s); $x -lt $end; $x++) {
    $c = $bitmap.GetPixel($x, $y)
    $d = [math]::Abs($c.R - $bg.R) + [math]::Abs($c.G - $bg.G) + [math]::Abs($c.B - $bg.B)
    if ($d -gt 90) { return $x }
  }
  return -1
}

function Box($r) { "($($r.Left),$($r.Top))-($($r.Right),$($r.Bottom))" }

# Where the window, its client area and the work area are, in screen pixels.
function Placement([IntPtr] $hwnd) {
  $rect = New-Object Win+RECT
  [void][Win]::GetWindowRect($hwnd, [ref]$rect)
  $client = New-Object Win+RECT
  [void][Win]::GetClientRect($hwnd, [ref]$client)
  $origin = [Win]::ClientOrigin($hwnd)
  $work = ([Win]::Monitor($hwnd)).Work
  $inside = $rect.Left -ge $work.Left -and $rect.Top -ge $work.Top -and $rect.Right -le $work.Right -and $rect.Bottom -le $work.Bottom
  $text = "window $(Box $rect), client at ($($origin.X),$($origin.Y)) size $($client.Right)x$($client.Bottom), work area $(Box $work)"
  if (-not $inside) { $text += ', the window does not fit inside the work area' }
  return [pscustomobject]@{ Rect = $rect; Origin = $origin; Width = $client.Right; Height = $client.Bottom; Work = $work; Inside = $inside; Text = $text }
}

# The same client area as the desktop shows it, for comparing with what
# PrintWindow gave: parts off the screen come out black here.
function CaptureScreen([IntPtr] $hwnd) {
  $w = Placement $hwnd
  $bitmap = New-Object System.Drawing.Bitmap $w.Width, $w.Height
  $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
  $graphics.Clear([System.Drawing.Color]::Black)
  $graphics.CopyFromScreen($w.Origin.X, $w.Origin.Y, 0, 0, $bitmap.Size)
  $graphics.Dispose()
  return $bitmap
}

function Save([System.Drawing.Bitmap] $bitmap, [string] $name) {
  $file = Join-Path $OutDir $name
  $bitmap.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
  return $file
}

# Clicks along the tab row right of the current tab until the underline
# moves right: the next tab. Returns the new picture and where its
# underline starts.
function NextTab([IntPtr] $hwnd, [double] $s, [int] $from) {
  $y = [int][math]::Round(193 * $s)
  $step = [math]::Max(4, [int](8 * $s))
  for ($x = $from + [int](40 * $s); $x -lt [int](420 * $s); $x += $step) {
    [Win]::Click($hwnd, $x, $y)
    Start-Sleep -Milliseconds 350
    $bitmap = Capture $hwnd
    $start = UnderlineStart $bitmap $s
    if ($start -gt $from + [int](20 * $s)) { return @($bitmap, $start) }
    $bitmap.Dispose()
  }
  throw "No tab right of x=$from answered a click."
}

$savedAppData = $env:APPDATA
$savedLocalAppData = $env:LOCALAPPDATA
$failed = $null
$restoreScale = 0
$server = $null
$shared = [hashtable]::Synchronized(@{ Listener = $null; Error = $null })
# Everything that changes this machine happens inside this try, so the
# finally below puts it back whatever fails.
try {
  # ------------------------------------------------------- display scale ---

  if ($TryScale -gt 0) {
    if ([Scale]::Read()) {
      Say "Display scale before: $([Scale]::CurPct)% (this display offers $([Scale]::MinPct)% to $([Scale]::MaxPct)%)"
      if ([Scale]::CurPct -ne $TryScale) {
        $before = [Scale]::CurPct
        # Put back afterwards even if the change half went through.
        $restoreScale = $before
        if ([Scale]::Change($TryScale)) {
          Start-Sleep -Seconds 2
          [void][Scale]::Read()
          Say "Display scale after asking for ${TryScale}%: $([Scale]::CurPct)%"
        } else {
          Say "Could not set the display scale to ${TryScale}%: $([Scale]::Note)"
        }
      }
    } else {
      Say "Could not read the display scale: $([Scale]::Note)"
    }
  }
  Say "Screen: $([Win]::GetSystemMetrics(0))x$([Win]::GetSystemMetrics(1)) pixels"

  # ------------------------------------------- stand-in control interface ---

  $token = -join ((1..32) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
  $sample = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $here 'sample/state.json')
  $server = [powershell]::Create()
  [void]$server.AddScript({
    param($port, $token, $sample, $shared)
    try {
      $listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, $port)
      $listener.Start()
      $shared.Listener = $listener
      $boot = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
      while ($true) {
        $client = $listener.AcceptTcpClient()
        try {
          $stream = $client.GetStream()
          $reader = New-Object System.IO.StreamReader ($stream, [Text.Encoding]::ASCII, $false, 1024, $true)
          $auth = ''
          while ($true) {
            $line = $reader.ReadLine()
            if ($null -eq $line -or $line -eq '') { break }
            if ($line -like 'Authorization:*') { $auth = $line.Substring(14).Trim() }
          }
          if ($auth -ne "Bearer $token") {
            $head = "HTTP/1.1 401 Unauthorized`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
            $bytes = [Text.Encoding]::ASCII.GetBytes($head)
            $stream.Write($bytes, 0, $bytes.Length)
            continue
          }
          $doc = $sample | ConvertFrom-Json
          $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
          $up = ($now - $boot) / 1000
          $s = $doc.state
          $s | Add-Member platform 'windows'
          $s | Add-Member redirect 'WinDivert'
          $s | Add-Member now_ms $now
          $s | Add-Member started_ms ($now - [int64]$doc.uptime_s * 1000)
          $s.totals.sent = [int64]$s.totals.sent + [int64]($up * $doc.rate.sent_per_s)
          $s.totals.received = [int64]$s.totals.received + [int64]($up * $doc.rate.received_per_s)
          foreach ($f in $s.flows) {
            $f | Add-Member start_ms ($now - [int64]$f.age_s * 1000)
            $f | Add-Member end_ms 0
            $f.PSObject.Properties.Remove('age_s')
          }
          $body = [Text.Encoding]::UTF8.GetBytes(($s | ConvertTo-Json -Depth 6 -Compress))
          $head = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n"
          $bytes = [Text.Encoding]::ASCII.GetBytes($head)
          $stream.Write($bytes, 0, $bytes.Length)
          $stream.Write($body, 0, $body.Length)
        } catch {
          $shared.Error = $_.ToString()
        } finally {
          $client.Close()
        }
      }
    } catch {
      if ($null -eq $shared.Error) { $shared.Error = $_.ToString() }
    }
  }).AddArgument($Port).AddArgument($token).AddArgument($sample).AddArgument($shared)
  $serverRun = $server.BeginInvoke()

  $deadline = [DateTime]::UtcNow.AddSeconds(15)
  while ($null -eq $shared.Listener) {
    if ($shared.Error) { throw "The stand-in control interface did not start: $($shared.Error)" }
    if ([DateTime]::UtcNow -gt $deadline) { throw 'The stand-in control interface did not start.' }
    Start-Sleep -Milliseconds 100
  }

  foreach ($look in 'light', 'dark') {
    $root = Join-Path $scratch $look
    $env:APPDATA = Join-Path $root 'roaming'
    $env:LOCALAPPDATA = Join-Path $root 'local'
    $config = Join-Path $env:APPDATA 'zigproxy'
    $state = Join-Path $env:LOCALAPPDATA 'zigproxy'
    New-Item -ItemType Directory -Force -Path $config, $state | Out-Null
    Copy-Item -LiteralPath (Join-Path $here 'sample/config.json') -Destination (Join-Path $config 'config.json')
    [IO.File]::WriteAllText((Join-Path $config 'desktop.txt'), $look)
    [IO.File]::WriteAllText((Join-Path $state 'control-token'), $token)
    [IO.File]::WriteAllText((Join-Path $state 'control-port'), "$Port")

    $app = Start-Process -FilePath $AppPath -WorkingDirectory $root -PassThru
    try {
      $deadline = [DateTime]::UtcNow.AddSeconds(25)
      do {
        $app.Refresh()
        if ($app.HasExited) { throw "The app exited before showing a window (exit $($app.ExitCode))." }
        if ($app.MainWindowHandle -ne [IntPtr]::Zero -and $app.MainWindowTitle -eq 'zigproxy') { break }
        Start-Sleep -Milliseconds 200
      } while ([DateTime]::UtcNow -lt $deadline)
      $hwnd = $app.MainWindowHandle
      if ($hwnd -eq [IntPtr]::Zero) { throw 'No zigproxy window appeared.' }
      # A few state reads, so the figures and the throughput have values.
      Start-Sleep -Seconds 4

      $dpi = [Win]::GetDpiForWindow($hwnd)
      $s = $dpi / 96.0
      $tag = "dpi$dpi"
      $w = Placement $hwnd
      Say "${look}: as opened, $($w.Text)"
      # Keep the window on top so the desktop picture shows it, and move it
      # into the work area's corner when it hangs out of it. Moving does not
      # change its size or DPI.
      $flags = 0x0001 -bor 0x0010 # SWP_NOSIZE | SWP_NOACTIVATE
      if ($w.Inside) { $flags = $flags -bor 0x0002 } # SWP_NOMOVE
      [void][Win]::SetWindowPos($hwnd, [IntPtr](-1), $w.Work.Left, $w.Work.Top, 0, 0, $flags) # HWND_TOPMOST
      Start-Sleep -Milliseconds 800
      if (-not $w.Inside) { Say "${look}: moved to the work area's corner, $((Placement $hwnd).Text)" }

      $bitmap = Capture $hwnd
      $size = "$($bitmap.Width)x$($bitmap.Height)"
      $at = UnderlineStart $bitmap $s
      $file = Save $bitmap "windows-$look-1-connections-$tag.png"
      $bitmap.Dispose()
      $screen = CaptureScreen $hwnd
      [void](Save $screen "windows-$look-1-connections-$tag-screen.png")
      $screen.Dispose()
      Say "${look}: window DPI $dpi ($([math]::Round($s * 100))%), client $size, saved $(Split-Path -Leaf $file) and the desktop's view of it"
      if ($at -lt 0) { throw "No selected tab found on the connections page (DPI $dpi)." }
      if ($TryScale -gt 0 -and $dpi -ne [int]($TryScale * 96 / 100)) {
        throw "The window has DPI $dpi, not the $([int]($TryScale * 96 / 100)) that ${TryScale}% gives."
      }

      foreach ($page in 'rules', 'proxies') {
        $next = NextTab $hwnd $s $at
        $at = $next[1]
        $n = if ($page -eq 'rules') { 2 } else { 3 }
        $file = Save $next[0] "windows-$look-$n-$page-$tag.png"
        $next[0].Dispose()
        $screen = CaptureScreen $hwnd
        [void](Save $screen "windows-$look-$n-$page-$tag-screen.png")
        $screen.Dispose()
        Say "${look}: saved $(Split-Path -Leaf $file)"
      }
    } finally {
      # Connected to a running core, closing asks whether to stop it; these
      # are only pictures, so end the app instead.
      if (-not $app.HasExited) { Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue }
      [void]$app.WaitForExit(10000)
      $app.Dispose()
    }
  }
} catch {
  $failed = $_
  Say "FAILED: $($_.Exception.Message)"
} finally {
  $env:APPDATA = $savedAppData
  $env:LOCALAPPDATA = $savedLocalAppData
  if ($shared.Listener) { $shared.Listener.Stop() }
  if ($server) { [void]$server.BeginStop($null, $null) }
  if ($restoreScale -gt 0) {
    if ([Scale]::Change($restoreScale)) { Say "Display scale put back to ${restoreScale}%" }
    else { Say "Could not put the display scale back to ${restoreScale}%: $([Scale]::Note)" }
  }
  Remove-Item -Recurse -Force -LiteralPath $scratch -ErrorAction SilentlyContinue
  $report | Set-Content -LiteralPath (Join-Path $OutDir 'dpi.txt') -Encoding UTF8
  if ($env:GITHUB_STEP_SUMMARY) {
    "Windows sample pictures ($OutDir):" | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
    $report | ForEach-Object { "- $_" } | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
  }
}
if ($failed) { throw $failed }
