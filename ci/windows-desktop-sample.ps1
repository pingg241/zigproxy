# Opens the packaged Windows app against a stand-in control interface
# (ci/sample/core.py, made-up connections) with the sample configuration,
# in both looks, and saves the window's own pixels to $OutDir. Records the
# DPI the window really has: 96 is 100%, 144 is 150%. Nothing is
# intercepted; no core, no driver, no system settings touched.
param(
  [Parameter(Mandatory)][string] $AppPath,
  [Parameter(Mandatory)][string] $OutDir
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class Win {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hwnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr context);
}
'@
# Per-monitor aware, so sizes are the window's real pixels.
[void][Win]::SetProcessDpiAwarenessContext([IntPtr]::new(-4))

# Hosted runners start at 1024x768, smaller than the app's window; the
# side panel needs about 1100 px. Ask for more room where Windows allows it.
try {
  Set-DisplayResolution -Width 1920 -Height 1080 -Force -ErrorAction Stop
} catch {
  Write-Host "Could not change the display resolution: $($_.Exception.Message)"
}
Add-Type -AssemblyName System.Windows.Forms
$screen = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
Write-Host "Screen: $($screen.Width)x$($screen.Height)"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$scratch = Join-Path $env:RUNNER_TEMP ('zigproxy-sample-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $scratch | Out-Null
$token = -join ((1..32) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
$tokenFile = Join-Path $scratch 'token'
[IO.File]::WriteAllText($tokenFile, $token)
$port = 47123

$core = Start-Process -FilePath python -ArgumentList @('-I', (Join-Path $here 'sample/core.py'), $port, $tokenFile) -PassThru -NoNewWindow
$report = @()
try {
  $deadline = [DateTime]::UtcNow.AddSeconds(15)
  while ($true) {
    try {
      Invoke-WebRequest -UseBasicParsing -Headers @{ Authorization = "Bearer $token" } "http://127.0.0.1:$port/api/state" | Out-Null
      break
    } catch {
      if ([DateTime]::UtcNow -gt $deadline) { throw 'The sample control interface did not start.' }
      Start-Sleep -Milliseconds 200
    }
  }

  foreach ($look in 'light', 'dark') {
    $home_ = Join-Path $scratch $look
    $env:APPDATA = Join-Path $home_ 'roaming'
    $env:LOCALAPPDATA = Join-Path $home_ 'local'
    $config = Join-Path $env:APPDATA 'zigproxy'
    $state = Join-Path $env:LOCALAPPDATA 'zigproxy'
    New-Item -ItemType Directory -Force -Path $config, $state | Out-Null
    Copy-Item -LiteralPath (Join-Path $here 'sample/config.json') -Destination (Join-Path $config 'config.json')
    [IO.File]::WriteAllText((Join-Path $config 'desktop.txt'), $look)
    [IO.File]::WriteAllText((Join-Path $state 'control-token'), $token)
    [IO.File]::WriteAllText((Join-Path $state 'control-port'), "$port")

    $app = Start-Process -FilePath (Resolve-Path $AppPath).Path -WorkingDirectory $home_ -PassThru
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
      # A few state reads, so the figures and throughput have values.
      Start-Sleep -Seconds 4

      $dpi = [Win]::GetDpiForWindow($hwnd)
      $rect = New-Object Win+RECT
      [void][Win]::GetClientRect($hwnd, [ref]$rect)
      $w = $rect.Right - $rect.Left
      $h = $rect.Bottom - $rect.Top
      $bitmap = New-Object System.Drawing.Bitmap $w, $h
      $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
      $hdc = $graphics.GetHdc()
      # PW_CLIENTONLY | PW_RENDERFULLCONTENT: the window's own pixels, even
      # where it reaches past the screen.
      $ok = [Win]::PrintWindow($hwnd, $hdc, 3)
      $graphics.ReleaseHdc($hdc)
      $graphics.Dispose()
      if (-not $ok) { throw 'PrintWindow failed.' }
      $file = Join-Path $OutDir "windows-$look-connections-dpi$dpi.png"
      $bitmap.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
      $bitmap.Dispose()
      $line = "${look}: DPI $dpi ($([math]::Round($dpi / 96 * 100))%), client ${w}x${h} on a $($screen.Width)x$($screen.Height) screen, saved $(Split-Path -Leaf $file)"
      Write-Host $line
      $report += $line
      # Connected to a running core, closing asks whether to stop it; this
      # is only for pictures, so end the app instead.
      Stop-Process -Id $app.Id -Force
      [void]$app.WaitForExit(10000)
    } finally {
      if (-not $app.HasExited) { Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue }
      $app.Dispose()
    }
  }
} finally {
  if (-not $core.HasExited) { Stop-Process -Id $core.Id -Force -ErrorAction SilentlyContinue }
}

$report | Set-Content -LiteralPath (Join-Path $OutDir 'dpi.txt') -Encoding utf8
if ($env:GITHUB_STEP_SUMMARY) {
  "Windows sample screenshots:" | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
  $report | ForEach-Object { "- $_" } | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
}
