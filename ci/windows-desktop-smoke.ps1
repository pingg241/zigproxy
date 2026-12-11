param([Parameter(Mandatory)][string] $AppPath)

$ErrorActionPreference = 'Stop'
$scratch = Join-Path $env:RUNNER_TEMP ('zigproxy-gui-smoke-' + [guid]::NewGuid().ToString('N'))
$env:APPDATA = Join-Path $scratch 'roaming'
$env:LOCALAPPDATA = Join-Path $scratch 'local'
New-Item -ItemType Directory -Force -Path $scratch, $env:APPDATA, $env:LOCALAPPDATA | Out-Null
$app = Join-Path $scratch 'zigproxy-app.exe'
Copy-Item -LiteralPath $AppPath -Destination $app
$process = Start-Process -FilePath $app -WorkingDirectory $scratch -PassThru
try {
  $deadline = [DateTime]::UtcNow.AddSeconds(25)
  do {
    $process.Refresh()
    if ($process.HasExited) { throw "GUI exited before showing a window (exit $($process.ExitCode))." }
    if ($process.MainWindowHandle -ne [IntPtr]::Zero -and $process.MainWindowTitle -eq 'zigproxy') { break }
    Start-Sleep -Milliseconds 200
  } while ([DateTime]::UtcNow -lt $deadline)
  if ($process.MainWindowHandle -eq [IntPtr]::Zero -or $process.MainWindowTitle -ne 'zigproxy') {
    throw "No visible zigproxy window appeared (title: '$($process.MainWindowTitle)')."
  }
  if (-not $process.CloseMainWindow()) { throw 'Could not request native window close.' }
  if (-not $process.WaitForExit(10000)) { throw 'GUI did not close in 10 seconds.' }
  if ($process.ExitCode -ne 0) { throw "GUI closed with exit code $($process.ExitCode)." }
  Write-Host 'Packaged Win32 window opened and closed without the proxy core or driver.'
} finally {
  if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
  $process.Dispose()
}
