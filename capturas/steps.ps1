# The drags, then the pictures of the README.
function Block($name, $body) { try { Write-Host "=== $name"; & $body } catch { Write-Host "FAILED $name : $_" }; Stop-App }
$vault = "$app\..\vault-1.img"
Fresh 'vault-2.img' | Out-Null
$ex = Join-Path $env:RUNNER_TEMP 'extracted'; New-Item -ItemType Directory -Force $ex | Out-Null

Block 'conflict' {
  Start-App; Open-Image (Fresh 'home.img'); Click 849 52; Yes
  Click 132 130; Start-Sleep 2
  Set-Content "$ex\README.txt" 'hello world'; Keys "$ex\README.txt"; Keys '{TAB}'; Shot 'i-fields'; Keys '{TAB}'; Keys 'README.txt'; Shot 'i-filled'; Keys '{ENTER}'; Start-Sleep 3; Shot '06-name-conflict'
}
Block 'progress' {
  Start-App; Open-Image (Fresh 'media.img'); Click 100 263; Click 45 130; Start-Sleep 3; Screen 'p-pick'
  Keys $ex; Keys '{ENTER}'; Shot '10-progress'; Screen 'p-after'
}
Block 'recover' {
  Start-App; Open-Image (Fresh 'deleted.img'); Click 962 52; Click 840 270; Start-Sleep 6
  Keys '{DOWN}{DOWN}{DOWN}{DOWN}'; Start-Sleep 3; Shot '14-recover-deleted' -fg
}
Block 'explorer' {
  Start-App; Open-Image (Fresh 'home.img'); Click 962 52; Click 840 301; Start-Sleep 3; Shot '15-explorer-options'
  [W]::SetWindowPos($script:hwnd, [IntPtr](-2), 0, 0, 0, 0, 3) | Out-Null
  Keys '{ENTER}'; Start-Sleep 10
  $e = [W]::GetForegroundWindow(); $r = $script:rect
  if ($e -ne $script:hwnd) { [W]::SetWindowPos($e, [IntPtr]0, $r.L + 230, $r.T + 35, 740, 630, 0) | Out-Null; Start-Sleep 3 }
  Shot '15-explorer'
}
