# The progress window while extracting.
function Block($name, $body) { try { Write-Host "=== $name"; & $body } catch { Write-Host "FAILED $name : $_" }; Stop-App }
$ex = Join-Path $env:RUNNER_TEMP 'extracted'; New-Item -ItemType Directory -Force $ex | Out-Null
Block 'progress' {
  Start-App; Open-Image (Fresh 'media.img'); Start-Sleep 12; Click 100 263; Shot 'p-selected'; Click 45 130; Start-Sleep 3; Screen 'p-pick'; Start-Sleep 5
  Keys $ex; Keys '{ENTER}'; Start-Sleep 2; Screen 'p-a'; At 447 473; Down; Up; Start-Sleep -Milliseconds 100; Shot '10-progress'; Screen 'p-b'
}
