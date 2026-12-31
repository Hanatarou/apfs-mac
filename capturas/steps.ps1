# Videos and archives in the preview.
function Block($name, $body) { try { Write-Host "=== $name"; & $body } catch { Write-Host "FAILED $name : $_" }; Stop-App }
Block 'media' {
  Start-App; Open-Image (Fresh 'media.img'); Start-Sleep 2
  Click 100 231; Start-Sleep 1; Keys '{F3}'; Start-Sleep 4; Shot 'm01'
  foreach ($n in 2..10) { Keys '{DOWN}'; Start-Sleep 4; Shot ('m{0:d2}' -f $n) }
  Get-Process RawFSManager | ForEach-Object { Write-Host "PROCESS $($_.Id) $([int]($_.WorkingSet64/1MB)) MB" }
}
