# Videos and archives in the preview.
function Block($name, $body) { try { Write-Host "=== $name"; & $body } catch { Write-Host "FAILED $name : $_" }; Stop-App }
Block 'media' {
  Start-App; Open-Image (Fresh 'media.img'); Start-Sleep 2
  Click 100 231; Start-Sleep 1; Keys '{F3}'; Start-Sleep 4; Shot 'm01'
  foreach ($n in 2..20) { Keys '{DOWN}'; Start-Sleep 4; Shot ('m{0:d2}' -f $n) }
  Get-Process RawFSManager | ForEach-Object { Write-Host "PROCESS $($_.Id) $([int]($_.WorkingSet64/1MB)) MB" }
}
Block 'recover' {
  Start-App; Open-Image (Fresh 'recover.img'); Click 961 52; Screen 'r-menu'; Click 840 270; Start-Sleep 8; Screen 'r-screen'; Shot 'r00' -fg
  $r = Rect -fg; Write-Host "RECOVER $($r.R - $r.L) x $($r.B - $r.T)"
  foreach ($n in 1..6) { Keys '{DOWN}'; Start-Sleep 4; Shot ('r{0:d2}' -f $n) -fg }
}
Block 'dirty-wide' { Start-App; Open-Image (Fresh 'dirty.img'); Start-Sleep 3; Shot 'd01' }
Block 'dirty-narrow' { Start-App 'light' 640 600; Open-Image (Fresh 'dirty.img'); Start-Sleep 3; Shot 'd02' }
