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

# The dialogs of the check before writing, and text in other encodings.
Block 'check-clean' { Start-App; Open-Image (Fresh 'unclean.img'); Start-Sleep 2; Click 830 52; Start-Sleep 4; Screen 'c1-ask'; Yes; Start-Sleep 5; Shot 'c2-done' }
Block 'check-maps' { Start-App; Open-Image (Fresh 'badmaps.img'); Start-Sleep 2; Click 830 52; Start-Sleep 4; Screen 'c3-ask'; Yes; Start-Sleep 5; Screen 'c4-repair'; Yes; Start-Sleep 5; Shot 'c5-done' }
Block 'check-zfs' { Start-App; Open-Image (Fresh 'zfs-busy.img'); Start-Sleep 3; Click 830 52; Start-Sleep 4; Screen 'z1-ask'; Yes; Start-Sleep 5; Shot 'z2-done' }
Block 'encodings' { Start-App; Open-Image (Fresh 'text.img'); Start-Sleep 2; Click 100 231; Keys '{F3}'; Start-Sleep 3; Shot 't1'; foreach ($n in 2..4) { Keys '{DOWN}'; Start-Sleep 3; Shot "t$n" } }
