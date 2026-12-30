# The drags, then the pictures of the README.
function Block($name, $body) { try { Write-Host "=== $name"; & $body } catch { Write-Host "FAILED $name : $_" }; Stop-App }
$vault = "$app\..\vault-1.img"
Fresh 'vault-2.img' | Out-Null
$ex = Join-Path $env:RUNNER_TEMP 'extracted'; New-Item -ItemType Directory -Force $ex | Out-Null

Block 'drags' {
  $h = Fresh 'home.img'; Start-App; Open-Image $h; Click 835 52; Yes
  Drag 100 425 100 233 -hold 'd1-move-over'; Shot 'd2-move-ask'; Yes; Start-Sleep 2; Shot 'd3-moved'
  Drag 100 297 100 233 -Ctrl -hold 'd4-copy-over'; Shot 'd5-copy-ask'; Yes; Start-Sleep 2; Shot 'd6-copied'
  DClick 100 233; Shot 'd7-inside'
  Drag 100 329 58 90 -hold 'd8-crumb-over'; Shot 'd9-crumb-ask'; Yes; Start-Sleep 2; Shot 'd10-crumb-done'
}
Block 'browse' {
  Start-App; $h = Fresh 'home.img'; Open-Image $h; Shot '02-browse-light'
  Click 835 52; Shot '07-write-confirmation'; Yes
  RClick 270 233; Shot '11-context-menu'; Click 600 650
  Click 100 329; Keys '%{ENTER}'; Start-Sleep 2; Shot '05-linux-properties'; Keys '{ESC}'
  Click 132 130; Start-Sleep 2
  Set-Content "$ex\README.txt" 'hello world'; Keys "$ex\README.txt"; Keys '{ENTER}'; Start-Sleep 3; Shot '06-name-conflict'
}
Block 'dark' { Start-App dark; Open-Image (Fresh 'home.img'); Shot '03-browse-dark' }
Block 'preview' {
  Start-App light -preview 1; Open-Image (Fresh 'home.img'); DClick 100 295; Click 100 263; Start-Sleep 4; Shot '04-preview'
}
Block 'vhdx' { Start-App; Open-Image (Fresh 'server-backup.vhdx'); Shot '12-virtual-machine-disk' }
Block 'mac' { Start-App; Open-Image (Fresh 'mac-disk.img'); Shot '13-mac-disk' }
Block 'vault' {
  Fresh 'vault-1.img' | Out-Null; Start-App; Open-Image (Resolve-Path $vault).Path
  $pass = (Get-Content "$Disks\pass.txt" -Raw).Trim()
  Keys $pass; Shot '08-key-window'; Keys '{ENTER}'; Start-Sleep 5; Shot 'v-unlocked'; Keys '^i'; Start-Sleep 1; Shot '09-volume-info'
}
Block 'progress' {
  Start-App; Open-Image (Fresh 'media.img'); Click 100 263; Keys '^e'; Start-Sleep 2; Shot 'p-pick' -fg
  Keys $ex; Keys '{ENTER}'; Shot '10-progress'
}
Block 'recover' {
  Start-App; Open-Image (Fresh 'deleted.img'); Click 940 52; Click 840 270; Start-Sleep 6
  Keys '{DOWN}{DOWN}{DOWN}{DOWN}'; Start-Sleep 3; Shot '14-recover-deleted' -fg
}
Block 'explorer' {
  Start-App; Open-Image (Fresh 'home.img'); Click 940 52; Click 840 301; Start-Sleep 3; Shot '15-explorer-options'
  Keys '{ENTER}'; Start-Sleep 10; Screen '15-explorer-screen'
}
Block 'start' {
  Mount-DiskImage -ImagePath (Fresh 'disk.vhd') -Access ReadOnly | Out-Null; Start-Sleep 3
  Start-App; Start-Sleep 3; Shot '01-start-page'
  Dismount-DiskImage -ImagePath (Resolve-Path "$app\..\disk.vhd").Path | Out-Null
}
