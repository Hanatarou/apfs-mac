# Second pass: the new actions, one by one.
$home_ = Fresh 'home.img'
Start-App; Open-Image $home_
# Enter opens a folder
Click 100 199; Keys '{ENTER}'; Shot 'b01-enter-documents'
Keys '{F3}'; Click 100 295; Start-Sleep 2; Shot 'b02-preview-text'
Keys '{BACKSPACE}'; DClick 100 295; Click 100 263; Start-Sleep 3; Shot 'b03-preview-picture'
Keys '{F3}'; Keys '{BACKSPACE}'
Click 835 52; Shot 'b04-write-ask'; Yes; Shot 'b05-write-on'
Click 100 425; Keys '^c'; Keys '^v'; Start-Sleep 3; Shot 'b06-pasted'
Click 100 425; Keys '^x'; DClick 100 233; Keys '^v'; Start-Sleep 3; Shot 'b07-cut-pasted'
Keys '{BACKSPACE}'
Drag 100 425 100 233 -hold 'b08-drag-over'
Shot 'b09-move-ask'; Yes; Shot 'b10-moved'
Drag 100 297 100 233 -Ctrl; Shot 'b11-copy-ask'; Yes; Shot 'b12-copied'
DClick 100 233; Shot 'b13-in-documents'
# drop on the path at the top
Drag 100 369 45 90 -hold 'b14-crumb-over'; Shot 'b15-crumb-ask'; Yes; Shot 'b16-crumb-moved'
RClick 300 369; Shot 'b17-context-write'
# recovery window with its preview
Start-App; Open-Image (Fresh 'deleted.img'); Click 940 52; Click 840 270; Start-Sleep 6; Shot 'b18-recover' -fg
$r = Rect -fg; Write-Host "RECOVER $($r.R - $r.L) x $($r.B - $r.T)"
Keys '{DOWN}{DOWN}{DOWN}'; Start-Sleep 2; Shot 'b19-recover-preview' -fg
