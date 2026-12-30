# Second pass, from the drags on.
$home_ = Fresh 'home.img'
Start-App; Open-Image $home_
Click 835 52; Yes
Drag 100 425 100 233 -hold 'b08-drag-over'
Shot 'b09-move-ask'; Yes; Shot 'b10-moved'
Drag 100 297 100 233 -Ctrl -hold 'b10b-ctrl-over'; Shot 'b11-copy-ask'; Yes; Shot 'b12-copied'
DClick 100 233; Shot 'b13-in-documents'
# drop on the path at the top
Drag 100 369 45 90 -hold 'b14-crumb-over'; Shot 'b15-crumb-ask'; Yes; Shot 'b16-crumb-moved'
RClick 300 369; Shot 'b17-context-write'
# recovery window with its preview
Start-App; Open-Image (Fresh 'deleted.img'); Click 940 52; Click 840 270; Start-Sleep 6; Shot 'b18-recover' -fg
$r = Rect -fg; Write-Host "RECOVER $($r.R - $r.L) x $($r.B - $r.T)"
Keys '{DOWN}{DOWN}{DOWN}'; Start-Sleep 2; Shot 'b19-recover-preview' -fg
Keys '{UP}'; Start-Sleep 3; Shot 'b20-recover-picture' -fg
