# First pass: look at the new layout and try the new actions.
$home_ = Fresh 'home.img'
Start-App
Shot 'a01-start'
Open-Image $home_
Shot 'a02-browse'
Click 940 52; Shot 'a03-program-menu'; Keys '{ESC}'
Click 60 197; Keys '{ENTER}'; Shot 'a04-documents'
Keys '{F3}'; Click 100 293; Shot 'a05-preview-text'
Keys '{BACKSPACE}'; Click 60 293; Keys '{ENTER}'; Click 100 229; Start-Sleep 3; Shot 'a06-preview-picture'
Keys '{F3}'; Keys '{BACKSPACE}'
Click 835 52; Shot 'a07-write-ask'; Keys '{ENTER}'; Shot 'a07b-write-on'
# copy and paste README.txt, then drag it onto Documents
Click 60 421; Keys '^c'; Keys '^v'; Start-Sleep 3; Shot 'a08-pasted'
Drag 60 421 60 231 -hold 'a09-drag-over'
Shot 'a10-move-ask'; Keys '{ENTER}'; Start-Sleep 3; Shot 'a11-moved'
RClick 300 295; Shot 'a12-context-menu'; Keys '{ESC}'
Keys '^i'; Shot 'a13-volume-info'; Keys '{ESC}'
Start-App dark; Open-Image $home_; Shot 'a14-dark'
Start-App light 620 560; Open-Image $home_; Shot 'a15-narrow'
# recovery window
Start-App; Open-Image (Fresh 'deleted.img'); Shot 'a16-ufs'
Click 940 52; Shot 'a17-menu-volume'
