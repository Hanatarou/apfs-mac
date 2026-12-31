# What had not been tried on Windows: duplicate, drag to Explorer, drag
# between two windows of the program, and the notices of an unclean ext volume.
function Block($name, $body) { try { Write-Host "=== $name"; & $body } catch { Write-Host "FAILED $name : $_" }; Stop-All }
function Stop-All { Stop-App; Get-Process RawFSManager -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1 }
function WriteOn { $w = $script:rect.R - $script:rect.L; Click ($w - 141) 52; Yes }
function List($dir) { Get-ChildItem $dir -Recurse | ForEach-Object { Write-Host "  GOT $($_.FullName.Substring($dir.Length)) $($_.Length) $($_.LastWriteTime.ToString('s'))" } }

Block 'recover' {
  Start-App; Open-Image (Fresh 'deleted.img'); Click 940 52; Click 840 270; Start-Sleep 6
  Keys '{DOWN}{DOWN}{DOWN}{DOWN}'; Start-Sleep 3; Shot '14-recover-deleted' -fg
}

Block 'duplicate' {
  Start-App; Open-Image (Fresh 'home.img'); WriteOn
  DClick 100 233; RClick 270 265; Click 330 295; Start-Sleep 4; Shot 'e2-duplicated'
}

foreach ($write in $false, $true) {
  Block "windows write=$write" {
    Start-App light 640 700; Open-Image (Fresh 'home.img')
    $dy = 0; if ($write) { WriteOn; $dy = 34 }
    $a = $script:p; $ah = $script:hwnd; $ar = $script:rect
    # the second window, over the right part of the first
    "[settings]`r`nTheme=dark`r`nShowPreview=0`r`nWindowLeft=384`r`nWindowTop=10`r`nWindowWidth=640`r`nWindowHeight=700`r`n" | Set-Content -NoNewline $app\RawFSManager.ini
    $script:p = Start-Process $app\RawFSManager.exe -PassThru
    Start-Sleep 5; $script:p.Refresh(); $script:hwnd = $script:p.MainWindowHandle
    [W]::SetForegroundWindow($script:hwnd) | Out-Null; [W]::SetWindowPos($script:hwnd, [IntPtr](-1), 0, 0, 0, 0, 3) | Out-Null; Start-Sleep 1; $script:rect = Rect
    $empty = Join-Path $app "..\empty-$write.img"; Copy-Item "$Disks\home.img" $empty -Force
    Open-Image (Resolve-Path $empty).Path; WriteOn
    DClick 100 265   # into lost+found (empty) of the second window
    $b = $script:p; $br = $script:rect
    Screen "g-$write-before"
    # back to the first window as the source of the drag
    $script:p = $a; $script:hwnd = $ah; $script:rect = $ar
    $tx = $br.L + 450 - $ar.L; $ty = $br.T + 450 - $ar.T
    Drag 100 (391 + $dy) $tx $ty -hold "g-$write-over"; Start-Sleep 4
    [W]::SetForegroundWindow($b.MainWindowHandle) | Out-Null; Start-Sleep 1; Yes; Start-Sleep 3
    Screen "g-$write-after"
    Write-Host "SOURCE alive=$(-not $a.HasExited) TARGET alive=$(-not $b.HasExited)"
  }
}

