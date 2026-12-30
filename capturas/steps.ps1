# The same drag under full page heap: the released program, then this one.
$gf = "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\gflags.exe"
$cdb = "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\cdb.exe"
& $gf /p /enable RawFSManager.exe /full | Out-Null
$home_ = Fresh 'home.img'
foreach ($which in 'public', 'new') {
  Stop-App
  $from = if ($which -eq 'public') { 'public' } else { 'rfs\target\small' }
  Copy-Item "$from\RawFSManager.exe", "$from\RawFSManager.pdb" $app\ -Force
  Write-Host "=== $which"
  Copy-Item "$Disks\home.img" $home_ -Force
  Start-App; Open-Image $home_
  # the released layout has a row of switches more: entries are 36 px lower
  $dy = if ($which -eq 'public') { 34 } else { 0 }
  "sxe -c `".ecxr; k 30; q`" av`r`nsxe -c `"k 30; q`" c0000374`r`ng`r`nk 30`r`nq" | Set-Content "$app\cmds.txt"
  $d = Start-Process $cdb -ArgumentList "-p $($script:p.Id) -y `"$app`" -logo `"$Out\debugger-$which.txt`" -cf `"$app\cmds.txt`"" -PassThru -WindowStyle Minimized
  Start-Sleep 8; [W]::SetForegroundWindow($script:hwnd) | Out-Null; Start-Sleep 1
  try { Drag 100 (391 + $dy) 600 (600) -hold "c-$which-drag" } catch { Write-Host "drag: $_" }
  Start-Sleep 6
  Write-Host "EXITED $($script:p.HasExited)"
  Shot "c-$which-after"
  if (-not $d.HasExited) { Stop-Process -Id $d.Id -Force }
  Get-Content "$Out\debugger-$which.txt" | Select-String 'violation|corrupt|RawFSManager!|SHELL32!|ole32!|combase!' | Select-Object -First 25 | ForEach-Object { Write-Host "DBG $_" }
}
& $gf /p /disable RawFSManager.exe | Out-Null
