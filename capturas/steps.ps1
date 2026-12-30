# Why does the program end during a drag? Same drag, under a debugger.
$home_ = Fresh 'home.img'
$gf = "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\gflags.exe"
& $gf /p /enable RawFSManager.exe /full | Out-Null
Start-App; Open-Image $home_
Click 835 52; Yes
$cdb = "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\cdb.exe"
Write-Host "CDB $(Test-Path $cdb)"
Copy-Item rfs\target\small\RawFSManager.pdb $app\ -ErrorAction SilentlyContinue
@'
sxe -c ".ecxr; k 60; q" av
sxe -c "k 60; q" c0000409
sxe -c "k 60; q" c0000374
sxe -c "k 60; q" c00000fd
sxe -c "k 60; q" c0000005
g
k 80
.ecxr
k 80
q
'@ | Set-Content "$app\cmds.txt"
$d = Start-Process $cdb -ArgumentList "-p $($script:p.Id) -y `"$app`" -logo `"$Out\debugger.txt`" -cf `"$app\cmds.txt`"" -PassThru -WindowStyle Minimized
Start-Sleep 8
[W]::SetForegroundWindow($script:hwnd) | Out-Null; Start-Sleep 1
try { Drag 100 425 100 233 -hold 'c01-drag' } catch { Write-Host "drag: $_" }
Start-Sleep 8
Write-Host "EXITED $($script:p.HasExited)"
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000,1001; StartTime=(Get-Date).AddMinutes(-5)} -ErrorAction SilentlyContinue | Where-Object Message -match 'RawFS' | ForEach-Object { Write-Host "EVENT $($_.Message)" }
if (-not $d.HasExited) { Stop-Process -Id $d.Id -Force }
Get-Content "$Out\debugger.txt" | Select-String -NotMatch 'ModLoad|NatVis|Repository|Nuget' | ForEach-Object { Write-Host "DBG $_" }
