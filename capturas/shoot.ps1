# Drives Raw FS Manager with the mouse and keyboard and takes the screenshots.
param([string]$Exe, [string]$Disks, [string]$Out)
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class W {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int cx, int cy, uint f);
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
  [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(POINT p);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, int dx, int dy, uint d, IntPtr e);
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte sc, uint f, IntPtr e);
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int a, out RECT r, int n);
}
"@
[W]::SetProcessDPIAware() | Out-Null
try { Set-DisplayResolution -Width 1600 -Height 1024 -Force | Out-Null } catch { Write-Host "resolution: $_" }
New-Item -ItemType Directory -Force $Out | Out-Null
$app = Join-Path $Out 'app'; New-Item -ItemType Directory -Force $app | Out-Null
Copy-Item $Exe $app\RawFSManager.exe -Force
$script:p = $null
function Rect([switch]$fg) {
  $h = $script:hwnd; if ($fg) { $h = [W]::GetForegroundWindow() }
  $r = New-Object W+RECT; [W]::DwmGetWindowAttribute($h, 9, [ref]$r, 16) | Out-Null
  if ($r.R - $r.L -le 0) { Write-Host "no rect for window $h"; $r = $script:rect }
  $r }
function DClick($x, $y) { At $x $y; Down; Up; Down; Up; Start-Sleep -Milliseconds 900 }
function Yes { Keys '{TAB}'; Keys ' '; Start-Sleep 2 }
function Start-App($theme = 'light', $w = 990, $h = 693, $preview = 0) {
  Stop-App
  Get-Process SystemProperties*, rundll32 -ErrorAction SilentlyContinue | Stop-Process -Force
  (New-Object -ComObject Shell.Application).MinimizeAll(); Start-Sleep 2
  "[settings]`r`nTheme=$theme`r`nShowPreview=$preview`r`nWindowLeft=10`r`nWindowTop=10`r`nWindowWidth=$w`r`nWindowHeight=$h`r`n" | Set-Content -NoNewline $app\RawFSManager.ini
  $script:p = Start-Process $app\RawFSManager.exe -PassThru
  Start-Sleep 5; $script:p.Refresh(); $script:hwnd = $script:p.MainWindowHandle; [W]::SetForegroundWindow($script:hwnd) | Out-Null; Start-Sleep 1; [W]::SetWindowPos($script:hwnd, [IntPtr](-1), 0, 0, 0, 0, 3) | Out-Null; $script:rect = Rect
}
function Stop-App { Get-ChildItem $app\log -ErrorAction SilentlyContinue | Copy-Item -Destination $Out; if ($script:p -and -not $script:p.HasExited) { Stop-Process -Id $script:p.Id -Force; Start-Sleep 1 } }
function Shot($name, [switch]$fg) {
  Start-Sleep -Milliseconds 900; $r = Rect -fg:$fg
  $b = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
  $g = [System.Drawing.Graphics]::FromImage($b); $g.CopyFromScreen($r.L, $r.T, 0, 0, $b.Size)
  $b.Save("$Out\$name.png"); $g.Dispose(); $b.Dispose()
  Write-Host "SHOT $name alive=$(-not $script:p.HasExited)"
}
function Screen($name) {
  $a = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $b = New-Object System.Drawing.Bitmap $a.Width, $a.Height
  $g = [System.Drawing.Graphics]::FromImage($b); $g.CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save("$Out\$name.png"); $g.Dispose(); $b.Dispose()
  Write-Host "SCREEN $name $($a.Width)x$($a.Height)"
}
function At($x, $y, [switch]$moving) {
  $r = $script:rect; [W]::SetCursorPos($r.L + $x, $r.T + $y) | Out-Null; Start-Sleep -Milliseconds 120
  $pt = New-Object W+POINT; $pt.X = $r.L + $x; $pt.Y = $r.T + $y; $owner = 0
  [W]::GetWindowThreadProcessId([W]::WindowFromPoint($pt), [ref]$owner) | Out-Null
  if ($owner -ne $script:p.Id) {
    $who = (Get-Process -Id $owner -ErrorAction SilentlyContinue).ProcessName
    Write-Host "POINT $x,$y is over $who ($owner), program is $($script:p.Id)"
    if (-not $moving) { Screen 'error-screen'; throw "not clicking a window that is not the program's" }
  }
}
function Down { [W]::mouse_event(2,0,0,0,[IntPtr]::Zero) }
function Up { [W]::mouse_event(4,0,0,0,[IntPtr]::Zero) }
function Click($x, $y) { At $x $y; Down; Up; Start-Sleep -Milliseconds 600 }
function RClick($x, $y) { At $x $y; [W]::mouse_event(8,0,0,0,[IntPtr]::Zero); [W]::mouse_event(16,0,0,0,[IntPtr]::Zero); Start-Sleep -Milliseconds 600 }
function Keys($k) { [System.Windows.Forms.SendKeys]::SendWait($k); Start-Sleep -Milliseconds 700 }
function Drag($x1, $y1, $x2, $y2, [switch]$Ctrl, $hold = '') {
  At $x1 $y1; Down; Start-Sleep -Milliseconds 200
  if ($Ctrl) { [W]::keybd_event(0x11,0,0,[IntPtr]::Zero) }
  for ($i = 1; $i -le 20; $i++) { At ([int]($x1 + ($x2 - $x1) * $i / 20)) ([int]($y1 + ($y2 - $y1) * $i / 20)) -moving; [W]::mouse_event(1,1,0,0,[IntPtr]::Zero) }
  Start-Sleep -Milliseconds 500
  if ($hold) { Shot $hold }
  Screen "drag-$y1-$y2"
  Up; Start-Sleep -Milliseconds 300
  if ($Ctrl) { [W]::keybd_event(0x11,0,2,[IntPtr]::Zero) }
  Start-Sleep 1
}
function Open-Image($path) { Keys '^l'; Keys ($path -replace '([+^%~(){}\[\]])', '{$1}'); Keys '{ENTER}'; Start-Sleep 3 }
function Fresh($name) { Copy-Item "$Disks\$name" "$app\..\$name" -Force; (Resolve-Path "$app\..\$name").Path }

. $PSScriptRoot\steps.ps1
Stop-App
Get-ChildItem $app\log -ErrorAction SilentlyContinue | Copy-Item -Destination $Out
Remove-Item $app -Recurse -Force
Get-ChildItem $Out -File | Where-Object Extension -in '.img','.vhdx' | Remove-Item -Force
