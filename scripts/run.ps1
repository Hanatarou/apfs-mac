param([string]$Xpi, [string]$Name)
$ErrorActionPreference = 'Continue'
$out = Join-Path $PWD "out"; New-Item -ItemType Directory -Force $out | Out-Null
$log = Join-Path $out "result-$Name.txt"
function Say($m) { $m | Tee-Object -FilePath $log -Append | Write-Host }

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Diagnostics; using System.Runtime.InteropServices; using System.Text;
public static class W {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
  [DllImport("user32.dll")] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsZoomed(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  public static List<IntPtr> ByClass(string cls) {
    var r = new List<IntPtr>();
    EnumWindows((h, l) => { var sb = new StringBuilder(256); GetClassName(h, sb, 256); if (sb.ToString() == cls) r.Add(h); return true; }, IntPtr.Zero);
    return r;
  }
  public static void Close(IntPtr h) { PostMessage(h, 0x10, IntPtr.Zero, IntPtr.Zero); }
  public static uint Pid(IntPtr h) { uint p; GetWindowThreadProcessId(h, out p); return p; }
  public static string Title(IntPtr h) { var sb = new StringBuilder(512); GetWindowText(h, sb, 512); return sb.ToString(); }
  public static string State(IntPtr h) {
    RECT r; GetWindowRect(h, out r);
    return (IsWindowVisible(h) ? "visible" : "hidden") + " " + (IsIconic(h) ? "minimized" : IsZoomed(h) ? "MAXIMIZED" : "normal") + " " + (r.R - r.L) + "x" + (r.B - r.T) + " at " + r.L + "," + r.T;
  }
  public static string Click(IntPtr main, IntPtr icon, int ms) {
    var sw = Stopwatch.StartNew(); var sb = new StringBuilder(); string last = State(main);
    sb.AppendLine("     0 ms  before the click: " + last);
    PostMessage(icon, 0x400, IntPtr.Zero, (IntPtr)0x400);
    sb.AppendLine(string.Format("{0,6} ms  click posted", sw.ElapsedMilliseconds));
    long firstVisible = -1, maximized = -1;
    while (sw.ElapsedMilliseconds < ms) {
      string s = State(main);
      if (s != last) {
        long t = sw.ElapsedMilliseconds;
        sb.AppendLine(string.Format("{0,6} ms  {1}", t, s));
        if (firstVisible < 0 && s.StartsWith("visible")) firstVisible = t;
        if (maximized < 0 && s.StartsWith("visible MAXIMIZED")) maximized = t;
        last = s;
      }
      System.Threading.Thread.Yield();
    }
    sb.AppendLine("first visible: " + firstVisible + " ms, visible and maximized: " + maximized + " ms");
    if (firstVisible >= 0 && maximized >= 0) sb.AppendLine("JUMP (visible but not maximized): " + (maximized - firstVisible) + " ms");
    else if (firstVisible >= 0) sb.AppendLine("JUMP: the window never became maximized");
    return sb.ToString();
  }
}
'@

function Shot($name) {
  $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
  $bmp.Save((Join-Path $out "$Name-$name.png")); $g.Dispose(); $bmp.Dispose()
}

Say "variant $Name ($Xpi), screen $([System.Windows.Forms.Screen]::PrimaryScreen.Bounds.Size)"
$tb = "C:\tb\thunderbird.exe"
Say ("Thunderbird " + (Get-Item $tb).VersionInfo.ProductVersion)

$prof = "C:\prof-$Name"
Remove-Item -Recurse -Force $prof -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$prof\extensions", "$prof\Mail\Local Folders" | Out-Null
if ($Xpi -and (Test-Path $Xpi)) { Copy-Item $Xpi "$prof\extensions\minimizetotray-restore@hanatarou.github.io.xpi" }

$common = @'
user_pref("xpinstall.signatures.required", false);
user_pref("extensions.autoDisableScopes", 0);
user_pref("extensions.enabledScopes", 15);
user_pref("extensions.experiments.enabled", true);
user_pref("mail.account.account1.server", "server1");
user_pref("mail.accountmanager.accounts", "account1");
user_pref("mail.accountmanager.defaultaccount", "account1");
user_pref("mail.accountmanager.localfoldersserver", "server1");
user_pref("mail.server.server1.type", "none");
user_pref("mail.server.server1.hostname", "Local Folders");
user_pref("mail.server.server1.userName", "nobody");
user_pref("mail.server.server1.name", "Local Folders");
user_pref("mail.server.server1.directory-rel", "[ProfD]Mail/Local Folders");
user_pref("mail.provider.suppress_dialog_on_startup", true);
user_pref("mailnews.start_page.enabled", false);
user_pref("mail.shell.checkDefaultClient", false);
user_pref("mail.spotlight.firstRunDone", true);
user_pref("mail.winsearch.firstRunDone", true);
user_pref("mail.rights.version", 1);
user_pref("app.update.auto", false);
user_pref("app.update.enabled", false);
user_pref("app.update.service.enabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("devtools.console.stdout.chrome", true);
user_pref("browser.dom.window.dump.enabled", true);
'@
function Write-Prefs($tray) {
  $t = if ($tray) { "true" } else { "false" }
  ($common + "`nuser_pref(`"mail.closeToTray`", $t);`nuser_pref(`"mail.closeToTray.startInTray`", $t);`n") | Set-Content "$prof\user.js"
}
Write-Prefs $false

# The window was maximized when it was last closed; its normal size is small.
@'
{"chrome://messenger/content/messenger.xhtml":{"messengerWindow":{"screenX":"80","screenY":"60","width":"760","height":"520","sizemode":"maximized"}}}
'@ | Set-Content "$prof\xulstore.json"

# Stage 1: an ordinary session. The window opens maximized (its saved state) and
# Thunderbird is closed the normal way, as it is in real use.
Say "--- stage 1: normal session, closed normally ---"
$p1 = Start-Process $tb -ArgumentList '-profile', $prof, '-no-remote' -PassThru
$m1 = $null
for ($i = 0; $i -lt 90 -and -not $m1; $i++) {
  Start-Sleep 1
  $m1 = [W]::ByClass("MozillaWindowClass") | Where-Object { [W]::Pid($_) -eq $p1.Id -and ([W]::Title($_) -match "Thunderbird") -and ([W]::State($_) -match "^visible") } | Select-Object -First 1
}
if ($m1) {
  Start-Sleep 8
  Say "stage 1 window: $([W]::State($m1))"
  Shot "0-session1"
  [W]::Close($m1)
  if (-not $p1.WaitForExit(40000)) { Say "stage 1 did not exit by itself; killing it"; Stop-Process -Id $p1.Id -Force }
  Say "stage 1 exit code: $($p1.ExitCode)"
} else {
  Say "stage 1: no visible window"; Stop-Process -Id $p1.Id -Force -ErrorAction SilentlyContinue
}
Start-Sleep 3
if (Test-Path "$prof\xulstore.json") { Say ("xulstore after stage 1: " + (Get-Content "$prof\xulstore.json" -Raw)) }
Write-Prefs $true
Say "--- stage 2: start in the tray ---"

$stdout = Join-Path $out "stdout-$Name.txt"; $stderr = Join-Path $out "stderr-$Name.txt"
$p = Start-Process $tb -ArgumentList '-profile', $prof, '-no-remote', '-attach-console' -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
Say "started pid $($p.Id)"

$icon = $null; $main = $null
for ($i = 0; $i -lt 90; $i++) {
  Start-Sleep 1
  $icons = [W]::ByClass("IconWindowClass") | Where-Object { [W]::Pid($_) -eq $p.Id }
  $mains = [W]::ByClass("MozillaWindowClass") | Where-Object { [W]::Pid($_) -eq $p.Id -and ([W]::Title($_) -match "Thunderbird") }
  if ($icons -and $mains) { $icon = @($icons)[0]; $main = @($mains)[0]; break }
}
if (-not $icon -or -not $main) {
  Say "no tray icon window / main window after 90 s"
  Get-Process thunderbird -ErrorAction SilentlyContinue | ForEach-Object { Say "process alive: $($_.Id)" }
  foreach ($c in "MozillaWindowClass") { [W]::ByClass($c) | ForEach-Object { Say ("  window class=$c pid=" + [W]::Pid($_) + " title='" + [W]::Title($_) + "' " + [W]::State($_)) } }
  Shot "no-window"
  exit 0
}
Say "tray icon window and main window found after $i s; title='$([W]::Title($main))'"
Start-Sleep 15   # let the add-on and the startup settle
Say "state while in the tray: $([W]::State($main))"
Shot "1-hidden"

Say "--- restore from the tray (click on the tray icon) ---"
Say ([W]::Click($main, $icon, 3000))
Start-Sleep 2
Say "final state: $([W]::State($main))"
Shot "2-after"

Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
Start-Sleep 3
foreach ($f in "extensions.json", "prefs.js", "xulstore.json") {
  if (Test-Path "$prof\$f") { Copy-Item "$prof\$f" (Join-Path $out "$Name-$f") }
}
if (Test-Path "$prof\extensions.json") {
  $j = Get-Content "$prof\extensions.json" -Raw | ConvertFrom-Json
  $a = $j.addons | Where-Object { $_.id -like "minimizetotray*" }
  Say ("add-on in extensions.json: " + ($a | ForEach-Object { "version=$($_.version) active=$($_.active) userDisabled=$($_.userDisabled) signedState=$($_.signedState) appDisabled=$($_.appDisabled)" }))
}
Say "--- add-on lines of the console (stdout/stderr) ---"
Get-Content $stdout, $stderr -ErrorAction SilentlyContinue | Select-String "MINIMIZETOTRAY" | ForEach-Object { Say $_.Line }
