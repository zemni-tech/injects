# language: PowerShell, file: inject.ps1
# Zero-file injector with process picker. Downloads a precompiled managed injector
# + client.dll into memory and manual-maps it. No file touches disk.
$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

$base = 'https://github.com/zemni-tech/injects/releases/download/v1'
$cfgUrl = 'https://raw.githubusercontent.com/zemni-tech/injects/main/config.json'

Write-Host '== ANON injector ==' -ForegroundColor Cyan
Write-Host 'loading injector + client.dll from cloud...'

$wc = New-Object Net.WebClient
$asm = [Reflection.Assembly]::Load($wc.DownloadData("$base/injector.dll"))
$dll = $wc.DownloadData("$base/client.dll")
try { $null = $wc.DownloadData($cfgUrl) } catch { }

# gather candidates: java/javaw, plus anything with Minecraft in the title
$all = @()
Get-Process -ErrorAction SilentlyContinue |
  Where-Object { $_.ProcessName -in @('javaw','java') -or ($_.MainWindowTitle -match 'Minecraft') } |
  Sort-Object Id |
  ForEach-Object { if ($all.Id -notcontains $_.Id) { $all += $_ } }

if ($all.Count -eq 0) {
  Write-Host 'Minecraft (javaw.exe) not found. launch the game first.' -ForegroundColor Yellow
  return
}

$target = $null
if ($all.Count -eq 1) {
  $target = $all[0]
  Write-Host ("target: pid {0}  {1}" -f $target.Id, $target.MainWindowTitle) -ForegroundColor Green
} else {
  Write-Host 'choose process to inject:'
  for ($i=0; $i -lt $all.Count; $i++) {
    $p = $all[$i]
    Write-Host ("  [{0}] pid {1,-6} {2,-6} {3}" -f ($i+1), $p.Id, $p.ProcessName, $p.MainWindowTitle)
  }
  $sel = Read-Host 'number'
  $idx = 0
  if ([int]::TryParse($sel, [ref]$idx) -and $idx -ge 1 -and $idx -le $all.Count) {
    $target = $all[$idx-1]
  } else {
    Write-Host 'bad choice.' -ForegroundColor Red
    return
  }
}

if ([Injector]::IsMapped($target.Id, $dll)) {
  Write-Host ("already injected into pid {0} -- nothing to do (restart game to re-inject)." -f $target.Id) -ForegroundColor Yellow
  return
}

$r = [Injector]::Run($target.Id, $dll)
switch ($r) {
  1 { Write-Host ("INJECTED -> pid {0} ({1})" -f $target.Id, $target.MainWindowTitle) -ForegroundColor Green }
  2 { Write-Host ("already injected -> pid {0}" -f $target.Id) -ForegroundColor Yellow }
  default { Write-Host ("FAILED -> pid {0}. run as admin or check antivirus." -f $target.Id) -ForegroundColor Red }
}
