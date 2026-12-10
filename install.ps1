<#
  Instalador / actualizador de Radar de Amenazas para Windows Server.
  Ejecutar en PowerShell como Administrador, desde la carpeta del repositorio:

    powershell -ExecutionPolicy Bypass -File .\install.ps1
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Puerto 8787 -Proxy http://proxy:8080 -RedPermitida 10.0.0.0/8

  Volver a ejecutarlo actualiza el código y conserva config\ y data\.
#>
param(
  [string]$Destino = "C:\radar",
  [int]$Puerto = 8787,
  [int]$Intervalo = 60,
  [string]$Proxy = "",
  [string]$NvdKey = "",
  [string]$RedPermitida = "",   # p. ej. 10.0.0.0/8 abre el puerto solo para esa red
  [switch]$Local                # escucha solo en 127.0.0.1
)
$ErrorActionPreference = "Stop"
function Ok($m){ Write-Host "OK  $m" -ForegroundColor Green }
function Info($m){ Write-Host ".. $m" -ForegroundColor Cyan }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Abre PowerShell como Administrador." }
$Src = Split-Path -Parent $MyInvocation.MyCommand.Path

# 1. Python 3.9+
$py = $null
foreach ($c in @("py -3", "python")) {
  try { $v = & cmd /c "$c -c ""import sys;print(sys.version_info>=(3,9))""" 2>$null; if ($v -eq "True") { $py = $c; break } } catch {}
}
if (-not $py) {
  Info "Instalando Python 3.12 con winget..."
  winget install -e --id Python.Python.3.12 --scope machine --silent --accept-package-agreements --accept-source-agreements
  $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine")
  $py = "python"
}
$pyExe = (& cmd /c "$py -c ""import sys;print(sys.executable)""").Trim()
Ok "Python: $pyExe"

# 2. Copiar la app
New-Item -ItemType Directory -Force -Path "$Destino\data", "$Destino\config" | Out-Null
Copy-Item "$Src\server.py", "$Src\collector.py", "$Src\README.md" $Destino -Force
if (Test-Path "$Destino\static") { Remove-Item "$Destino\static" -Recurse -Force }
Copy-Item "$Src\static" "$Destino\static" -Recurse
Get-ChildItem "$Src\config\*.json" | ForEach-Object {
  $t = Join-Path "$Destino\config" $_.Name
  if (Test-Path $t) { Copy-Item $_.FullName "$t.nuevo" -Force } else { Copy-Item $_.FullName $t }
}
Ok "App copiada a $Destino (config y datos existentes se conservaron)"

# 3. Script de arranque con variables
$hostIp = if ($Local) { "127.0.0.1" } else { "0.0.0.0" }
$lines = @("@echo off", "cd /d `"$Destino`"")
if ($Proxy)  { $lines += "set HTTPS_PROXY=$Proxy"; $lines += "set HTTP_PROXY=$Proxy" }
if ($NvdKey) { $lines += "set NVD_API_KEY=$NvdKey" }
$lines += "`"$pyExe`" server.py --host $hostIp --port $Puerto --interval $Intervalo >> data\radar.log 2>&1"
Set-Content "$Destino\run.cmd" $lines -Encoding ASCII

# 4. Tarea programada al iniciar el sistema (se reinicia si falla)
$name = "RadarAmenazas"
Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
$action   = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"$Destino\run.cmd`""
$trigger  = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -User "SYSTEM" -RunLevel Highest | Out-Null
Start-ScheduledTask -TaskName $name
Ok "Tarea '$name' registrada e iniciada"

# 5. Firewall (opcional, solo para la red indicada)
if ($RedPermitida -and -not $Local) {
  Remove-NetFirewallRule -DisplayName "Radar de Amenazas" -ErrorAction SilentlyContinue
  New-NetFirewallRule -DisplayName "Radar de Amenazas" -Direction Inbound -Protocol TCP -LocalPort $Puerto -RemoteAddress $RedPermitida -Action Allow | Out-Null
  Ok "Firewall: puerto $Puerto abierto solo para $RedPermitida"
}

$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254*" } | Select-Object -First 1).IPAddress
Write-Host ""
Write-Host "  Abre: http://$($ip):$Puerto   (la primera sincronizacion tarda 2-3 min)"
Write-Host "  Log:  $Destino\data\radar.log"
Write-Host "  La app no tiene login: limita el puerto $Puerto a la red interna (-RedPermitida)."
