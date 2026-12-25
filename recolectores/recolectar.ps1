# Lee la version de Windows, los roles instalados y SQL Server. SOLO LECTURA: no cambia nada y no se conecta a ningun lado.
# Deja un archivo .json en la carpeta actual. No junta usuarios, claves, IP ni archivos.
# Uso (PowerShell como administrador):  powershell -ExecutionPolicy Bypass -File .\recolectar.ps1
param([bool]$Texto = $false)          # con $true devuelve los datos en vez de dejar el archivo: lo usa recolectar_dominio.ps1
$ErrorActionPreference = 'Stop'
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$so = Get-WmiObject Win32_OperatingSystem
# Windows 2012 no trae UBR en el registro: la compilacion sale del nucleo.
$ubr = $v.UBR
if ($null -eq $ubr) { $ubr = (Get-Item "$env:windir\System32\ntoskrnl.exe").VersionInfo.FilePrivatePart }

$roles = $null
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    try { $roles = @(Get-WindowsFeature | Where-Object { $_.Installed } | ForEach-Object { $_.Name }) } catch { $roles = $null }
} elseif ($so.ProductType -eq 1) {
    # Windows de escritorio: DNS, DHCP y los demas roles de servidor no existen. IIS y Hyper-V son opcionales.
    $roles = @('RemoteAccess')
    if (Get-Service W3SVC -ErrorAction SilentlyContinue) { $roles += 'Web-Server' }
    if (Get-Service vmms -ErrorAction SilentlyContinue) { $roles += 'Hyper-V' }
}

$sql = @()
$clave = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
if (Test-Path "$clave\Instance Names\SQL") {
    $nombres = Get-ItemProperty "$clave\Instance Names\SQL"
    foreach ($p in $nombres.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
        $s = Get-ItemProperty "$clave\$($p.Value)\Setup"
        $sql += @{ instancia = $p.Name; version = [string]$s.PatchLevel; edicion = [string]$s.Edition }
    }
}

$reinicio = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

$datos = @{
    formato = 1; familia = 'windows'; equipo = $env:COMPUTERNAME; fecha = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    sistema = [string]$so.Caption; compilacion = "$($v.CurrentBuild).$ubr"; roles = $roles; sql = $sql; falta_reiniciar = $reinicio
}
if ($Texto) { return ($datos | ConvertTo-Json -Depth 4 -Compress) }
$archivo = Join-Path (Get-Location) "versiones-$env:COMPUTERNAME.json"
[IO.File]::WriteAllText($archivo, ($datos | ConvertTo-Json -Depth 4))
Write-Output "Listo: $archivo"
