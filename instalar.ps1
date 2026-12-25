#Requires -Version 5.1
# Instala Prestrike en Archivos de programa y lo deja revisando este equipo todos los dias. No hace falta tener Python: baja el oficial y lo usa solo para esto.
# Uso:  doble clic en instalar.cmd, o  .\instalar.ps1 [-Hora 09:00] [-Idioma es|en]  (sin -Idioma, el de Windows)     Para sacarlo:  .\instalar.ps1 -Quitar
param([string]$Hora = '09:00', [ValidateSet('es', 'en')][string]$Idioma = $(if ((Get-UICulture).TwoLetterISOLanguageName -eq 'es') { 'es' } else { 'en' }), [switch]$Quitar, [switch]$Pausa)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'          # con la barra de progreso, la descarga tarda mucho mas

function Get-Texto($es, $en) { if ($Idioma -eq 'es') { $es } else { $en } }

$yo = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$yo).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $opciones = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Hora $([datetime]::Parse($Hora).ToString('HH:mm')) -Idioma $Idioma -Pausa"
    if ($Quitar) { $opciones += ' -Quitar' }
    Start-Process powershell -Verb RunAs -ArgumentList $opciones
    exit
}

$destino = Join-Path $env:ProgramFiles 'Prestrike'          # solo la escribe un administrador: lo que esta ahi corre como SYSTEM
$acceso, $viejo1, $viejo2 = 'Prestrike', 'Prestrike - Todo el dominio', 'Prestrike - Solo este equipo' | ForEach-Object { Join-Path ([Environment]::GetFolderPath('CommonPrograms')) "$_.lnk" }          # los dos ultimos eran de versiones anteriores
$registro = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Prestrike'
$python = @{ url = 'https://www.python.org/ftp/python/3.13.17/python-3.13.17-embed-amd64.zip'; sha256 = '9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38' }

try {
    Get-Process pythonw -ErrorAction SilentlyContinue | Where-Object Path -eq "$destino\python\pythonw.exe" | Stop-Process -Force          # una ventana abierta no deja reemplazar los archivos
    Get-ScheduledTask -TaskName Prestrike -ErrorAction SilentlyContinue | ForEach-Object { $_ | Stop-ScheduledTask; $_ | Unregister-ScheduledTask -Confirm:$false }
    foreach ($x in $acceso, $viejo1, $viejo2) { if (Test-Path $x) { Remove-Item $x -Force } }
    if ($Quitar) {
        Set-Location $env:SystemRoot
        foreach ($x in $registro, $destino) { if (Test-Path $x) { Remove-Item $x -Recurse -Force } }
        Write-Host (Get-Texto 'Prestrike quedo desinstalado, con sus listas e informes.' 'Prestrike was removed, along with its lists and reports.')
    } else {
        if (-not (Test-Path "$PSScriptRoot\prestrike\motor.py")) { throw (Get-Texto 'Falta el programa al lado del instalador. Extrae el ZIP completo antes de instalar.' 'The program is not next to the installer. Extract the whole ZIP before installing.') }
        New-Item -ItemType Directory -Force $destino | Out-Null

        Write-Host (Get-Texto 'Bajando Python de python.org (11 MB)...' 'Downloading Python from python.org (11 MB)...')
        $zip = Join-Path $destino 'python.zip'
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest $python.url -OutFile $zip -UseBasicParsing
        if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $python.sha256) { Remove-Item $zip; throw (Get-Texto 'El Python que bajo no es el esperado. No se instalo nada.' 'The downloaded Python is not the expected one. Nothing was installed.') }

        foreach ($x in 'python', 'prestrike', 'recolectores') { if (Test-Path "$destino\$x") { Remove-Item "$destino\$x" -Recurse -Force } }
        Expand-Archive $zip "$destino\python"
        Remove-Item $zip
        Add-Content "$destino\python\python313._pth" '..' -Encoding ascii          # para que encuentre el programa, que queda al lado
        foreach ($x in 'prestrike', 'recolectores', 'LICENSE', 'instalar.ps1') { Copy-Item "$PSScriptRoot\$x" $destino -Recurse -Force }

        # El informe dice que le falta al equipo: lo leen los administradores y quien instala, no cualquier usuario.
        New-Item -ItemType Directory -Force "$destino\informe" | Out-Null
        icacls "$destino\informe" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$($yo.User.Value):(OI)(CI)RX" | Out-Null
        if ($LASTEXITCODE) { throw (Get-Texto 'No se pudo proteger la carpeta de informes.' 'The reports folder could not be protected.') }

        $comun = "-m prestrike --idioma $Idioma --salida `"$destino\informe`""
        $tarea = @{
            Action = New-ScheduledTaskAction -Execute "$destino\python\python.exe" -Argument "$comun --avisar" -WorkingDirectory $destino
            Trigger = New-ScheduledTaskTrigger -Daily -At $Hora
            Principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
            Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1)
        }
        Register-ScheduledTask -TaskName Prestrike -Description (Get-Texto 'Baja las vulnerabilidades nuevas, revisa este equipo y avisa si aparece algo por usarse en ataques.' 'Downloads the new vulnerabilities, checks this computer and warns if something is about to be used in attacks.') @tarea | Out-Null

        $rol = (Get-CimInstance Win32_ComputerSystem).DomainRole          # 4 y 5: controlador de dominio, arranca en «Todo el dominio»
        $l = (New-Object -ComObject WScript.Shell).CreateShortcut($acceso)
        $l.TargetPath = "$destino\python\pythonw.exe"          # sin consola: abre la ventana
        $l.Arguments = if ($rol -ge 4) { "-m prestrike --dominio --idioma $Idioma --salida `"$destino\informe-dominio`"" } else { $comun }
        $l.WorkingDirectory = $destino
        $l.IconLocation = "$destino\prestrike\prestrike.ico"
        $l.Save()
        $bytes = [IO.File]::ReadAllBytes($acceso); $bytes[0x15] = $bytes[0x15] -bor 0x20; [IO.File]::WriteAllBytes($acceso, $bytes)          # ejecutar como administrador

        New-Item $registro -Force | Out-Null
        $datos = @{ DisplayName = 'Prestrike'; DisplayIcon = "$destino\prestrike\prestrike.ico"; Publisher = 'FW-MechBoy'; InstallLocation = $destino; URLInfoAbout = 'https://github.com/FW-MechBoy/prestrike'
                    UninstallString = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$destino\instalar.ps1`" -Quitar -Idioma $Idioma" }
        foreach ($k in $datos.Keys) { Set-ItemProperty $registro $k $datos[$k] }
        foreach ($k in 'NoModify', 'NoRepair') { Set-ItemProperty $registro $k 1 -Type DWord }

        Start-ScheduledTask -TaskName Prestrike
        Write-Host (Get-Texto "Listo. Revisa este equipo todos los dias a las $Hora, y la primera revision ya empezo: tarda unos minutos." "Done. It checks this computer every day at $Hora, and the first check has already started: it takes a few minutes.")
        Write-Host (Get-Texto 'Para ver el informe, busca Prestrike en el menu Inicio.' 'To see the report, search for Prestrike in the Start menu.')
        if ($rol -ge 4) { Write-Host (Get-Texto 'Revisa todos los equipos del dominio.' 'It checks every computer in the domain.') }
    }
} catch {
    Write-Host "$(Get-Texto 'No se pudo' 'It failed'): $($_.Exception.Message)" -ForegroundColor Red
    if ($Pausa) { Read-Host (Get-Texto 'ENTER para cerrar' 'ENTER to close') | Out-Null }
    exit 1
}
if ($Pausa) { Read-Host (Get-Texto 'ENTER para cerrar' 'ENTER to close') | Out-Null }
exit 0
