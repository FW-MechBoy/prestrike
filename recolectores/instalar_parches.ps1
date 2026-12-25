# Instala los parches de seguridad de Windows en un equipo, con el Windows Update de ese equipo. Es lo unico de Prestrike que cambia algo, y solo corre si se toca su boton.
# Hace falta ser administrador del equipo. NO reinicia. Windows no deja instalar a distancia, por eso deja una tarea que corre alla como SYSTEM y se borra sola al terminar.
# Si se corta la conexion, el equipo sigue; correrlo de nuevo retoma el seguimiento.
# Uso:  powershell -ExecutionPolicy Bypass -File .\instalar_parches.ps1 -Equipo SRV01 [-SoloBuscar]
param([Parameter(Mandatory)][string]$Equipo, [switch]$SoloBuscar)
$ErrorActionPreference = 'Stop'
$tarea = 'Prestrike - Parches'
$id = [guid]::NewGuid().ToString('N')

# Lo que corre en el equipo. Va a la vista en la tarea: sin comillas dobles ni comentarios, porque viaja en una sola linea.
# Categorias: actualizaciones de seguridad, criticas y acumulativas. Quedan afuera los cambios de version de Windows, los controladores y lo que pide aceptar una licencia.
$trabajo = @'
$ErrorActionPreference = 'Stop';
$k = 'HKLM:\SOFTWARE\Prestrike';
$e = @{ id = '__ID__'; paso = 'buscando'; n = 0; total = 0; actual = ''; bien = 0; reiniciar = $false; fallas = @() };
function Save-Paso { Set-ItemProperty $k Parches ($e | ConvertTo-Json -Compress) };
if (-not (Test-Path $k)) { New-Item $k | Out-Null };
try {
  Save-Paso;
  $s = New-Object -ComObject Microsoft.Update.Session;
  $van = '0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4', '28bc880e-0592-4cbf-8f95-c79b17911d5f';
  $lista = @($s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0 and Type=''Software''').Updates | Where-Object { $_.EulaAccepted -and -not $_.InstallationBehavior.CanRequestUserInput -and @($_.Categories | Where-Object { $van -contains $_.CategoryID }).Count });
  $e.total = $lista.Count;
  if (-not __SOLO__) {
    foreach ($u in $lista) {
      $e.n++; $e.actual = [string]$u.Title; $e.paso = 'bajando'; Save-Paso;
      try {
        $c = New-Object -ComObject Microsoft.Update.UpdateColl; [void]$c.Add($u);
        if (-not $u.IsDownloaded) { $d = $s.CreateUpdateDownloader(); $d.Updates = $c; [void]$d.Download() };
        $e.paso = 'instalando'; Save-Paso;
        $i = $s.CreateUpdateInstaller(); $i.Updates = $c; $r = $i.Install();
        if ($r.RebootRequired) { $e.reiniciar = $true };
        if ($r.ResultCode -eq 2) { $e.bien++ } else { $e.fallas += ('{0} (0x{1:X8})' -f $u.Title, $r.GetUpdateResult(0).HResult) };
      } catch { $e.fallas += ('{0} ({1})' -f $u.Title, $_.Exception.Message) };
    };
  };
  $e.paso = 'listo';
} catch { $e.paso = 'error'; $e.actual = $_.Exception.Message };
Save-Paso;
Unregister-ScheduledTask -TaskName '__TAREA__' -Confirm:$false;
'@
$trabajo = ($trabajo.Replace('__ID__', $id).Replace('__SOLO__', $(if ($SoloBuscar) { '$true' } else { '$false' })).Replace('__TAREA__', $tarea) -split '\r?\n' | ForEach-Object { $_.Trim() }) -join ' '

function Write-Paso($datos) { Write-Host "[p] $($datos | ConvertTo-Json -Compress)" }
function Connect-Equipo {
    if ($Equipo -eq '.' -or $Equipo.Split('.')[0] -eq $env:COMPUTERNAME) { return New-CimSession -OperationTimeoutSec 60 }
    try { New-CimSession -ComputerName $Equipo -OperationTimeoutSec 60 } catch { New-CimSession -ComputerName $Equipo -OperationTimeoutSec 60 -SessionOption (New-CimSessionOption -Protocol Dcom) }
}
function Get-Paso($sesion) {
    $r = Invoke-CimMethod -CimSession $sesion -Namespace root/default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = 'SOFTWARE\Prestrike'; sValueName = 'Parches' }
    if ($r.sValue) { $r.sValue | ConvertFrom-Json }
}
function Test-Corre($sesion) { [bool](Get-ScheduledTask -CimSession $sesion | Where-Object { $_.TaskName -eq $tarea -and $_.State -eq 'Running' }) }

try {
    $sesion = Connect-Equipo
    if (Test-Corre $sesion) { $id = '' }          # ya estaba instalando: se sigue esa
    else {
        $accion = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$trabajo`""
        $como = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $limites = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 6)
        Register-ScheduledTask -CimSession $sesion -TaskName $tarea -Description 'Instala los parches de seguridad pedidos desde Prestrike. Se borra sola.' -Action $accion -Principal $como -Settings $limites -Force | Out-Null
        Start-ScheduledTask -CimSession $sesion -TaskName $tarea
    }
} catch {
    Write-Paso @{ paso = if ($_.Exception.HResult -eq -2147024891 -or $_.Exception.NativeErrorCode -eq 'AccessDenied' -or $_.FullyQualifiedErrorId -match '0x80070005') { 'permiso' } else { 'error' }; actual = $_.Exception.Message }
    exit 1
}
$cortes = 0
while ($true) {
    Start-Sleep 4
    try {
        $corre = Test-Corre $sesion          # antes que el paso: si termina entre las dos consultas, el paso ya es el final
        $p = Get-Paso $sesion
        $cortes = 0
    } catch {          # un parche puede cortar la red o WMI un rato
        if (++$cortes -gt 60) { Write-Paso @{ paso = 'error'; actual = $_.Exception.Message }; exit 1 }
        try { $sesion = Connect-Equipo } catch { Start-Sleep 5 }
        continue
    }
    $mio = $p -and (-not $id -or $p.id -eq $id)
    if ($mio) { Write-Paso $p }
    if ($mio -and $p.paso -in 'listo', 'error') {
        foreach ($i in 1..10) {          # se borra sola, un momento despues de avisar
            if (-not (Get-ScheduledTask -CimSession $sesion -ErrorAction SilentlyContinue | Where-Object TaskName -eq $tarea)) { break }
            Start-Sleep 2
        }
        exit [int]($p.paso -eq 'error')
    }
    if (-not $corre -and ++$quieta -gt 5) { Write-Paso @{ paso = 'error'; actual = 'La tarea se corto antes de terminar.' }; exit 1 }
    if ($corre) { $quieta = 0 }
}
