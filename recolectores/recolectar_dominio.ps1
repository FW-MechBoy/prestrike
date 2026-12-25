# Lee la version de Windows, los roles y SQL Server de todos los equipos del dominio. SOLO LECTURA: en los equipos no instala, no cambia ni deja nada.
# Usa la sesion de quien lo corre: hace falta ser administrador de los equipos y que acepten WinRM o, si no, WMI. No pide ni guarda claves.
# Los que no son Windows los anota con [ssh]: a esos los lee prestrike/linux.py.
# El que no contesta tambien queda anotado: en el informe figura como sin confirmar, nunca como sano.
# Uso:  powershell -ExecutionPolicy Bypass -File .\recolectar_dominio.ps1 [-Destino carpeta] [-Ou "OU=Servidores,DC=empresa,DC=local"] [-Equipos PC1,PC2]
param([string]$Destino = "dominio-$(Get-Date -Format yyyyMMdd-HHmm)", [string]$Ou = '', [string[]]$Equipos = @())
$ErrorActionPreference = 'Stop'

$bajas = @()
$lista = @{}          # direccion -> nombre y sistema segun el dominio
if ($Equipos) {
    foreach ($e in $Equipos) { $lista[$e] = @{ nombre = $e; sistema = 'Windows' } }
} else {
    try {
        # Todos los dominios del bosque. Los que tienen la cuenta desactivada se nombran, para que no parezca que faltan, pero no se leen.
        $raices = @(if ($Ou) { [ADSI]"LDAP://$Ou" } else {
            try { [DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Domains | ForEach-Object { [ADSI]"LDAP://$($_.Name)" } } catch { [ADSI]'' }
        })
        $leidos = 0
        foreach ($raiz in $raices) {
            try {
                $b = New-Object DirectoryServices.DirectorySearcher($raiz, '(objectCategory=computer)')
                $b.PageSize = 500
                $cuentas = @($b.FindAll())
                $leidos++
            } catch { $falla = $_; continue }          # otro dominio del bosque que no contesta no frena a este
            foreach ($r in $cuentas) {
                $nombre = [string]$r.Properties['name'][0]
                if ([int]$r.Properties['useraccountcontrol'][0] -band 2) { $bajas += $nombre; continue }
                $direccion = if ($r.Properties['dnshostname'].Count) { [string]$r.Properties['dnshostname'][0] } else { $nombre }
                $lista[$direccion] = @{ nombre = $nombre; sistema = if ($r.Properties['operatingsystem'].Count) { [string]$r.Properties['operatingsystem'][0] } else { '' } }
            }
        }
        if (-not $leidos) { throw $falla }
    } catch {
        [Console]::Error.WriteLine("No se pudo leer el dominio. Esta PC tiene que estar unida a el, o la OU no existe. $($_.Exception.Message)")
        exit 3
    }
}
if (-not $lista.Count) { [Console]::Error.WriteLine('No hay equipos habilitados para leer.'); exit 3 }
New-Item -ItemType Directory -Force $Destino | Out-Null
$Destino = (Resolve-Path $Destino).ProviderPath

function Save-Equipo($nombre, $datos) {
    $archivo = Join-Path $Destino ("versiones-" + ($nombre -replace '[^\w.-]', '_') + ".json")
    [IO.File]::WriteAllText($archivo, ($datos | ConvertTo-Json -Depth 4))
}

# Con que cuenta se entro y que contesto cada equipo. Queda junto al informe, en esta maquina.
$diagnostico = New-Object Collections.Generic.List[string]
$yo = [Security.Principal.WindowsIdentity]::GetCurrent()
$diagnostico.Add("Cuenta: $($yo.Name) | administrador de esta maquina: $(([Security.Principal.WindowsPrincipal]$yo).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) | equipo: $env:COMPUTERNAME | dominio de la sesion: $env:USERDNSDOMAIN | controlador: $env:LOGONSERVER")
if (-not $Equipos) { $diagnostico.Add("Dominios leidos: $(($raices | ForEach-Object { $_.Path }) -join ', ') | respondieron: $leidos | cuentas desactivadas: $($bajas -join ', ')") }

Write-Host "[=] $($lista.Count + $bajas.Count)"
foreach ($nombre in $bajas) { Write-Host "[--] $nombre|baja" }
foreach ($direccion in @($lista.Keys)) {
    $e = $lista[$direccion]
    if (-not $e.sistema -or $e.sistema -like 'Windows*') { continue }
    Write-Host ("[ssh] {0}|{1}|{2}" -f $e.nombre, $direccion, $e.sistema)
    $lista.Remove($direccion)
}
function Save-Diagnostico { [IO.File]::WriteAllLines((Join-Path $Destino 'diagnostico.txt'), $diagnostico) }
if (-not $lista.Count) { Save-Diagnostico; exit 0 }

$listos = @{}
$total = $lista.Count
$opciones = New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 600000 -CancelTimeout 5000
$guion = Join-Path $PSScriptRoot 'recolectar.ps1'
Invoke-Command -ComputerName @($lista.Keys) -FilePath $guion -ArgumentList $true -SessionOption $opciones -ThrottleLimit 32 -ErrorAction SilentlyContinue -ErrorVariable fallas | ForEach-Object {
    $direccion = $_.PSComputerName
    try { $d = [string]$_ | ConvertFrom-Json } catch { return }
    if ($d.compilacion -notmatch '^\d+\.\d+$' -or $listos[$direccion]) { return }
    $listos[$direccion] = $true
    $d.equipo = $lista[$direccion].nombre          # el nombre lo dice el dominio, no el equipo
    $d.sistema = [string]$d.sistema
    $d | Add-Member direccion $direccion -Force
    Save-Equipo $d.equipo $d
    Write-Host ("[{0}/{1}] {2}" -f $listos.Count, $total, $d.equipo)
}
$sinPermiso = @($fallas | Where-Object { $_.FullyQualifiedErrorId -match 'AccessDenied|LogonFailure' } | ForEach-Object { [string]$_.TargetObject; $_.OriginInfo.PSComputerName })

# Los que no contestaron por WinRM, de a varios por WMI.
$grupo = [RunspaceFactory]::CreateRunspacePool(1, 16)
$grupo.Open()
$otro = Get-Content (Join-Path $PSScriptRoot 'recolectar_wmi.ps1') -Raw
$pedidos = @(foreach ($direccion in $lista.Keys | Where-Object { -not $listos[$_] } | Sort-Object) {
    $ps = [PowerShell]::Create().AddScript($otro).AddArgument([string[]]@($direccion, $lista[$direccion].nombre))
    $ps.RunspacePool = $grupo
    @{ direccion = $direccion; ps = $ps; espera = $ps.BeginInvoke() }
})
foreach ($x in $listos.Keys) { $diagnostico.Add("$($lista[$x].nombre) | $x | $($lista[$x].sistema) | leido por WinRM") }
foreach ($p in $pedidos) {
    $e = $lista[$p.direccion]
    $winrm = @($fallas | Where-Object { [string]$_.TargetObject -eq $p.direccion -or $_.OriginInfo.PSComputerName -eq $p.direccion } | ForEach-Object { "$($_.FullyQualifiedErrorId): $("$($_.Exception.Message)" -replace '\s+', ' ')" })[0]
    $r = if ($p.espera.AsyncWaitHandle.WaitOne(120000)) { try { @($p.ps.EndInvoke($p.espera))[-1] } catch { @{ motivo = 'cerrado'; detalle = $_.Exception.Message } } }
    if (-not $r) { $r = @{ motivo = 'cerrado' } }
    $resultado = if ($r.datos) { 'leido por WMI' } else { "$($r.motivo) $($r.detalle)" -replace '\s+', ' ' }
    $diagnostico.Add("$($e.nombre) | $($p.direccion) | $($e.sistema) | WMI: $resultado | WinRM: $winrm")
    if ($r.datos.compilacion -match '^\d+\.\d+$') {
        $listos[$p.direccion] = $true
        $r.datos.equipo = $e.nombre
        $r.datos.direccion = $p.direccion
        Save-Equipo $e.nombre $r.datos
        Write-Host ("[{0}/{1}] {2}" -f $listos.Count, $total, $e.nombre)
        continue
    }
    $motivo = if ($sinPermiso -contains $p.direccion) { 'permiso' } elseif ($r.motivo) { $r.motivo } else { 'cerrado' }
    if (-not $e.sistema -and $motivo -ne 'permiso') { Write-Host ("[ssh] {0}|{1}|" -f $e.nombre, $p.direccion); continue }          # el dominio no dice que es: puede ser un Linux
    $detalle = if ($motivo -eq 'cerrado') { ("$($r.detalle)" -split '[\r\n]')[0] } else { '' }
    Save-Equipo $e.nombre @{ formato = 1; familia = 'windows'; sin_respuesta = $true; motivo = $motivo; detalle = $detalle; equipo = $e.nombre; sistema = $e.sistema; fecha = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss') }
    Write-Host ("[--] {0}|{1}" -f $e.nombre, $motivo)
}
Save-Diagnostico
Write-Host ("{0} de {1} equipos leidos. Archivos en {2}" -f $listos.Count, $total, $Destino)
exit 0
