# Lee un Windows por WMI (DCOM), para los que no tienen WinRM: en Windows 10 y 11 viene apagado. SOLO LECTURA. Lo usa recolectar_dominio.ps1.
# Devuelve los mismos datos que recolectar.ps1, o por que no se pudo.
param([Parameter(Mandatory)][string[]]$Nombres)          # el completo y el corto: uno de los dos puede estar mal en el dominio o en el DNS
$ErrorActionPreference = 'Stop'
function Test-Puerto($puerto) {
    $c = New-Object Net.Sockets.TcpClient
    try { $c.ConnectAsync($Direccion, $puerto).Wait(3000) -and $c.Connected } catch { $false } finally { $c.Close() }
}
$Direccion = $Nombres | Where-Object { try { [Net.Dns]::GetHostAddresses($_) } catch { $false } } | Select-Object -First 1
if (-not $Direccion) { return @{ motivo = 'nombre' } }
if (-not (Test-Puerto 135)) {
    return @{ motivo = if ((Test-Puerto 445) -or (Test-Puerto 5985) -or (Test-Puerto 3389)) { 'cerrado' } else { 'red' } }
}
try {
    $sesion = New-CimSession -ComputerName $Direccion -SessionOption (New-CimSessionOption -Protocol Dcom) -OperationTimeoutSec 20
    try {
        $reg = @{ CimSession = $sesion; Namespace = 'root/default'; ClassName = 'StdRegProv' }
        $raiz = [uint32]2147483650          # HKEY_LOCAL_MACHINE
        function Get-Valor($metodo, $clave, $valor) { Invoke-CimMethod @reg -MethodName $metodo -Arguments @{ hDefKey = $raiz; sSubKeyName = $clave; sValueName = $valor } }
        function Test-Clave($clave) { (Invoke-CimMethod @reg -MethodName EnumKey -Arguments @{ hDefKey = $raiz; sSubKeyName = $clave }).ReturnValue -eq 0 }
        $so = Get-CimInstance -CimSession $sesion Win32_OperatingSystem
        $ubr = (Get-Valor GetDWORDValue 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR').uValue
        if ($null -eq $ubr) {          # Windows 2012: sale del nucleo
            $nucleo = (Join-Path $so.SystemDirectory 'ntoskrnl.exe') -replace '\\', '\\'
            $ubr = ((Get-CimInstance -CimSession $sesion -Query "SELECT Version FROM CIM_DataFile WHERE Name='$nucleo'").Version -split '\.')[3]
        }

        # Los roles, por su servicio. Enrutamiento viene siempre, deshabilitado hasta que se configura.
        $servicios = @{ W3SVC = 'Web-Server'; DNS = 'DNS'; DHCPServer = 'DHCP'; vmms = 'Hyper-V'; CertSvc = 'AD-Certificate'; adfssrv = 'ADFS-Federation'; TSGateway = 'RDS-Gateway'
                        TermServLicensing = 'RDS-Licensing'; RemoteAccess = 'RemoteAccess'; WsusService = 'UpdateServices'; WDSServer = 'WDS' }
        $filtro = ($servicios.Keys | ForEach-Object { "Name='$_'" }) -join ' OR '
        $roles = @(Get-CimInstance -CimSession $sesion Win32_Service -Filter $filtro | Where-Object { $_.Name -ne 'RemoteAccess' -or $_.StartMode -ne 'Disabled' } | ForEach-Object { $servicios[$_.Name] })

        $sql = @()
        $clave = 'SOFTWARE\Microsoft\Microsoft SQL Server'
        foreach ($i in (Invoke-CimMethod @reg -MethodName EnumValues -Arguments @{ hDefKey = $raiz; sSubKeyName = "$clave\Instance Names\SQL" }).sNames | Where-Object { $_ }) {
            $id = (Get-Valor GetStringValue "$clave\Instance Names\SQL" $i).sValue
            $sql += @{ instancia = $i; version = [string](Get-Valor GetStringValue "$clave\$id\Setup" 'PatchLevel').sValue; edicion = [string](Get-Valor GetStringValue "$clave\$id\Setup" 'Edition').sValue }
        }
        $reinicio = (Test-Clave 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                    (Test-Clave 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        @{ datos = @{ formato = 1; familia = 'windows'; equipo = $Direccion; fecha = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss'); sistema = [string]$so.Caption
                      compilacion = "$($so.BuildNumber).$ubr"; roles = $roles; sql = $sql; falta_reiniciar = $reinicio } }
    } finally { Remove-CimSession $sesion }
} catch {
    # 5: acceso denegado
    @{ motivo = if ($_.Exception.HResult -eq -2147024891 -or $_.Exception.NativeErrorCode -eq 'AccessDenied') { 'permiso' } else { 'cerrado' }; detalle = $_.Exception.Message }
}
