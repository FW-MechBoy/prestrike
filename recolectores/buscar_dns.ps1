# Lista los nombres que tiene el DNS del dominio y que no son de un equipo con cuenta en el: ahi suelen estar los Linux. SOLO LECTURA.
# Lee Active Directory, asi que sirve desde cualquier equipo del dominio. No se conecta con los que encuentra.
$ErrorActionPreference = 'Stop'
try {
    $raiz = [ADSI]'LDAP://RootDSE'
    $dominio = [string]$raiz.defaultNamingContext
    $cuentas = @{}
    $dominios = try { [DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Domains | ForEach-Object { $_.Name } } catch { $dominio }
    foreach ($x in $dominios) {
        try {
            $b = New-Object DirectoryServices.DirectorySearcher([ADSI]"LDAP://$x", '(objectCategory=computer)', [string[]]@('name'))
            $b.PageSize = 500
            foreach ($r in $b.FindAll()) { $cuentas[[string]$r.Properties['name'][0]] = $true }
        } catch { continue }          # otro dominio del bosque que no contesta
    }

    $vistos = @{}
    $propias = @{}          # direcciones de los equipos con cuenta: otro nombre para ellos no es otro equipo
    foreach ($lugar in "CN=MicrosoftDNS,DC=DomainDnsZones,$dominio", "CN=MicrosoftDNS,DC=ForestDnsZones,$($raiz.rootDomainNamingContext)", "CN=MicrosoftDNS,CN=System,$dominio") {
        try {
            $b = New-Object DirectoryServices.DirectorySearcher([ADSI]"LDAP://$lugar", '(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))', [string[]]@('name', 'distinguishedName', 'dnsRecord'))
            $b.PageSize = 500
            $nodos = @($b.FindAll())
        } catch { continue }          # no todos los dominios guardan zonas en los tres lugares
        foreach ($r in $nodos) {
            $nombre = [string]$r.Properties['name'][0]
            if ([string]$r.Properties['distinguishedname'][0] -notmatch '^DC=[^,]+,DC=([^,]+),CN=MicrosoftDNS,') { continue }
            $zona = $Matches[1]
            if ($zona -match '\.arpa$|^_msdcs\.|^RootDNSServers$|^\.\.' -or $nombre -notmatch '^[A-Za-z0-9][\w-]*$' -or $nombre -in 'DomainDnsZones', 'ForestDnsZones') { continue }
            foreach ($d in $r.Properties['dnsrecord']) {
                if ([BitConverter]::ToUInt16($d, 2) -ne 1) { continue }          # 1: registro A, una direccion IPv4
                $ip = $d[24..27] -join '.'
                if ($cuentas[$nombre]) { $propias[$ip] = $true } elseif (-not $vistos[$ip]) { $vistos[$ip] = "$nombre.$zona" }
            }
        }
    }
} catch {
    [Console]::Error.WriteLine("No se pudo leer el DNS del dominio. $($_.Exception.Message)")
    exit 3
}
foreach ($ip in $vistos.Keys | Where-Object { -not $propias[$_] } | Sort-Object) { Write-Output "[dns] $($vistos[$ip])|$ip" }
exit 0
