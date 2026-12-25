#!/bin/sh
# Lee la version de Linux y de los paquetes instalados. SOLO LECTURA: no instala ni cambia nada.
# Deja un archivo .txt en la carpeta actual. No junta usuarios, claves, IP ni archivos.
# En la familia Red Hat, Fedora, Amazon Linux y SUSE consulta los repositorios que el servidor ya tiene configurados.
# Uso:  sudo sh recolectar.sh     Con «-» lo muestra en pantalla y no deja archivo.
export LC_ALL=C
[ -r /etc/os-release ] || { echo "No encuentro /etc/os-release" >&2; exit 1; }
. /etc/os-release
equipo=$(uname -n)
juntar() {
  echo "formato=1"; echo "familia=linux"; echo "equipo=$equipo"; echo "fecha=$(date +%Y-%m-%dT%H:%M:%S)"
  echo "sistema=$PRETTY_NAME"; echo "id=$ID"; echo "version=$VERSION_ID"; echo "codigo=${VERSION_CODENAME:-}"; echo "nucleo=$(uname -r)"
  echo "soporte=${SUPPORT_END:-}"
  if command -v dpkg-query >/dev/null 2>&1; then
    if [ "$ID" = debian ]; then
      # Debian publica sus avisos por paquete de origen. Del nucleo cuenta el que esta en uso; los viejos que quedaron instalados, no.
      [ -e /var/run/reboot-required ] && echo "falta_reiniciar=si"
      echo "por_origen=si"
      echo "proxmox=$(dpkg-query -W -f '${Version}' pve-manager 2>/dev/null || dpkg-query -W -f '${Version}' proxmox-backup-server 2>/dev/null)"
      echo "[paquetes]"
      dpkg-query -W -f '${db:Status-Abbrev}|${source:Package}|${source:Version}\n' | grep '^ii' | grep -Ev '\|linux(-signed-[^|]*)?\|' | sort -u
      dpkg-query -W -f '${db:Status-Abbrev}|linux|${Version}\n' "linux-image-$(uname -r)" 2>/dev/null | grep '^ii'
    else
      [ -e /var/run/reboot-required ] && echo "falta_reiniciar=si" || echo "falta_reiniciar=no"
      echo "[paquetes]"
      dpkg-query -W -f '${db:Status-Abbrev}|${Package}|${Version}\n' | grep '^ii'
    fi
  elif command -v zypper >/dev/null 2>&1; then
    salida=$(zypper -q --non-interactive list-patches --cve 2>/dev/null); estado=$?
    zypper -q needs-rebooting >/dev/null 2>&1; case $? in 0) echo "falta_reiniciar=no";; 102) echo "falta_reiniciar=si";; *) echo "falta_reiniciar=";; esac
    echo "consulta=$estado"
    echo "vencidos=$(echo "$salida" | sed -n 's/.*metadata expired since \([0-9-]*\).*/\1/p' | sort | tail -1)"
    echo "$salida" | grep -q 'CVE-' || [ "$(zypper -q --non-interactive patches 2>/dev/null | wc -l)" -gt 5 ] || echo "publica_avisos=no"
    echo "[avisos]"
    echo "$salida" | awk -F ' *[|] *' '$2 ~ /^CVE-/ && $7 == "needed" { print $2, $5 "/Sec.", $3, $NF }'
  elif command -v rpm >/dev/null 2>&1; then
    g=$(command -v dnf || command -v yum)
    # Amazon Linux 2023 queda fijo en la version con la que se instalo: sin esto no ve los avisos nuevos.
    todo=; [ "$ID$VERSION_ID" = amzn2023 ] && todo=--releasever=latest
    if [ "$ID" = fedora ]; then
      # Fedora nombra las CVE en el texto de cada aviso. El que no nombra ninguna queda con SIN-CVE.
      salida=$($g -q advisory info --security 2>/dev/null); estado=$?
      salida=$(echo "$salida" | awk '
        function cerrar() { if (t) { if (!n) print "SIN-CVE", g "/Sec.", t; for (c in v) print c, g "/Sec.", t }; t = ""; n = 0; split("", v) }
        /^Name +:/ { cerrar() } /^Title +:/ { t = $3 } /^Severity +:/ { g = $3 }
        { while (match($0, /CVE-[0-9]+-[0-9]+/)) { v[substr($0, RSTART, RLENGTH)]; n++; $0 = substr($0, RSTART + RLENGTH) } } END { cerrar() }')
    else
      # Un solo repositorio caido corta toda la consulta: se saltea, y queda anotado cual no se pudo ver.
      saltear='--setopt=*.skip_if_unavailable=1'
      dijo=$(LC_ALL=C $g $todo $saltear updateinfo list cves 2>&1); estado=$?
      salida=$(echo "$dijo" | grep '^CVE')
      echo "repos_caidos=$(echo "$dijo" | sed -n 's/^Ignoring repositories: //p' | tail -1)"
      [ "$estado" = 0 ] || echo "detalle=$(echo "$dijo" | grep -v '^CVE' | tail -1 | cut -c1-200)"
    fi
    # Sin nada pendiente hay que distinguir al que esta al dia de los repositorios que no publican avisos, como los de CentOS.
    [ -z "$salida" ] && [ "$estado" = 0 ] && [ -z "$($g -q $todo $saltear updateinfo list --all 2>/dev/null | head -1)" ] && echo "publica_avisos=no"
    # Compara el nucleo en uso con el ultimo instalado de ese mismo paquete. Si no se puede saber, queda vacio.
    n=$(rpm -qf --qf '%{NAME}' "/lib/modules/$(uname -r)/vmlinuz" 2>/dev/null) || n=$(rpm -qf --qf '%{NAME}' "/boot/vmlinuz-$(uname -r)" 2>/dev/null) || n=
    ultimo=; [ -n "$n" ] && ultimo=$(rpm -q --last "$n" | head -1)
    case "$ultimo" in "") echo "falta_reiniciar=";; *"$(uname -r)"*) echo "falta_reiniciar=no";; *) echo "falta_reiniciar=si";; esac
    echo "consulta=$estado"
    echo "[avisos]"
    echo "$salida" | grep 'CVE'
  elif command -v pacman >/dev/null 2>&1; then
    # Si ya no estan los modulos del nucleo en uso, se actualizo y falta reiniciar.
    if [ -z "$(ls /usr/lib/modules 2>/dev/null)" ]; then echo "falta_reiniciar="; elif [ -d "/usr/lib/modules/$(uname -r)" ]; then echo "falta_reiniciar=no"; else echo "falta_reiniciar=si"; fi
    echo "[paquetes]"
    pacman -Q 2>/dev/null | sed 's/^/ii |/; s/ \([^ ]*\)$/|\1/'
  fi
  echo "[fin]"
}
if [ "$1" = - ]; then
  juntar </dev/null
else
  archivo="versiones-$equipo.txt"
  juntar > "$archivo"
  echo "Listo: $archivo"
fi
