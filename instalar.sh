#!/bin/sh
# Instala Prestrike en /opt/prestrike, agrega el comando «prestrike» (la version de consola) y lo deja revisando este equipo todos los dias.
# Uso:  sudo sh instalar.sh [--hora 09:00] [--idioma es|en]     Para sacarlo:  sudo sh instalar.sh --quitar
# In English:  sudo sh instalar.sh [--time 09:00] [--lang es|en]     To remove it:  sudo sh instalar.sh --remove
set -eu
umask 022
hora=09:00; quitar=; idioma=${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}
case "$idioma" in es*) idioma=es;; *) idioma=en;; esac
texto() { if [ "$idioma" = es ]; then echo "$1"; else echo "$2"; fi; }
fallar() { texto "$1" "$2" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --hora|--time) hora=${2:-}; shift;;
    --idioma|--lang) idioma=${2:-}; shift;;
    --quitar|--remove) quitar=si;;
    *) fallar "No conozco la opcion $1" "Unknown option $1";;
  esac
  [ $# -gt 0 ] && shift
done
case "$idioma" in es|en) ;; *) idioma=en; fallar "El idioma es es o en" "The language is es or en";; esac
echo "$hora" | grep -Eqx '([01][0-9]|2[0-3]):[0-5][0-9]' || fallar "La hora va asi: 09:00" "The time looks like this: 09:00"
[ "$(id -u)" = 0 ] || fallar "Hace falta sudo: sudo sh instalar.sh" "It needs sudo: sudo sh instalar.sh"

destino=/opt/prestrike; comando=/usr/local/bin/prestrike; unidad=/etc/systemd/system/prestrike; cron=/etc/cron.d/prestrike
aqui=$(cd "$(dirname "$0")" && pwd)

if [ -n "$quitar" ]; then
  [ -f "$unidad.timer" ] && systemctl disable --now prestrike.timer >/dev/null 2>&1 || true
  rm -rf "$destino" "$comando" "$unidad.timer" "$unidad.service" "$cron"
  [ -d /run/systemd/system ] && systemctl daemon-reload || true
  texto "Prestrike quedo desinstalado, con sus listas e informes." "Prestrike was removed, along with its lists and reports."
  exit 0
fi

[ -f "$aqui/prestrike/motor.py" ] || fallar "Falta el programa al lado del instalador." "The program is not next to the installer."
python=
for p in python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9; do
  if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then python=$(command -v "$p"); break; fi
done
[ -n "$python" ] || fallar "Hace falta Python 3.9 o mas nuevo. En Red Hat, Oracle, Rocky y Alma 8: dnf install python3.11" "It needs Python 3.9 or newer. On Red Hat, Oracle, Rocky and Alma 8: dnf install python3.11"

mkdir -p "$destino"
rm -rf "$destino/prestrike" "$destino/recolectores"
cp -R "$aqui/prestrike" "$aqui/recolectores" "$aqui/LICENSE" "$aqui/instalar.sh" "$destino/"
chown -R 0:0 "$destino"; chmod -R go-w "$destino"          # corre como root: que nadie mas lo pueda cambiar
mkdir -p "$destino/informe"; chmod 700 "$destino/informe"          # dice que le falta al equipo

# -I: que no cargue un prestrike.py que haya en la carpeta desde donde se lo llama.
cat > "$comando" <<FIN
#!/bin/sh
[ "\$(id -u)" = 0 ] || exec sudo "\$0" "\$@"
exec "$python" -I -c 'import sys; sys.path.insert(0, "$destino"); from prestrike.__main__ import main; sys.exit(main())' --consola --idioma $idioma --salida "$destino/informe" "\$@"
FIN
chmod 755 "$comando"

if [ -d /run/systemd/system ]; then
  cat > "$unidad.service" <<FIN
[Unit]
Description=Prestrike
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$comando --avisar
SuccessExitStatus=1
FIN
  cat > "$unidad.timer" <<FIN
[Unit]
Description=Prestrike

[Timer]
OnCalendar=*-*-* $hora:00
Persistent=true

[Install]
WantedBy=timers.target
FIN
  systemctl daemon-reload
  systemctl enable prestrike.timer >/dev/null 2>&1
  systemctl restart prestrike.timer
elif [ -d /etc/cron.d ]; then
  echo "${hora#*:} ${hora%:*} * * * root $comando --avisar >/dev/null 2>&1" > "$cron"
else
  hora=
fi
texto "Listo. Para revisar este equipo, escribi: prestrike" "Done. To check this computer, type: prestrike"
if [ -n "$hora" ]; then texto "Ademas revisa solo todos los dias a las $hora, y deja el aviso en el registro del sistema." "It also checks on its own every day at $hora, and leaves the warning in the system log."
else texto "No hay systemd ni cron: la revision diaria hay que programarla a mano." "There is no systemd or cron: the daily check has to be scheduled by hand."; fi
