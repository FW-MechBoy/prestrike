<p align="center"><a href="README.md"><img alt="Español" src="https://img.shields.io/badge/Espa%C3%B1ol-FFE600?style=for-the-badge"></a> <a href="README.en.md"><img alt="English" src="https://img.shields.io/badge/English-2B2B3D?style=for-the-badge"></a></p>

<p align="center"><img src="docs/capturas/portada.es.png" alt="Antes de que te pegue. Compara la versión instalada con la versión corregida."></p>

<h1 align="center">Prestrike</h1>

<p align="center">
  <a href="https://github.com/FW-MechBoy/prestrike/actions/workflows/pruebas.yml"><img alt="Pruebas" src="https://github.com/FW-MechBoy/prestrike/actions/workflows/pruebas.yml/badge.svg"></a>
  <a href="https://www.python.org/downloads/"><img alt="Python 3.9 o más nuevo" src="https://img.shields.io/badge/Python-3.9%2B-FF2E88"></a>
  <a href="#qué-revisa"><img alt="Windows y Linux" src="https://img.shields.io/badge/Windows%20y%20Linux-FF2E88"></a>
  <a href="LICENSE"><img alt="Licencia MIT" src="https://img.shields.io/badge/Licencia-MIT-FF2E88"></a>
</p>

Sale una vulnerabilidad nueva y la pregunta es siempre la misma: ¿a mis servidores les afecta? Este programa lo contesta comparando la versión instalada con la lista oficial del fabricante. El informe empieza por **lo que está por pegarte**: las vulnerabilidades de tus servidores que ya se usan en ataques o que tienen más chance de usarse en los próximos 30 días. Después, qué instalar en cada uno.

▶ Muestro cómo andan mis herramientas en mi [canal de YouTube](https://www.youtube.com/@mechboycloud) · Si te sirvió, dejá una ⭐ así lo encuentra más gente.

Es gratis, de código abierto y no pide cuentas ni claves. Los datos de tus servidores no salen de tu máquina: el programa baja las listas públicas enteras y compara ahí.

## Instalarlo en Windows

1. Bajá el [ZIP](https://github.com/FW-MechBoy/prestrike/archive/refs/heads/main.zip) y extraelo.
2. Doble clic en `instalar.cmd` y aceptá el permiso de administrador. Como lo bajaste de internet, Windows puede pedirte que confirmes.

No hace falta tener Python: el instalador baja el oficial de python.org, comprueba que sea el correcto y lo usa solo para esto. Sirve para Windows 10, 11 y Windows Server 2016 en adelante.

Queda revisando **todos los días a las 9**: baja las vulnerabilidades nuevas, compara y avisa solo si apareció algo nuevo por usarse en ataques, o si no pudo revisar. El aviso va al Visor de eventos (Aplicación, origen `Prestrike`: 1 es algo nuevo, 2 es que no pudo), así lo toma tu monitoreo; en Windows 10 y 11 también sale una ventana. La revisión diaria es siempre del equipo donde lo instalaste.

Para revisar cuando quieras, buscá **Prestrike** en el menú Inicio:

<img src="docs/capturas/ventana.es.png" alt="La ventana de Prestrike, con los botones para revisar y las cinco listas que usa">

Si el equipo está en un dominio, ahí elegís entre todo el dominio y solo ese equipo. Los Linux los encuentra solo, por las cuentas y el DNS del dominio: no pide usuario ni contraseña. Después de la primera vez, alcanza con abrir Prestrike para que revise todo. La ventana la atiende tu propia máquina: solo se conecta para bajar las listas y para leer los equipos que elegiste.

Otra hora: `instalar.cmd -Hora 07:30`. Para sacarlo: Aplicaciones instaladas, o `instalar.cmd -Quitar`. Si salís a internet por un proxy, definí la variable de sistema `HTTPS_PROXY`.

El idioma es el de Windows: español, o inglés en cualquier otro. Para elegirlo: `instalar.cmd -Idioma en`.

## Instalarlo en Linux

```
git clone https://github.com/FW-MechBoy/prestrike.git
sudo sh prestrike/instalar.sh
```

Después, para revisar el servidor, escribí `prestrike`. Muestra todo en la terminal, sin escritorio ni navegador:

<img src="docs/capturas/terminal.es.png" alt="El informe a pantalla completa en una terminal de Linux: lo que está por pegarte y la lista de servidores">

Con las flechas te movés, con ENTER entrás a un servidor y con `/` buscás una CVE, un equipo o un parche en la pantalla que estés mirando.

También queda revisando solo **todos los días a las 9**, y deja el aviso en el registro del sistema (`journalctl -t prestrike`). Usa el Python del sistema, 3.9 o más nuevo. Otra hora: `--hora 07:30`. Para sacarlo: `sudo sh /opt/prestrike/instalar.sh --quitar`.

## Probalo sin instalar

Solo necesitás [Python 3.9](https://www.python.org/downloads/) o más nuevo: Ubuntu 22.04, Rocky 9 y los que siguen ya lo traen. No hay bibliotecas que instalar.

```
git clone https://github.com/FW-MechBoy/prestrike.git
cd prestrike
python -m prestrike ejemplo
```

La carpeta `ejemplo` trae cuatro servidores ficticios. En Linux el comando suele ser `python3`. La primera vez baja las listas, que tarda alrededor de un minuto.

## El informe

<img src="docs/capturas/informe.es.png" alt="Informe con cuatro servidores ficticios: cuántos tienen parches pendientes, qué hacer primero y el detalle de cada uno">

En Windows se abre en la misma ventana; en Linux, en el navegador. Al imprimirlo o guardarlo en PDF sale en fondo blanco. El detalle completo queda en `detalle.csv`. Sale en el idioma del sistema; con `--idioma es` o `--idioma en` lo elegís.

De cada servidor muestra qué instalar y todas sus vulnerabilidades, una por una: gravedad, qué necesita quien ataca, probabilidad de que se use y el enlace a la nota oficial.

<img src="docs/capturas/detalle.es.png" alt="Detalle de un servidor ficticio: qué parche instalar y la lista de todas sus vulnerabilidades con su enlace oficial">

## Cómo se usa

**En el servidor que querés revisar**

```
python -m prestrike
```

En Windows abre la ventana. Cada vez te pregunta si querés bajar las últimas vulnerabilidades. En Linux, con `sudo`, lee todo lo que necesita.

**Todos los equipos del dominio, y otros Linux**

```
python -m prestrike --dominio
python -m prestrike --dominio "OU=Servidores,DC=empresa,DC=local"
python -m prestrike --dominio --linux 10.0.0.5,web-02 --usuario ana
```

Corrélo desde una PC de administración unida al dominio, con una cuenta que sea administradora de los equipos. Le pide a Active Directory los equipos de todo el bosque, busca en el DNS los que no tienen cuenta, lee cada uno y arma un solo informe. La revisión no instala ni cambia nada en los equipos, y en los Windows usa tu sesión.

Si querés, el informe también instala los parches: cada Windows atrasado tiene su botón, que pide confirmar. Usa el Windows Update de ese equipo (o su WSUS), instala solo los de seguridad, críticos y acumulativos, y nunca reinicia: avisa si hace falta. Corre como una tarea programada que se borra al terminar, así que un antivirus o SIEM puede avisar que se creó una tarea a distancia.

Los Windows se leen por WinRM y, si no lo tienen habilitado, por WMI. «Bajar el diagnóstico» dice con qué cuenta se entró y qué contestó cada equipo. No hace falta ninguna credencial: usa la sesión de Windows ya abierta, que también sirve en los Linux unidos al dominio si su SSH tiene `GSSAPIAuthentication yes` (Ubuntu y Debian lo traen apagado). En los demás compara solo el servicio SSH, porque Ubuntu y Debian muestran su versión a cualquiera, y el informe aclara que el resto no se vio. Para leerlos enteros, el informe tiene un botón: con la contraseña de tu cuenta de Windows, que se pide una vez y se comprueba antes contra el dominio, entra en todos los que están unidos a él. Para los que no, está el recolector de abajo o un usuario en «Opciones avanzadas». A los del DNS los reconoce por cómo se presenta su SSH: la contraseña no se les manda a switches, impresoras ni otros aparatos que se presentan distinto. Si pedís recordarla, queda cifrada por Windows para tu usuario; vacía, usa tus llaves SSH. Si dos equipos la rechazan antes de que alguno la acepte, deja de probarla para no bloquear la cuenta.

El que no se pudo leer figura como "Sin confirmar", con el motivo. Los Windows que no están unidos al dominio se revisan aparte, con el recolector de más abajo.

**En la terminal, sin escritorio**

Sin instalar, en un Linux sin escritorio se abre sola al terminar; con `--consola` la pedís siempre. En Windows también anda con `--consola`, útil en un servidor sin escritorio.

**Varios servidores sueltos, o los que no tienen Python**

1. Copiá el recolector al servidor y corrélo. Solo lee: no instala ni cambia nada, y no junta usuarios, claves ni direcciones IP.

   | Sistema | Comando |
   | --- | --- |
   | Windows, como administrador | `powershell -ExecutionPolicy Bypass -File .\recolectar.ps1` |
   | Linux | `sudo sh recolectar.sh` |

   Están en la carpeta [`recolectores`](recolectores).

2. Juntá en una carpeta los archivos `versiones-…` que dejan.
3. Armá el informe:

   ```
   python -m prestrike carpeta --titulo "Sucursal norte" --salida informes/norte
   ```

**Ver qué se corrigió:** repetí la revisión con la misma `--salida`. El informe dice cuántas se corrigieron, cuántas siguen y cuántas son nuevas.

**Sin el instalador, que avise solo:** programá `python3 -m prestrike --programado` una vez por día. No pregunta: baja las listas nuevas y revisa. Termina con 1 si hay algo urgente o de riesgo alto, así tu monitoreo o un correo pueden avisarte.

## De dónde salen las vulnerabilidades

Aparecen todos los días, así que las listas se bajan de nuevo en cada revisión, directo de quien las publica:

| Fuente | Qué aporta | Cada cuánto cambia |
| --- | --- | --- |
| [Microsoft](https://msrc.microsoft.com/update-guide) | Qué vulnerabilidades tiene cada versión de Windows y SQL Server, y qué parche las corrige | El segundo martes de cada mes, y en el momento si hay una urgencia |
| [Canonical](https://ubuntu.com/security/notices) | Lo mismo, para cada paquete de Ubuntu | Casi todos los días hábiles |
| [Debian](https://security-tracker.debian.org/tracker/) | Lo mismo, para cada paquete de Debian | Todos los días |
| [Arch](https://security.archlinux.org/) | Lo mismo, pero la lista no está completa | Cada tanto |
| Repositorios de Red Hat, Oracle, Rocky, Alma, Fedora, Amazon Linux y SUSE | Lo mismo, consultado por `dnf` o `zypper` en el servidor | Cuando el fabricante publica |
| [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Cuáles ya se usan en ataques | Apenas se confirma un ataque |
| [EPSS](https://www.first.org/epss/) | Qué probabilidad tiene cada una de usarse en los próximos 30 días | Todos los días |

Por eso una vulnerabilidad que ayer no era urgente puede serlo hoy sin que hayas tocado el servidor: alcanza con que alguien empiece a usarla.

## Qué revisa

| Sistema | Contra qué se compara |
| --- | --- |
| Windows y SQL Server | Número de compilación, contra los boletines de Microsoft de los últimos 12 meses |
| Ubuntu | Versión de cada paquete, contra los avisos de seguridad de Canonical |
| Debian 12 o más nuevo, y Proxmox | Versión de cada paquete, contra la lista de seguridad de Debian. En Proxmox, el núcleo y sus paquetes propios no figuran ahí y el informe lo avisa |
| Red Hat, Oracle Linux, Rocky y Alma, desde la versión 8; Fedora y Amazon Linux | Lo que contesta `dnf` en el propio servidor |
| SUSE y openSUSE | Lo que contesta `zypper` en el propio servidor |
| Arch | Versión de cada paquete, contra la lista de Arch. Lo que figura falta de verdad, pero puede haber más: nunca se da por "Al día" |
| CentOS | Se lee, pero sus repositorios no publican qué vulnerabilidades corrigen: queda "Sin confirmar" |
| Todos | [Catálogo de CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) de vulnerabilidades que ya se usan en ataques, y [EPSS](https://www.first.org/epss/) de FIRST, que estima la probabilidad de ataque a 30 días |

## Lo que no puede asegurar, lo dice

La probabilidad es una estimación estadística para todo el mundo, no una predicción sobre tu servidor: ayuda a elegir por dónde empezar.

Un servidor que no se puede comparar figura como "Sin confirmar", nunca como "Al día".

- **Fuera de soporte:** aunque tenga el último parche, puede haber vulnerabilidades que nadie va a corregir.
- **Parches en caliente de Windows:** el número de versión no alcanza, y quedan para revisar a mano.
- **Funciones de Windows que no están instaladas:** se cuentan aparte. Una vulnerabilidad de DNS no es urgente si el servidor no es DNS.
- **Núcleo de Linux:** cuentan las vulnerabilidades del que está corriendo. En Oracle Linux, las del otro núcleo instalado van aparte.
- **Ubuntu Pro:** lo que solo se corrige con la suscripción también se cuenta aparte.

No revisa las aplicaciones instaladas por separado, .NET, Office ni lo compilado a mano.

## Cuidado con los archivos

Los archivos `versiones-…` y los informes dicen qué le falta a cada servidor. No los publiques: por eso están en `.gitignore`.

## Desarrollo

La estructura, las pruebas y las reglas están en [docs/desarrollo.md](docs/desarrollo.md).

## Licencia

[MIT](LICENSE)
