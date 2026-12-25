# Desarrollo

## Estructura

| Archivo | Qué hace |
| --- | --- |
| `prestrike/__main__.py` | El comando |
| `recolectores/` | Lo que corre en cada servidor: `recolectar.ps1` y `recolectar.sh`. `recolectar_dominio.ps1` corre el primero en todos los equipos del dominio, `recolectar_wmi.ps1` lee los que no tienen WinRM, y `buscar_dns.ps1` trae del DNS los nombres sin cuenta |
| `instalar.cmd`, `instalar.ps1` | El instalador de Windows. Para cambiar de Python hay que actualizar la dirección y la huella SHA-256 |
| `instalar.sh` | El instalador de Linux: el comando `prestrike` y la revisión diaria, con systemd o cron |
| `prestrike/motor.py` | Baja las listas oficiales y compara las versiones |
| `prestrike/linux.py` | Lee los Linux por SSH con `recolectar.sh` |
| `prestrike/informe.py`, `informe.css` | La página del informe y el CSV |
| `prestrike/ventana.py` | La ventana de Windows: la sirve la propia máquina, con una clave al azar, y se abre en Edge o Chrome |
| `prestrike/curses_windows.py` | Lo justo de curses para `--consola` en Windows |
| `prestrike/consola.py` | El informe a pantalla completa en la terminal |
| `prestrike/textos.py` | Todo lo que se lee, en español e inglés |
| `ejemplo/` | Cuatro servidores ficticios |
| `tests/` | Pruebas, con listas inventadas y sin usar internet |
| `docs/fuentes/portada.html` | De donde sale la imagen de portada |
| `docs/fuentes/icono.svg` | De donde sale `prestrike/prestrike.ico` |

`listas/` e `informe/` se crean al usar el programa y no se suben.

## Pruebas

```
python -m unittest
pip install ruff==0.17.8
ruff check .
```

GitHub las corre en Windows y en Linux en cada cambio, junto con los recolectores de verdad. El de dominio se prueba por WinRM contra la misma máquina y contra una que no existe; la consulta a Active Directory necesita un dominio y no se prueba ahí. El de Linux entra por SSH a la misma máquina, con contraseña y con un Kerberos armado para la prueba.

## Reglas

1. Lo que no se puede comparar va a `sin_confirmar`. Nunca se da por sano un servidor por falta de datos.
2. Si una lista oficial no baja, no hay informe: uno armado a medias diría que está bien lo que no se miró.
3. Los recolectores solo leen, y no juntan usuarios, claves ni direcciones IP.
4. Solo se usa la biblioteca estándar de Python.
5. Todo texto nuevo va en los dos idiomas de `textos.py`. Una prueba falla si falta alguno.
