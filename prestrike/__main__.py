"""Confirma qué vulnerabilidades tiene de verdad un servidor, por su versión instalada.

    python -m prestrike                  revisa esta máquina
    python -m prestrike carpeta          revisa los archivos que dejaron los recolectores en otros servidores
    python -m prestrike --dominio           revisa todos los equipos del dominio
    python -m prestrike --linux 10.0.0.5,web-02 --usuario ana     suma servidores Linux, por SSH
    python -m prestrike --consola           lo muestra a pantalla completa en la terminal
    python -m prestrike carpeta --titulo "Sucursal norte" --salida informes/norte --idioma en

Termina con 1 si hay algo urgente o de riesgo alto, con 2 si no se pudo revisar y con 0 en el resto. Con --programado sirve para que corra solo y avise.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import webbrowser
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from . import linux, motor
from .informe import COLOR, Informe, estado
from .textos import LOGO, tramos

AQUI = Path(__file__).resolve().parent.parent


ANSI = {"rojo": 198, "ambar": 226, "gris": 245, "verde": 119, "celeste": 51, "fondo": 238}          # los mismos tonos que consola.py


def color(texto: str, nombre: str) -> str:
    """Solo en una consola: en un archivo o un correo los códigos molestarían."""
    return f"\033[38;5;{ANSI[nombre]}m{texto}\033[0m" if sys.stdout.isatty() else texto


FUENTES = {"MICROSOFT": motor.MESES + 1, "UBUNTU": 1, "DEBIAN": 1, "ARCH": 1, "CISA": 1, "FIRST": 1}


class Avance:
    """Una barra por fuente, que se completa a medida que bajan. Solo en una consola."""
    def __init__(self) -> None:
        self.listas, self.candado, self.dibujada = dict.fromkeys(FUENTES, 0), threading.Lock(), False

    def __call__(self, fuente: str = "") -> None:
        if not sys.stdout.isatty():
            return
        with self.candado:
            if fuente:
                self.listas[fuente] += 1
            texto = f"\033[{len(FUENTES)}A" if self.dibujada else ""
            for f, total in FUENTES.items():
                n = self.listas[f]
                lleno = 26 * n // total
                texto += f"\033[2K  {f:<11}{color('▄' * lleno, 'verde' if n == total else 'rojo')}{color('▄' * (26 - lleno), 'fondo')}  {color('OK' if n == total else f'{n}/{total}' if total > 1 else '...', 'verde' if n == total else 'ambar')}\n"
            self.dibujada = True
            print(texto, end="", flush=True)


def recolectar(carpeta: Path) -> None:
    """Corre en esta máquina el mismo recolector que se usa en las otras."""
    guion = AQUI / "recolectores" / ("recolectar.ps1" if os.name == "nt" else "recolectar.sh")
    orden = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(guion)] if os.name == "nt" else ["sh", str(guion)]
    subprocess.run(orden, cwd=carpeta, check=True, stdout=subprocess.DEVNULL, creationflags=motor.SIN_CONSOLA)


def leido(equipo: str, motivo: str, _: int) -> None:
    print("  " + color(f"{'-' if motivo else '+'} {equipo}", "gris" if motivo else "verde"), flush=True)


def recolectar_dominio(carpeta: Path, ou: str, leyo: Callable[[str, str, int], None], sumados: int) -> tuple[list[tuple[str, str, str]], int]:
    """Los Windows del dominio, por WinRM y con la sesión de quien lo corre. Devuelve los que no son Windows y cuántos son en total. Los errores los explica el recolector."""
    orden = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(AQUI / "recolectores" / "recolectar_dominio.ps1"), "-Destino", str(carpeta)]
    otras, ajenos, total = [], [], 0
    with subprocess.Popen([*orden, "-Ou", ou] if ou else orden, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="oem", errors="replace", creationflags=motor.SIN_CONSOLA) as p:
        for linea in p.stdout:
            if m := re.match(r"\[=\] (\d+)$", linea.rstrip()):
                total = int(m[1]) + sumados
            elif m := re.match(r"\[ssh\] (.+)\|(.+)\|(.*)$", linea.rstrip()):
                ajenos.append((m[1], m[2], m[3]))
            elif m := re.match(r"\[(--|\d+/\d+)\] ([^|]+)(?:\|(\w+))?$", linea.rstrip()):
                leyo(m[2], m[3] or "", total)
            else:
                otras.append(linea.strip())
    if p.returncode:
        raise OSError(" ".join(otras))
    return [x for x in ajenos if re.fullmatch(linux.DIRECCION, x[0]) and re.fullmatch(linux.DIRECCION, x[1])], total


def instalar_parches(direccion: str) -> Iterator[dict[str, Any]]:
    """Los de seguridad, en un Windows. Va diciendo por dónde anda; el último paso es «listo», «permiso» o «error»."""
    orden = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(AQUI / "recolectores" / "instalar_parches.ps1"), "-Equipo", direccion]
    otras = []
    with subprocess.Popen(orden, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="oem", errors="replace", creationflags=motor.SIN_CONSOLA) as p:
        for linea in p.stdout:
            if linea.startswith("[p] "):
                yield json.loads(linea[4:])
            else:
                otras.append(linea.strip())
    if p.returncode and otras:
        yield {"paso": "error", "actual": " ".join(otras)}


def buscar_en_dns() -> list[tuple[str, str]]:
    """Nombre e IP de lo que está en el DNS del dominio y no tiene cuenta en él."""
    orden = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(AQUI / "recolectores" / "buscar_dns.ps1")]
    r = subprocess.run(orden, capture_output=True, encoding="oem", errors="replace", timeout=120, check=False, creationflags=motor.SIN_CONSOLA)
    if r.returncode:
        raise OSError(r.stderr.strip())
    return [(m[1], m[2]) for m in re.finditer(rf"(?m)^\[dns\] ({linux.DIRECCION})\|([\d.]+)\s*$", r.stdout)]


def revisar(informe: Informe, a: argparse.Namespace, listas: dict[str, Any], dominio: str | None, salida: Path, acceso: linux.Acceso, leyo: Callable[[str, str, int], None] = leido) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        ajenos: list[tuple[str, str, str]] = []
        total = 1 + len(acceso.equipos)
        en_dns, hallados, sueltos, mudos = [], [], [], []
        if dominio == "":          # con una OU se pidió solo esa parte
            try:
                en_dns = buscar_en_dns()
                hallados, sueltos = linux.reconocer(en_dns)
                vistos = {e[1] for e in hallados} | set(sueltos)
                mudos = [f"{n} | {ip} | solo en el DNS | no contesto, o no es Linux ni Windows" for n, ip in en_dns if n not in vistos]
            except (OSError, subprocess.SubprocessError) as e:          # sin DNS se revisa igual lo que tiene cuenta, y se dice
                leyo("DNS", "red", 0)
                mudos = [f"DNS del dominio: {e}"]
        if dominio is not None:
            ajenos, total = recolectar_dominio(Path(tmp), dominio, leyo, len(acceso.equipos) + len(hallados) + len(sueltos))
            ajenos, repetidos = linux.completar(ajenos, en_dns)
            total -= sum(e[1] in repetidos for e in hallados) + len(repetidos & set(sueltos))
            hallados, sueltos = [e for e in hallados if e[1] not in repetidos], [e for e in sueltos if e not in repetidos]
            for equipo in sueltos:
                linux.no_leido(Path(tmp), equipo, "Windows", "fuera")
                leyo(equipo, "fuera", total)
            ajenos += hallados
            if mudos:
                with (Path(tmp) / "diagnostico.txt").open("a", encoding="utf-8") as f:
                    f.write("\n".join(mudos) + "\n")
        elif not a.carpeta:
            recolectar(Path(tmp))
            if acceso.equipos:
                leyo(platform.node(), "", total)
        conocidos = {x.lower() for e in ajenos for x in e[:2] if x}
        nuevos = [("", e, "Linux") for e in acceso.equipos if e.lower() not in conocidos]
        linux.leer(ajenos + nuevos, acceso, Path(tmp), lambda equipo, motivo: leyo(equipo, motivo, total - len(acceso.equipos) + len(nuevos)))
        r = informe.armar(a.titulo, a.carpeta or Path(tmp), listas, salida)
        if (diagnostico := Path(tmp) / "diagnostico.txt").exists():
            shutil.copyfile(diagnostico, salida / "diagnostico.txt")
        return r


def codigo(equipos: list[dict[str, Any]]) -> int:
    return int(any(estado(r) in ("urgente", "alto") for r in equipos))


def en_ventana(informe: Informe, a: argparse.Namespace) -> int:
    """La interfaz de Windows. Con el equipo en un dominio, ahí se elige qué revisar; cada alcance guarda su propio informe."""
    from .ventana import Ventana
    carpeta, inicial = AQUI / "listas", "equipo" if a.dominio is None else "dominio"

    def fecha() -> str:
        f = motor.fecha_listas(carpeta)
        return f.strftime(informe.t["fecha"] + " %H:%M") if f else ""

    def trabajo(bajar: bool, alcance: str, acceso: linux.Acceso, ventana: Ventana) -> tuple[Path, int]:
        listas = motor.bajar_listas(carpeta, 0 if bajar else float("inf"), ventana.bajo)
        ventana.fase = "leyendo"
        salida = a.salida if alcance == inicial else a.salida.with_name(f"{a.salida.name}-{alcance}")
        equipos, _ = revisar(informe, a, listas, (a.dominio or "") if alcance == "dominio" else None, salida, acceso, ventana.leyo)
        ventana.parchables = {r["equipo"]: r["direccion"] for r in equipos if any(i.get("donde") == "Windows" for i in r["instalar"])}
        return salida / "informe.html", codigo(equipos)

    return Ventana(informe.t, a.idioma, inicial, not a.carpeta and bool(a.dominio is not None or os.environ.get("USERDNSDOMAIN")), FUENTES, fecha, trabajo, instalar_parches).abrir()


def mostrar(ruta: Path, consola: bool, informe: Informe, equipos: list[dict[str, Any]], antes: dict[str, dict[str, Any]], titulo: str) -> None:
    """En el navegador o, si se pide o es un Linux sin escritorio, a pantalla completa en la terminal."""
    sin_escritorio = sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    if not consola and not sin_escritorio:
        webbrowser.open(ruta.as_uri())
    elif sys.stdin.isatty() and sys.stdout.isatty():
        try:
            from .consola import ver
            ver(informe, equipos, antes, titulo)
        except ImportError:
            print(informe.t["sin_curses"])


def avisar(texto: str, codigo: int) -> bool:
    """Deja el aviso donde lo ve el monitoreo: el Visor de eventos o el registro de Linux. En un Windows de escritorio, además, una ventana. Dice si pudo."""
    print(texto)
    if os.name != "nt":
        return not subprocess.run(["logger", "-t", "prestrike", "-p", "user.err" if codigo == 2 else "user.warning", texto], check=False).returncode
    r = subprocess.run(["eventcreate", "/L", "APPLICATION", "/SO", "Prestrike", "/T", "ERROR" if codigo == 2 else "WARNING", "/ID", str(codigo), "/D", texto], check=False, stdout=subprocess.DEVNULL)
    if codigo == 1 and sys.getwindowsversion().product_type == 1 and shutil.which("msg"):          # en un servidor lo verían todos los conectados
        subprocess.run(["msg", "*", "/TIME:36000", texto], check=False)
    return not r.returncode


def pedir_listas(t: dict[str, str], programado: bool) -> dict[str, Any]:
    """Con una persona adelante, pregunta siempre. Programado, baja solo lo que tenga más de 6 horas."""
    carpeta, horas = AQUI / "listas", 6.0
    avance = Avance()
    fecha = motor.fecha_listas(carpeta)
    if fecha and not programado:
        horas = float("inf") if input(color(t["preguntar"].format(fecha=fecha.strftime(t["fecha"] + " %H:%M")), "celeste")).strip().lower().startswith("n") else 0
    if not fecha or not horas:
        print(t["bajando"], flush=True)
        avance()
        return motor.bajar_listas(carpeta, horas, avance)
    return motor.bajar_listas(carpeta, horas)


def main() -> int:
    p = argparse.ArgumentParser(prog="prestrike", description="Confirma qué vulnerabilidades tiene un servidor por su versión instalada.")
    p.add_argument("carpeta", nargs="?", type=Path, help="carpeta con los archivos «versiones-…»; sin ella, revisa esta máquina")
    p.add_argument("--dominio", "--domain", nargs="?", const="", metavar="OU", help="revisa todos los equipos del dominio, o solo los de una OU")
    p.add_argument("--linux", default="", metavar="EQUIPOS", help="suma servidores Linux por nombre o IP, separados por comas; se leen por SSH")
    p.add_argument("--usuario", "--user", default="", help="con qué usuario entrar a los Linux, si no alcanza con la sesión de Windows; la contraseña se pregunta, y programado usa las llaves SSH")
    p.add_argument("--consola", "--tui", action="store_true", help="ver el informe a pantalla completa en la terminal")
    p.add_argument("--titulo", "--title", default="", help="nombre que encabeza el informe")
    p.add_argument("--salida", "--output", type=Path, default=Path("informe"), help="dónde dejar el informe (por defecto, «informe»)")
    p.add_argument("--idioma", "--lang", choices=("es", "en"), default="es", help="idioma del informe")
    p.add_argument("--programado", "--scheduled", action="store_true", help="para correrlo solo: no pregunta ni abre el navegador")
    p.add_argument("--avisar", "--notify", action="store_true", help="como --programado, y avisa si aparece algo nuevo por usarse en ataques o si no se pudo revisar")
    a = p.parse_args()
    a.programado |= a.avisar
    if a.dominio is not None and (a.carpeta or os.name != "nt"):
        p.error("--dominio va sin carpeta y se corre desde un Windows del dominio")
    if a.linux and a.carpeta:
        p.error("--linux va sin carpeta")
    try:
        acceso = linux.Acceso.desde(a.linux, a.usuario, "")
    except ValueError as e:
        p.error(str(e))
    informe = Informe(a.idioma)
    if os.name == "nt" and not a.programado and not a.consola and not a.usuario and not a.linux and (sys.stdout is None or sys.stdout.isatty()):          # desde el menú Inicio no hay consola
        return en_ventana(informe, a)
    if os.name == "nt":
        os.system("")          # enciende los colores en la consola clásica de Windows
    t = informe.t
    if sys.stdout.isatty():
        print("\n" + "\n".join("  " + "".join(color(*x) for x in tramos(linea)) for linea in LOGO) + "\n")
    try:
        if a.usuario and not a.programado and sys.stdin.isatty():
            acceso.clave = getpass.getpass(t["ventana"]["clave"] + ": ")
        listas = pedir_listas(t, a.programado)
        if a.dominio is not None:
            print(t["leyendo"], flush=True)
        equipos, antes = revisar(informe, a, listas, a.dominio, a.salida, acceso)
    except Exception as e:  # noqa: BLE001 - un corte sin atrapar termina en 1, que acá quiere decir «encontró fallas»
        print(t["error"].format(e=e), file=sys.stderr)
        if a.avisar:
            avisar("Prestrike: " + t["error"].format(e=e), 2)
        return 2
    for r in equipos:
        print(t["linea"].format(equipo=r["equipo"], estado=color(t[estado(r)].lower(), COLOR[estado(r)]), n=informe.n(len(r["confirmadas"]))))
    ruta = (a.salida / "informe.html").resolve()
    print(t["listo"].format(ruta=ruta))
    if a.avisar and (nuevas := informe.recien_llegadas(equipos, antes)) and not avisar(t["aviso"].format(n=informe.n(len(nuevas)), cves=", ".join(nuevas[:10]) + (", ..." if len(nuevas) > 10 else "")), 1):
        return 2          # hay algo nuevo y nadie se enteró: que la tarea figure con error
    if not a.programado:
        mostrar(ruta, a.consola, informe, equipos, antes, a.titulo)
    return codigo(equipos)


if __name__ == "__main__":
    sys.exit(main())
