"""Lee servidores Linux por SSH con el mismo recolector que se corre a mano. En ellos no instala, no cambia ni deja nada.

Sin usuario entra con la sesión de Windows ya abierta (Kerberos), que sirve en los que están unidos al dominio. De los que no la aceptan se mira solo lo que su SSH dice a cualquiera.
Con usuario y contraseña, esta vive en la memoria y no aparece en la línea de comandos; sin contraseña se usan las llaves de quien lo corre.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import motor

GUION = Path(__file__).resolve().parent.parent / "recolectores" / "recolectar.sh"
DIRECCION = r"[A-Za-z0-9][A-Za-z0-9_.-]*"          # sin guion adelante: ssh lo tomaría como una opción
RECHAZOS = 2          # con la contraseña mal, seguir probando puede bloquear la cuenta en el dominio
A_LA_VEZ = 4          # pocos juntos: una ráfaga de SSH hace sonar las alarmas de la red


@dataclass
class Acceso:
    equipos: list[str] = field(default_factory=list)          # los que se suman a mano, además de los del dominio
    usuario: str = ""
    clave: str = field(default="", repr=False)
    rechazada: bool = False          # la contraseña no sirvió en ninguno
    comprobada: bool = False          # el dominio ya dijo que es la correcta: que un equipo no la acepte es cosa de ese equipo

    @classmethod
    def desde(cls, equipos: str, usuario: str, clave: str) -> Acceso:
        lista, usuario = list(dict.fromkeys(re.split(r"[\s,;]+", equipos.strip()))) if equipos.strip() else [], usuario.strip()
        if malos := [e for e in lista if not re.fullmatch(DIRECCION, e)]:
            raise ValueError(f"«{malos[0]}» no es un nombre ni una IP")
        if usuario and not re.fullmatch(r"[A-Za-z0-9_][\w.@\\-]*", usuario):
            raise ValueError(f"«{usuario}» no es un usuario")
        return cls(lista, usuario, clave)


def _contesta(ip: str, puerto: int) -> str | None:
    """Lo primero que dice ese puerto, vacío si está abierto y espera, o None si está cerrado. No manda nada."""
    try:
        with socket.create_connection((ip, puerto), timeout=2) as s:
            try:
                return s.recv(200).decode("ascii", "replace") if puerto == 22 else ""
            except OSError:
                return ""
    except OSError:
        return None


def _existe(direccion: str) -> bool:
    try:
        return bool(socket.getaddrinfo(direccion, 22))
    except OSError:
        return False


def completar(cuentas: list[tuple[str, str, str]], en_dns: list[tuple[str, str]]) -> tuple[list[tuple[str, str, str]], set[str]]:
    """El dominio corta los nombres a 15 letras: a esos Linux se los busca por el nombre entero, que está en el DNS. Devuelve también cuáles del DNS eran ellos."""
    def entero(nombre: str) -> str:
        posibles = {n for n, _ in en_dns if len(n.split(".")[0]) > 15 and n[:15].lower() == nombre.lower()}
        return posibles.pop() if len(posibles) == 1 else ""          # con dos posibles no se adivina
    largos = [entero(n) for n, _, _ in cuentas]
    return [(largo.split(".")[0] or n, largo or d, s) for largo, (n, d, s) in zip(largos, cuentas)], set(largos) - {""}


def reconocer(hallados: list[tuple[str, str]]) -> tuple[list[tuple[str, str, str]], list[str]]:
    """De los nombres del DNS (nombre, IP), los Linux y los Windows. SSH se presenta solo; switches, impresoras y firewalls dicen otra cosa y quedan afuera."""
    def que_es(hallado: tuple[str, str]) -> str:
        saludo = _contesta(hallado[1], 22) or ""
        if re.match(r"SSH-2\.0-OpenSSH_(?!for_Windows)", saludo) and not re.search(r"FreeBSD|NetBSD", saludo):
            return "linux"
        return "windows" if any(_contesta(hallado[1], p) is not None for p in (5985, 3389)) else ""
    with ThreadPoolExecutor(16) as grupo:
        clases = list(grupo.map(que_es, hallados))
    return [(n, n, "Linux") for (n, _), c in zip(hallados, clases) if c == "linux"], [n for (n, _), c in zip(hallados, clases) if c == "windows"]


def _desde_afuera(direccion: str, nombre: str, rechazo: bool) -> str:
    """Debian y Ubuntu ponen en el saludo de SSH la versión exacta del paquete: alcanza para comparar ese servicio sin entrar. Vacío si no la dice."""
    m = re.match(r"SSH-2\.0-OpenSSH_(\S+) (Ubuntu|Debian)-([\w.+~]+)", _contesta(direccion, 22) or "")
    if not m:
        return ""
    paquete = "openssh-server" if m[2] == "Ubuntu" else "openssh"          # Debian publica por paquete de origen
    return "\n".join(("formato=1", "familia=linux", f"equipo={nombre}", f"fecha={datetime.now():%Y-%m-%dT%H:%M:%S}", f"sistema={m[2]}", f"id={m[2].lower()}", "por_origen=si", "afuera=si", *(["rechazo=si"] if rechazo else []),
                      "[paquetes]", f"ii |{paquete}|1:{m[1]}-{m[3]}", "[fin]", ""))


def _sesion() -> list[str]:
    """Cómo puede llamarse en un Linux del dominio quien abrió esta sesión de Windows."""
    usuario, dominio = os.environ.get("USERNAME", ""), os.environ.get("USERDNSDOMAIN", "").lower()
    return [f"{usuario}@{dominio}", usuario] if usuario and dominio else []


def no_leido(carpeta: Path, equipo: str, sistema: str, motivo: str) -> None:
    datos = {"formato": 1, "familia": "linux", "sin_respuesta": True, "motivo": motivo, "equipo": equipo, "sistema": sistema, "fecha": datetime.now().strftime("%Y-%m-%dT%H:%M:%S")}
    (carpeta / f"versiones-ssh-{equipo}.json").write_text(json.dumps(datos), encoding="utf-8")


def _preguntador(carpeta: Path) -> Path:
    """El programita al que ssh le pide la contraseña. La toma del entorno: en el disco no queda."""
    if os.name == "nt":
        python = Path(sys.executable).with_name("python.exe")          # pythonw no devuelve texto
        ruta = carpeta / "clave.cmd"
        ruta.write_text(f'@"{python}" -c "import os,sys;sys.stdout.buffer.write(os.environ[\'PRESTRIKE_CLAVE\'].encode())"\n', encoding="oem")
    else:
        ruta = carpeta / "clave.sh"
        ruta.write_text("#!/bin/sh\nprintf '%s\\n' \"$PRESTRIKE_CLAVE\"\n", encoding="utf-8")
        ruta.chmod(0o700)
    return ruta


def _pedir(ssh: str, direccion: str, usuario: str, acceso: Acceso, preguntador: Path) -> tuple[str, str, str]:
    """Lo que contestó el recolector, o por qué no se pudo y qué dijo ssh."""
    con_sesion = [] if acceso.usuario else ["-o", "PreferredAuthentications=gssapi-with-mic,publickey", "-o", "GSSAPIAuthentication=yes", "-o", "GSSAPIDelegateCredentials=no"]
    orden = [ssh, "-T", "-l", usuario, *con_sesion, "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new", "-o", "NumberOfPasswordPrompts=1", "-o", "KbdInteractiveAuthentication=no", "-o", "ClearAllForwardings=yes",
             "-o", "ServerAliveInterval=15", "-o", f"BatchMode={'no' if acceso.clave else 'yes'}", direccion, "sh -s -- -"]
    entorno = os.environ | ({"PRESTRIKE_CLAVE": acceso.clave, "SSH_ASKPASS": str(preguntador), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": os.environ.get("DISPLAY", ":0")} if acceso.clave else {})
    try:
        r = subprocess.run(orden, input=GUION.read_bytes().replace(b"\r\n", b"\n"), capture_output=True, timeout=600, env=entorno, check=False, creationflags=motor.SIN_CONSOLA)
    except subprocess.TimeoutExpired:
        return "", "red", "tardó demasiado"
    texto = r.stdout.decode("utf-8", "replace")
    inicio = texto.find("formato=1\n")          # algunos servidores saludan antes
    if inicio >= 0:
        return texto[inicio:], "", ""
    error = r.stderr.decode("utf-8", "replace")
    return "", "permiso" if "Permission denied" in error else "huella" if "IDENTIFICATION HAS CHANGED" in error else "red", "".join(error.strip().splitlines()[-1:])


def leer(equipos: list[tuple[str, str, str]], acceso: Acceso, carpeta: Path, leyo: Callable[[str, str], None]) -> None:
    """equipos: nombre (vacío si se sumó por dirección), dirección y sistema según el dominio."""
    ssh, sesion = shutil.which("ssh"), _sesion()
    if equipos and acceso.usuario and not ssh:
        raise OSError("Falta el cliente OpenSSH en este equipo. En Windows se agrega desde Características opcionales.")
    usados, candado = {n for n, _, _ in equipos if n}, threading.Lock()
    turno, entro, rechazos = threading.Lock(), acceso.comprobada, {}
    dominio = os.environ.get("USERDNSDOMAIN", "").lower()
    # La sesión de Windows primero, que no puede bloquear nada. En un Linux unido al dominio, «ana» a secas suele no existir: es «ana@dominio».
    intentos = [(u, Acceso()) for u in sesion] if ssh else []
    if acceso.usuario:
        intentos += [(u, acceso) for u in ([f"{acceso.usuario}@{dominio}"] if dominio and not re.search(r"[@\\]", acceso.usuario) else []) + [acceso.usuario]]

    def probar(direccion: str, usuario: str, con: Acceso) -> tuple[str, str, str]:
        nonlocal entro
        if not con.clave or entro:
            return _pedir(ssh, direccion, usuario, con, preguntador)
        with turno:          # de a uno hasta que alguno la acepte: varios a la vez con la contraseña mal podrían bloquear la cuenta
            if not entro and rechazos.get(usuario, 0) >= RECHAZOS:
                return "", "clave", ""
            r = _pedir(ssh, direccion, usuario, con, preguntador)
            entro = entro or not r[1]
            rechazos[usuario] = rechazos.get(usuario, 0) + (r[1] == "permiso")
            return r

    def uno(equipo: tuple[str, str, str]) -> None:
        nombre, direccion, sistema = equipo
        sistema = "Linux" if sistema.endswith("-linux-gnu") else sistema          # lo que anota el programa que une un Linux al dominio
        texto, motivo, afuera, respuestas = "", "acceso", "", []
        if not _existe(direccion):
            motivo = "nombre"
        elif _contesta(direccion, 22) is None:
            motivo = "red"
        else:
            for usuario, con in intentos:
                texto, motivo, error = probar(direccion, usuario, con)
                respuestas.append(f"{usuario}: {error or motivo or 'entro'}")
                if motivo not in ("permiso", "clave"):
                    break
            if motivo in ("acceso", "permiso", "clave", "red"):          # el puerto contestó: algo se puede ver
                rechazo = motivo == "permiso" and bool(acceso.clave) and entro          # la contraseña es buena: ese Linux no le abre a la cuenta
                afuera = _desde_afuera(direccion, nombre or direccion, rechazo)
                motivo = "rechazo" if rechazo else "afuera" if afuera else motivo if acceso.usuario else "acceso"
        with candado, (carpeta / "diagnostico.txt").open("a", encoding="utf-8") as f:
            f.write(f"{nombre or direccion} | {direccion} | {sistema or 'Linux'} | {motivo or 'leido'} | SSH: {' / '.join(respuestas) or 'no se probó'}\n")
        archivo = carpeta / f"versiones-ssh-{direccion}.txt"
        if not motivo:
            with candado:
                if not nombre:          # el nombre propio del equipo; si está repetido, con la dirección al lado
                    propio = next((x[7:] for x in texto.splitlines() if x.startswith("equipo=")), "") or direccion
                    nombre = f"{propio} ({direccion})" if propio in usados else propio
                    usados.add(nombre)
            archivo.write_text(re.sub(r"(?m)^equipo=.*$", lambda _: f"equipo={nombre}", texto, count=1), encoding="utf-8")
            try:
                motor.leer(archivo)
            except ValueError:          # se cortó a la mitad
                archivo.unlink()
                motivo = "red"
        if afuera:
            archivo.write_text(afuera, encoding="utf-8")
        elif motivo:
            no_leido(carpeta, nombre or direccion, sistema, motivo)
        leyo(nombre or direccion, motivo)

    with tempfile.TemporaryDirectory() as tmp:
        preguntador = _preguntador(Path(tmp))
        with ThreadPoolExecutor(A_LA_VEZ) as grupo:
            list(grupo.map(uno, equipos))
    acceso.rechazada = bool(acceso.clave) and any(rechazos.values()) and not entro
