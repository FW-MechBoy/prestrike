"""Confirma, con la versión real de cada servidor, qué vulnerabilidades le faltan corregir.

Entra lo que dejan recolectar.ps1 y recolectar.sh. Se compara acá contra las listas oficiales de Microsoft (MSRC), Ubuntu (USN) y Debian,
que se bajan enteras: ningún dato del servidor sale de la máquina donde corre esto. En la familia Red Hat contesta el gestor de paquetes del propio servidor.

Lo que no se puede comparar se dice («sin confirmar»); nunca se da por sano.
"""
from __future__ import annotations

import bz2
import gzip
import http.client
import json
import os
import re
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0/"
USN = "https://usn.ubuntu.com/usn-db/database.json.bz2"
DEBIAN = "https://security-tracker.debian.org/tracker/data/json"
ARCH = "https://security.archlinux.org/issues/all.json"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"    # copia oficial de CISA: la de cisa.gov se corta
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"    # FIRST: probabilidad de que se use en ataques en los próximos 30 días
MESES = 12
RIESGO_ALTO = 0.1
NO_LEIDO = {"red": "no_responde", "nombre": "sin_nombre", "cerrado": "lectura_cerrada", "permiso": "sin_permiso", "acceso": "falta_acceso", "huella": "otra_huella", "clave": "clave_mala", "fuera": "fuera_del_dominio", "afuera": "desde_afuera", "rechazo": "cuenta_rechazada"}          # por qué no se pudo entrar, y su texto
SIN_DATOS = {*NO_LEIDO.values(), "sin_repositorios"}          # hoy no se pudo mirar: no se compara con la revisión anterior ni la pisa
SIN_CONSOLA = getattr(subprocess, "CREATE_NO_WINDOW", 0)          # en Windows, que no asome una ventana negra por cada programa que se llama
DEBIANES = {"11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}
SUSE = ("sles", "sled", "sle-", "opensuse")
NUCLEO = r"linux-image-(\d+\.\d+\.\d+)-\d+-(.+)"
DEL_NUCLEO = r"bpftool|linux-(tools|cloud-tools|headers|libc-dev|source|doc|perf|lib-rust).*"          # salen del mismo aviso que el núcleo, pero no son lo que corre
CON_DNF = {"rhel", "ol", "rocky", "almalinux", "centos", "fedora", "amzn"}

# Lo que solo existe si el rol está instalado. Lo que no figura acá se toma como de todos los Windows.
ROLES = [
    (r"Internet Information Services|\bIIS\b", ("Web-Server",)),
    (r"DNS Server|Windows DNS(?! Client)", ("DNS",)),
    (r"DHCP Server", ("DHCP",)),
    (r"Hyper-V", ("Hyper-V",)),
    (r"Active Directory Certificate", ("AD-Certificate",)),
    (r"Active Directory Federation|\bAD FS\b", ("ADFS-Federation",)),
    (r"Remote Desktop Gateway", ("RDS-Gateway",)),
    (r"Remote Desktop Licensing", ("RDS-Licensing",)),
    (r"Routing and Remote Access", ("RemoteAccess", "Routing", "DirectAccess-VPN")),
    (r"Windows Server Update Service|\bWSUS\b", ("UpdateServices",)),
    (r"Windows Deployment Services", ("WDS",)),
]


# --- lo que manda el servidor -------------------------------------------------------------------------------------------------

def leer(archivo: Path) -> dict[str, Any]:
    texto = archivo.read_text(encoding="utf-8-sig", errors="replace")
    if archivo.suffix == ".json":
        s = json.loads(texto)
        if s.get("formato") == 1 and s.get("sin_respuesta"):
            return s
        if s.get("formato") != 1 or not re.fullmatch(r"\d+\.\d+", s.get("compilacion", "")):
            raise ValueError(f"{archivo.name}: no es un archivo del recolector")
        return s
    s: dict[str, Any] = {}
    seccion, cerrado = "", False
    for linea in texto.splitlines():
        if linea == "[fin]":
            cerrado = True
        elif m := re.fullmatch(r"\[(\w+)\]", linea):
            seccion = m[1]
            s[seccion] = []
        elif seccion:
            s[seccion].append(linea)
        elif "=" in linea:
            k, v = linea.split("=", 1)
            s[k] = v
    if s.get("formato") != "1" or not cerrado:
        raise ValueError(f"{archivo.name}: está incompleto o no es del recolector")
    s["falta_reiniciar"] = {"si": True, "no": False}.get(s.get("falta_reiniciar", ""))
    return s


# --- las listas oficiales -----------------------------------------------------------------------------------------------------

def _bajar_con_windows(url: str) -> bytes:
    """Windows trae los certificados raíz recién cuando los necesita y Python no se los pide: en un servidor nuevo faltan. El certificado se valida igual."""
    guion = ("$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; "
             "Invoke-WebRequest $env:PRESTRIKE_URL -OutFile $env:PRESTRIKE_ARCHIVO -UseBasicParsing -TimeoutSec 60 -UserAgent prestrike -Headers @{ Accept = 'application/json' }")
    with tempfile.TemporaryDirectory() as tmp:
        archivo = Path(tmp) / "lista"
        entorno = {**os.environ, "PRESTRIKE_URL": url, "PRESTRIKE_ARCHIVO": str(archivo)}
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", guion], env=entorno, capture_output=True, text=True, errors="replace", timeout=300, check=False, creationflags=SIN_CONSOLA)
        if r.returncode:
            raise OSError(f"{url}: {r.stderr.strip()[:300]}")
        return archivo.read_bytes()


def _bajar(url: str) -> bytes:
    pedido = urllib.request.Request(url, headers={"Accept": "application/json", "Accept-Encoding": "gzip", "User-Agent": "prestrike"})
    for espera in (2, 5, 15, 30, 0):          # un sitio saturado tarda en volver
        try:
            with urllib.request.urlopen(pedido, timeout=60) as r:
                datos = r.read()
                return gzip.decompress(datos) if r.headers.get("Content-Encoding") == "gzip" else datos
        except (OSError, http.client.HTTPException) as e:            # se cortó a mitad de camino
            if os.name == "nt" and isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                return _bajar_con_windows(url)
            if not espera or (isinstance(e, urllib.error.HTTPError) and e.code < 500 and e.code != 429):
                raise OSError(f"{urllib.parse.urlsplit(url).netloc}: {e}") from e
            time.sleep(espera)
    raise AssertionError


def compactar_msrc(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """De cada CVE del mes: en qué compilación de Windows o SQL Server quedó corregida."""
    productos = {p["ProductID"]: p["Value"] for p in doc["ProductTree"]["FullProductName"]}
    salida = []
    for v in doc.get("Vulnerability") or []:
        arreglos = {}
        for r in v.get("Remediations") or []:
            quienes = [productos.get(p, "") for p in r.get("ProductID") or []]
            es_windows = any(q.startswith("Windows ") for q in quienes)
            es_sql = any(q.startswith("Microsoft SQL Server 20") for q in quienes)
            build = r.get("FixedBuild") or ""
            if (es_windows or es_sql) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", build):
                kb = (r.get("Description") or {}).get("Value") or ""
                arreglos[build] = [build, kb, "sql" if es_sql else "win", "Hotpatch" in (r.get("SubType") or "")]
        if arreglos:
            puntajes = [(c["BaseScore"], c.get("Vector", "")) for c in v.get("CVSSScoreSets") or []]
            cvss, vector = max(puntajes, default=(None, ""))
            salida.append({
                "cve": v["CVE"], "titulo": v["Title"]["Value"], "cvss": cvss, "vector": vector, "arreglos": list(arreglos.values()),
                "explotada": any("Exploited:Yes" in ((t.get("Description") or {}).get("Value") or "") for t in v.get("Threats") or []),
            })
    return salida


def _rama_nucleo(m: re.Match[str]) -> str:
    return f"linux-image-{m[1]}-{m[2]}"


def compactar_usn(db: dict[str, Any]) -> dict[str, Any]:
    """CVE de cada aviso y, por versión de Ubuntu y paquete: [versión corregida, origen, aviso]."""
    avisos, paquetes, ultimo = {}, {}, {}
    for numero, aviso in db.items():
        cves = [c for c in aviso.get("cves") or [] if c.startswith("CVE-")]
        if not cves:
            continue
        avisos[numero] = cves
        for codigo, r in aviso["releases"].items():
            ultimo[codigo] = max(ultimo.get(codigo, 0), aviso["timestamp"])
            for paquete, b in (r.get("allbinaries") or r.get("binaries") or {}).items():
                # Cada núcleo es otro paquete, con su número en el nombre: se guarda por rama y variante, para compararlo con el que está corriendo.
                if m := re.fullmatch(NUCLEO, paquete):
                    paquetes.setdefault(codigo, {}).setdefault(_rama_nucleo(m), []).append([b["version"], b.get("pocket") or "security", numero])
                # Afuera: el resto de lo que lleva esa versión en el nombre y los compiladores cruzados, que repiten nombre con otra numeración.
                elif not re.search(r"\d+\.\d+\.\d+-\d+", paquete) and not re.search(r"cross\d+$", b["version"]):
                    paquetes.setdefault(codigo, {}).setdefault(paquete, []).append([b["version"], b.get("pocket") or "security", numero])
    return {"avisos": avisos, "paquetes": paquetes, "ultimo": ultimo}


def leer_debian(texto: bytes) -> dict[str, Any]:
    """Son 100 MB: se descarta al leer lo que no se usa, para que entre en un servidor chico."""
    def achicar(d: dict[str, Any]) -> Any:
        return (d["status"], d.get("fixed_version"), d.get("urgency")) if "status" in d else d.get("releases", d)
    return json.loads(texto, object_hook=achicar)


def compactar_debian(db: dict[str, Any]) -> dict[str, Any]:
    """Por versión de Debian y paquete de origen: [versión corregida, CVE], y cuántas siguen sin parche."""
    paquetes, abiertas = {}, {}
    for paquete, cves in db.items():
        for cve, versiones in cves.items():
            for codigo, (estado, corregida, urgencia) in versiones.items() if cve.startswith("CVE-") else ():
                if estado == "resolved" and corregida not in (None, "0"):          # 0: esa versión nunca la tuvo
                    paquetes.setdefault(codigo, {}).setdefault(paquete, []).append([corregida, cve])
                elif estado == "open" and urgencia != "unimportant":
                    abiertas.setdefault(codigo, {})[paquete] = abiertas.get(codigo, {}).get(paquete, 0) + 1
    return {"paquetes": paquetes, "abiertas": abiertas}


def compactar_arch(avisos: list[dict[str, Any]]) -> dict[str, list[list[str]]]:
    """Por paquete: [versión corregida, CVE]."""
    paquetes: dict[str, list[list[str]]] = {}
    for a in avisos:
        for paquete in a["packages"] if a["status"] == "Fixed" and a["fixed"] else ():
            paquetes.setdefault(paquete, []).extend([a["fixed"], c] for c in a["issues"] if c.startswith("CVE-"))
    return paquetes


def compactar_epss(texto: str) -> dict[str, float]:
    """Se guardan desde 1 %; lo que no está, es menos."""
    filas = (linea.split(",") for linea in texto.splitlines() if linea.startswith("CVE-"))
    return {f[0]: round(float(f[1]), 3) for f in filas if float(f[1]) >= 0.01}


def _guardada(archivo: Path, horas: float, traer: Callable[[], Any]) -> Any:
    """Lo ya bajado sirve por unas horas. Se escribe entera o no se escribe: nunca queda una lista a medias."""
    if not archivo.exists() or time.time() - archivo.stat().st_mtime > horas * 3600:
        dato = traer()
        nuevo = archivo.with_suffix(f".{os.getpid()}")          # la revisión diaria puede estar bajando lo mismo a la vez
        nuevo.write_text(json.dumps(dato), encoding="utf-8")
        try:
            nuevo.replace(archivo)
        except PermissionError:          # la otra la tiene abierta: esa ya está al día
            nuevo.unlink()
        return dato
    return json.loads(archivo.read_text(encoding="utf-8"))


def fecha_listas(carpeta: Path) -> datetime | None:
    """La de la lista más vieja de las que cambian todos los días. Sin fecha si falta alguna."""
    archivos = [carpeta / f"{n}.json" for n in ("indice", "usn", "debian", "arch", "kev", "epss")]
    return datetime.fromtimestamp(min(a.stat().st_mtime for a in archivos)) if all(a.exists() for a in archivos) else None


def bajar_listas(carpeta: Path, horas: float = 6, avance: Callable[[str], None] = lambda _: None) -> dict[str, Any]:
    """Usa lo guardado si tiene menos de esas horas: con 0 baja todo de nuevo.

    A avance le cuenta cada lista terminada: MICROSOFT son MESES + 1. Si algo no baja, corta: un informe con listas incompletas diría que está bien lo que no se miró.
    """
    carpeta.mkdir(parents=True, exist_ok=True)
    indice = _guardada(carpeta / "indice.json", horas, lambda: json.loads(_bajar(MSRC + "updates"))["value"])
    avance("MICROSOFT")
    meses = [m["ID"] for m in sorted(indice, key=lambda m: m["InitialReleaseDate"]) if re.fullmatch(r"\d{4}-[A-Z][a-z]{2}", m["ID"])][-MESES:]

    def mes(m: str) -> list[dict[str, Any]]:            # los dos últimos meses cambian seguido; los viejos, casi nunca
        dato = _guardada(carpeta / f"msrc-{m}.json", horas if m in meses[-2:] else max(horas, 720), lambda: compactar_msrc(json.loads(_bajar(f"{MSRC}cvrf/{m}"))))
        avance("MICROSOFT")
        return dato

    def diaria(fuente: str, traer: Callable[[], Any]) -> Any:
        dato = _guardada(carpeta / f"{fuente}.json", horas, traer)
        avance({"usn": "UBUNTU", "debian": "DEBIAN", "arch": "ARCH", "kev": "CISA", "epss": "FIRST"}[fuente])
        return dato

    with ThreadPoolExecutor(4) as hilos:
        usn = hilos.submit(diaria, "usn", lambda: compactar_usn(json.loads(bz2.decompress(_bajar(USN)))))
        debian = hilos.submit(diaria, "debian", lambda: compactar_debian(leer_debian(_bajar(DEBIAN))))
        arch = hilos.submit(diaria, "arch", lambda: compactar_arch(json.loads(_bajar(ARCH))))
        kev = hilos.submit(diaria, "kev", lambda: [v["cveID"] for v in json.loads(_bajar(KEV))["vulnerabilities"]])
        epss = hilos.submit(diaria, "epss", lambda: compactar_epss(gzip.decompress(_bajar(EPSS)).decode()))
        partes = hilos.map(mes, meses)
        listas = {"desde": meses[0], "msrc": [v | {"mes": i - MESES + 1} for i, p in enumerate(partes) for v in p],
                  "usn": usn.result(), "debian": debian.result(), "arch": arch.result(), "kev": kev.result(), "epss": epss.result()}
    return listas | {"actualizadas": fecha_listas(carpeta).isoformat()}


# --- la comparación -----------------------------------------------------------------------------------------------------------

def _orden(c: str) -> int:
    return -1 if c == "~" else 0 if c == "" else ord(c) if c.isalpha() else ord(c) + 256


def _parte(a: str, b: str) -> int:
    while a or b:
        la, lb = re.match(r"\D*", a)[0], re.match(r"\D*", b)[0]
        for i in range(max(len(la), len(lb))):
            if d := _orden(la[i:i + 1]) - _orden(lb[i:i + 1]):
                return d
        a, b = a[len(la):], b[len(lb):]
        na, nb = re.match(r"\d*", a)[0], re.match(r"\d*", b)[0]
        if d := int(na or 0) - int(nb or 0):
            return d
        a, b = a[len(na):], b[len(nb):]
    return 0


def comparar_deb(a: str, b: str) -> int:
    """Menor, igual o mayor que 0, con las reglas de Debian (época, versión, revisión)."""
    def partir(v: str) -> tuple[int, str, str]:
        epoca, resto = v.split(":", 1) if ":" in v else ("0", v)
        version, _, revision = resto.rpartition("-") if "-" in resto else (resto, "", "0")
        return int(epoca), version, revision
    (ea, va, ra), (eb, vb, rb) = partir(a), partir(b)
    return ea - eb or _parte(va, vb) or _parte(ra, rb)


def _de_arch(v: str) -> str:
    """En Arch 1.0rc1 es anterior a 1.0, y 5.12.arch1 a 5.12.4. Escrito así, las reglas de Debian dan ese mismo orden."""
    return re.sub(r"\.(?=[a-z])", "", re.sub(r"(?<=\d)(?=[a-z])", "~", v))


def _num(build: str) -> tuple[int, ...]:
    return tuple(int(x) for x in build.split("."))


def _rama_sql(n: tuple[int, ...]) -> tuple[int, ...]:
    """SQL Server saca parches por dos caminos (GDR y CU), que se distinguen por los miles de la compilación."""
    miles = n[2] // 1000
    return (*n[:2], miles if n[0] == 13 else miles > 2)


def _microsoft(listas: dict[str, Any], tipo: str, entra: Any, instalada: tuple[int, ...], roles: list[str] | None) -> tuple[list[dict[str, Any]], bool]:
    """CVE que le faltan a esta compilación, y si Microsoft sigue sacando parches para su rama (si no, estar al día no quiere decir nada)."""
    faltan, vigente = {}, False
    atras = -2 if tipo == "win" else -6                      # Windows sale todos los meses; SQL Server, salteado
    for v in listas["msrc"]:
        arreglos = [(_num(b), kb, caliente) for b, kb, t, caliente in v["arreglos"] if t == tipo and entra(_num(b))]
        vigente |= bool(arreglos) and v["mes"] >= atras
        if not arreglos or any(instalada >= n for n, _, caliente in arreglos if not caliente):
            continue
        # Parche en caliente: su compilación es menor que la acumulativa del mismo mes. Ese número no alcanza para asegurarlo.
        dudosa = any(instalada >= n for n, _, caliente in arreglos if caliente)
        comunes = [a for a in arreglos if not a[2]] or arreglos
        n, kb, _ = min(comunes)
        rol = next((rs for patron, rs in ROLES if re.search(patron, v["titulo"])), None) if tipo == "win" else None
        sin_rol = bool(rol) and roles is not None and not set(rol) & set(roles)
        faltan[v["cve"]] = {"cve": v["cve"], "titulo": v["titulo"], "cvss": v["cvss"], "vector": v["vector"], "explotada": v["explotada"],
                            "parche": f"KB{kb}", "corregida": ".".join(map(str, n)), "estado": "sin_rol" if sin_rol else "dudosa" if dudosa else "confirmada"}
    return list(faltan.values()), vigente


def _limpio(texto: str) -> str:
    """Sin caracteres de control: el nombre lo manda otro equipo y va a parar a una terminal."""
    return "".join(c if c.isprintable() else "?" for c in texto)


def _codigo_por_ssh(s: dict[str, Any], listas: dict[str, Any]) -> str:
    """Qué versión de Ubuntu o Debian es, por la de su SSH. Vacío si no hay una sola posible."""
    version = s["paquetes"][0].split("|")[2]
    if s["id"] == "debian":
        m = re.search(r"\+deb(\d+)u", version)
        return DEBIANES.get(m[1], "") if m else ""
    propias = version.rpartition("-")[0] + "-"
    posibles = [c for c, p in listas["usn"]["paquetes"].items() if any(v.startswith(propias) for v, _, _ in p.get("openssh-server", []))]
    return posibles[0] if len(posibles) == 1 else ""


def revisar(s: dict[str, Any], listas: dict[str, Any]) -> dict[str, Any]:
    kev = set(listas["kev"])
    faltan: list[dict[str, Any]] = []
    instalar: list[dict[str, Any]] = []
    sin_parche = 0
    sin_confirmar: list[tuple[str, str]] = []          # clave de textos.py y a qué se refiere

    def sumar_microsoft(nombre: str, *args: Any) -> None:
        lista, vigente = _microsoft(listas, *args)
        if not vigente:
            sin_confirmar.append(("ms_sin_parches", nombre))
        for v in lista:
            v["donde"] = nombre
        faltan.extend(lista)
        if seguras := [v for v in lista if v["estado"] != "dudosa"]:
            ultimo = max(seguras, key=lambda v: _num(v["corregida"]))
            instalar.append({"donde": nombre, "kb": ultimo["parche"]})

    if s.get("afuera"):
        s = s | {"codigo": _codigo_por_ssh(s, listas)}
        sin_confirmar.append(("cuenta_rechazada" if s.get("rechazo") else "desde_afuera", ""))
    if s.get("afuera") and not s["codigo"]:
        pass          # no se sabe contra qué comparar: queda sin confirmar
    elif s.get("sin_respuesta"):
        sin_confirmar.append((NO_LEIDO.get(s.get("motivo", ""), "no_responde"), f" ({_limpio(str(s['detalle']))[:200]})" if s.get("detalle") else ""))
    elif s["familia"] == "windows":
        build = _completa(s["compilacion"])
        sumar_microsoft("Windows", "win", lambda n: n[:3] == build[:3], build, s.get("roles"))
        for q in s.get("sql") or []:
            n = _num(q["version"])
            sumar_microsoft(f"SQL Server ({q['instancia']})", "sql", lambda x, n=n: _rama_sql(x) == _rama_sql(n), n, None)
    elif s.get("id") == "ubuntu":
        avisos = listas["usn"]["paquetes"].get(s["codigo"])
        if avisos is None or max(listas["usn"]["ultimo"].values()) - listas["usn"]["ultimo"][s["codigo"]] > 60 * 86400:
            sin_confirmar.append(("ubuntu_sin_avisos", ""))
        paquetes: dict[str, str] = {}
        instalados = [linea.split("|")[1:] for linea in s.get("paquetes", [])]
        en_uso = f"linux-image-{s.get('nucleo')}"
        rama = _rama_nucleo(m) if (m := re.fullmatch(NUCLEO, en_uso)) else ""
        if rama in (avisos or {}) and en_uso in dict(instalados):
            instalados = sorted((p for p in instalados if not re.fullmatch(DEL_NUCLEO, p[0])), key=lambda p: p[0] != en_uso)          # primero el que corre: la falla figura a su nombre
        for nombre, version in instalados:
            for corregida, origen, aviso in (avisos or {}).get(rama if rama and nombre == en_uso else nombre, []):
                if comparar_deb(version, corregida) >= 0:
                    continue
                # Si el núcleo corregido ya está instalado no hay nada que actualizar: falta reiniciar.
                listo = nombre == en_uso and any((m := re.fullmatch(NUCLEO, n)) and _rama_nucleo(m) == rama and comparar_deb(v, corregida) >= 0 for n, v in instalados)
                if not origen.startswith("esm") and not listo:
                    paquetes[nombre] = corregida
                faltan += [{"cve": c, "titulo": nombre, "cvss": None, "vector": "", "explotada": False, "parche": nombre, "corregida": corregida, "donde": nombre,
                            "estado": "pago" if origen.startswith("esm") else "confirmada"} for c in listas["usn"]["avisos"][aviso]]
        if paquetes:
            instalar.append({"n": len(paquetes), "comando": "sudo apt update && sudo apt upgrade"})
    elif s.get("id") == "debian" and s.get("por_origen"):
        avisos = listas["debian"]["paquetes"].get(s.get("codigo", ""))
        if avisos is None:
            sin_confirmar.append(("debian_sin_avisos", ""))
        if s.get("proxmox"):
            sin_confirmar.append(("proxmox_propio", ""))
        atrasados = set()
        for linea in s.get("paquetes", []):
            _, nombre, version = linea.split("|")
            sin_parche += listas["debian"]["abiertas"].get(s.get("codigo", ""), {}).get(nombre, 0)
            for corregida, cve in (avisos or {}).get(nombre, []):
                if comparar_deb(version, corregida) < 0:
                    atrasados.add(nombre)
                    faltan.append({"cve": cve, "titulo": nombre, "cvss": None, "vector": "", "explotada": False, "parche": nombre, "corregida": corregida, "donde": nombre, "estado": "confirmada"})
        if atrasados:
            instalar.append({"n": len(atrasados), "comando": "apt update && apt full-upgrade" if s.get("proxmox") else "sudo apt update && sudo apt upgrade"})
    elif s.get("id") == "arch":
        sin_confirmar.append(("arch_parcial", ""))
        atrasados = set()
        for linea in s.get("paquetes", []):
            _, nombre, version = linea.split("|")
            for corregida, cve in listas["arch"].get(nombre, []):
                if comparar_deb(_de_arch(version), _de_arch(corregida)) < 0:
                    atrasados.add(nombre)
                    faltan.append({"cve": cve, "titulo": nombre, "cvss": None, "vector": "", "explotada": False, "parche": nombre, "corregida": corregida, "donde": nombre, "estado": "confirmada"})
        if atrasados:
            instalar.append({"n": len(atrasados), "comando": "sudo pacman -Syu"})
    elif s.get("id", "").startswith(SUSE) and "avisos" in s:
        if s.get("vencidos"):
            sin_confirmar.append(("repos_vencidos", _limpio(s["vencidos"])))
        if s.get("publica_avisos") == "no":
            sin_confirmar.append(("sin_avisos", ""))
        elif s.get("consulta") != "0":
            sin_confirmar.append(("sin_repositorios", ""))
        avisos_suse = [m for linea in s["avisos"] if (m := re.match(r"(CVE-\d{4}-\d+) (\S+) (\S+) (?:(?:Security|Recommended) update for (?:the )?)?(.+)", linea))]
        faltan += [{"cve": m[1], "titulo": m[4], "cvss": None, "vector": "", "explotada": False, "critica": m[2].startswith("critical"),
                    "parche": m[4], "corregida": m[3], "donde": m[4], "estado": "confirmada"} for m in avisos_suse]
        if avisos_suse:
            instalar.append({"n": len({m[4] for m in avisos_suse}), "comando": "sudo zypper patch --category security"})
    elif s.get("id") in CON_DNF and "avisos" in s:
        viejo = s["id"] not in ("fedora", "amzn") and int(s["version"].split(".")[0]) < (9 if s["id"] == "centos" else 8)
        if viejo or "" < s.get("soporte", "") < s["fecha"][:10]:
            sin_confirmar.append(("red_hat_fuera", ""))
        if s.get("publica_avisos") == "no":
            sin_confirmar.append(("sin_avisos", ""))
        elif s.get("consulta") != "0" and not viejo:
            sin_confirmar.append(("sin_repositorios", f" ({_limpio(s['detalle'])})" if s.get("detalle") else ""))
        if s.get("repos_caidos"):
            sin_confirmar.append(("repos_caidos", _limpio(s["repos_caidos"])))
        nombres = set()
        uek = "uek" in (s.get("nucleo") or "")          # Oracle instala dos núcleos, y cada uno tiene sus avisos: cuentan los del que corre
        if sin_numero := sorted({re.sub(r"-[^-]+-[^-]+$", "", linea.split()[2]) for linea in s["avisos"] if re.match(r"SIN-CVE \S+ \S+", linea)}):
            sin_confirmar.append(("sin_numero", ", ".join(map(_limpio, sin_numero))))
            nombres.update(sin_numero)
        for linea in s["avisos"]:
            if m := re.match(r"(CVE-\d{4}-\d+)\s+(\S+)\s+(\S+)", linea):
                nombre = re.sub(r"-[^-]+-[^-]+$", "", m[3])
                nombres.add(nombre)
                faltan.append({"cve": m[1], "titulo": nombre, "cvss": None, "vector": "", "explotada": False, "critica": m[2].lower().startswith("critical"),
                               "parche": nombre, "corregida": m[3], "donde": nombre,
                               "estado": "otro_nucleo" if s["id"] == "ol" and nombre.startswith("kernel") and nombre.startswith("kernel-uek") != uek else "confirmada"})
        if nombres:
            instalar.append({"n": len(nombres), "comando": "sudo dnf upgrade --releasever=latest" if s["id"] == "amzn" and s["version"] == "2023" else "sudo dnf upgrade --security"})
    else:
        sin_confirmar.append(("desconocido", ""))

    unicas: dict[tuple[str, str], dict[str, Any]] = {}
    for v in sorted(faltan, key=lambda v: v["estado"] in ("pago", "otro_nucleo")):       # si una misma CVE tiene parche gratis y pago, cuenta el gratis; y antes el núcleo que corre que el otro
        v["explotada"] = v["explotada"] or v["cve"] in kev
        v["epss"] = listas["epss"].get(v["cve"], 0)
        clave = (v["cve"], v["donde"] if s["familia"] == "windows" else "")
        unicas.setdefault(clave, v)
    orden = sorted(unicas.values(), key=lambda v: (not v["explotada"], -v["epss"] if v["explotada"] or v["epss"] >= RIESGO_ALTO else 0, -(v["cvss"] or 0), not v.get("critica"), v["cve"]))
    return {"equipo": _limpio(s["equipo"]), "sistema": _limpio(s["sistema"]), "version": s.get("compilacion") or s.get("nucleo"), "fecha": s["fecha"], "direccion": s.get("direccion", "."),
            "falta_reiniciar": s.get("falta_reiniciar"), "instalar": instalar, "sin_confirmar": sin_confirmar, "sin_parche": sin_parche,
            "confirmadas": [v for v in orden if v["estado"] == "confirmada"], "dudosas": [v for v in orden if v["estado"] == "dudosa"],
            "sin_rol": [v for v in orden if v["estado"] == "sin_rol"], "pago": [v for v in orden if v["estado"] == "pago"],
            "otro_nucleo": [v for v in orden if v["estado"] == "otro_nucleo"]}


def _completa(compilacion: str) -> tuple[int, ...]:
    """El registro da «17763.9245»; la lista usa «10.0.17763.9245» (o 6.3 en Windows 2012 R2)."""
    build = _num(compilacion)
    return (*{9200: (6, 2), 9600: (6, 3), 7601: (6, 1)}.get(build[0], (10, 0)), *build)


def ataque(vector: str) -> str:
    """Qué necesita quien ataca, según el vector CVSS: clave de textos.py, o vacío si no se sabe."""
    if "AV:N" not in vector:
        return "atq_dentro" if "AV:L" in vector else "atq_cerca" if vector else ""
    return "atq_cuenta" if "PR:N" not in vector else "atq_clic" if "UI:N" not in vector else "atq_solo"


def cambios(antes: dict[str, Any], ahora: dict[str, Any]) -> dict[str, list[str]]:
    a, b = ({v["cve"] for v in r["confirmadas"]} for r in (antes, ahora))
    otras = {v["cve"] for v in ahora.get("otro_nucleo", [])}          # siguen ahí, en el núcleo que no corre: no se corrigieron
    return {"corregidas": sorted(a - b - otras), "nuevas": sorted(b - a), "siguen": sorted(a & b)}
