"""La ventana de Windows: una página que se sirve solo a esta máquina y se abre en Edge o Chrome sin la barra del navegador.

La dirección lleva una clave al azar que cambia en cada uso, así otra página u otro usuario no puede pedirle nada. Se apaga sola al cerrar la ventana.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
import webbrowser
from collections.abc import Callable, Iterable
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .informe import CSS, MARCA
from .linux import Acceso
from .textos import explicar

RECUERDO = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "Prestrike" / "linux.json"
SIN_SENALES = 150          # segundos: con la ventana minimizada, el navegador avisa una vez por minuto
CIERRE = 4
LATIDO = "addEventListener('pagehide',()=>navigator.sendBeacon('cerrar'));"
SEGURIDAD = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
JS = """
const $=s=>document.querySelector(s),nodo=(e,c,x)=>{const n=document.createElement(e);if(c)n.className=c;if(x!==undefined)n.textContent=x;return n};
let alcance=T.alcance,trabajando=false;
function marcar(){document.querySelectorAll('[data-alcance]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.alcance===alcance))}
function dibujar(s){
  const der=$('#der');der.replaceChildren();
  for(const [f,[n,total]] of Object.entries(s.listas)){
    const listo=n>=total,fila=nodo('div','fila'),h=nodo('header');
    h.append(nodo('b','',T.fuentes[f]),s.fase==='inicio'?nodo('small','',s.fecha||T.falta):nodo('span',listo?'fv':n?'fr':'fa',listo?T.listo:total>1?n+' / '+total:T.bajando));
    const barra=nodo('div','barra'),i=nodo('i',listo?'ok':'');i.style.width=(s.fase==='inicio'?(s.fecha?100:0):100*n/total)+'%';if(s.fase==='inicio')i.className='quieta';barra.append(i);fila.append(h,barra);der.append(fila)}
  if(s.fase==='leyendo'){
    der.replaceChildren(nodo('p','leyendo',T[alcance==='dominio'?'leyendo_dominio':'leyendo_equipo']));
    const lista=nodo('div','equipos');
    for(const [q,motivo] of s.equipos){const f=nodo('div','fila'),h=nodo('header');h.append(nodo('b','',q),nodo('span',motivo?'fa':'fv',motivo?T.no_leido[motivo]:T.leido));f.append(h);lista.append(f)}
    der.append(lista);lista.scrollTop=lista.scrollHeight}
  const ocupado=s.fase==='bajando'||s.fase==='leyendo';
  $('#botones').hidden=ocupado;$('#trabajando').hidden=!ocupado;$('#trabajando b').textContent=(s.fase==='leyendo'?T.paso_2:T.paso_1)+(s.fase==='leyendo'&&s.total?' · '+s.equipos.length+' '+T.van+' '+s.total:'');
  $('#viejas').hidden=!s.fecha;$('#viejas').textContent=T.viejas+' '+s.fecha;$('#error').textContent=s.error||'';
  if(trabajando&&s.fase==='listo')location='informe';
  trabajando=ocupado}
async function mirar(){try{dibujar(await(await fetch('estado')).json())}catch{$('#error').textContent=T.cerrado}}
async function revisar(bajar){trabajando=true;$('#botones').hidden=true;await fetch('revisar',{method:'POST',body:JSON.stringify({bajar,alcance,equipos:$('#equipos').value,usuario:$('#usuario').value,clave:$('#clave').value,recordar:$('#recordar').checked,solo:!!$('#solo')?.checked})});mirar()}
document.querySelectorAll('[data-alcance]').forEach(b=>b.onclick=()=>{alcance=b.dataset.alcance;marcar()});
$('#nuevas').onclick=()=>revisar(true);$('#viejas').onclick=()=>revisar(false);marcar();if(T.solo)revisar(true);else mirar();setInterval(mirar,700);"""

JS_LINUX = """{const c=document.querySelector('#clave'),b=document.querySelector('#leer'),e=document.querySelector('#error');
b.onclick=async()=>{b.disabled=true;e.textContent='';const m=await(await fetch('linux',{method:'POST',body:JSON.stringify({clave:c.value})})).text();if(m){e.textContent=m;b.disabled=false}else location='./'};
c.onkeydown=k=>{if(k.key==='Enter')b.click()}}"""


JS_PARCHES = """{const e=document.querySelector('#parches');
e.querySelectorAll('button').forEach(b=>b.onclick=async()=>{const q=b.dataset.equipo;if(!b.dataset.seguro){b.dataset.seguro=1;b.textContent=P.seguro+' '+q;return}
b.hidden=true;await fetch('instalar',{method:'POST',body:JSON.stringify({equipo:q})});mirar()});
async function mirar(){let s;try{s=await(await fetch('parches')).json()}catch{return}
for(const f of e.querySelectorAll('.parche')){const b=f.querySelector('button'),p=s[b.dataset.equipo];if(!p)continue;const t=P.parches,fin=['listo','permiso','error'].includes(p.paso);
b.hidden=!fin||p.paso==='listo'&&!p.fallas.length;if(fin&&!b.hidden&&!f.dataset.fin){delete b.dataset.seguro;b.textContent=P.instalar}f.dataset.fin=fin?1:'';
f.querySelector('p').textContent=p.paso==='listo'?(p.total?t.listo+': '+p.bien+' '+P.van+' '+p.total+'.'+(p.fallas.length?' '+t.fallas+': '+p.fallas.join('; ')+'.':'')+(p.reiniciar?' '+t.reiniciar:''):t.nada):p.paso==='permiso'?t.permiso:p.paso==='error'?t.error+': '+p.actual:t[p.paso]+(p.n?' '+p.n+' '+P.van+' '+p.total+': '+p.actual:'')+'...'}}
mirar();setInterval(mirar,3000)}"""


def _dpapi(datos: bytes, cifrar: bool) -> bytes:
    """El cifrado de Windows por usuario: ni otra cuenta ni otra máquina lo pueden abrir."""
    import ctypes
    from ctypes import wintypes

    class Bloque(ctypes.Structure):
        _fields_ = (("largo", wintypes.DWORD), ("datos", ctypes.POINTER(ctypes.c_char)))
    entra, sale = Bloque(len(datos), ctypes.cast(ctypes.create_string_buffer(datos, len(datos)), ctypes.POINTER(ctypes.c_char))), Bloque()
    funcion = getattr(ctypes.WinDLL("crypt32", use_last_error=True), "CryptProtectData" if cifrar else "CryptUnprotectData")
    if not funcion(ctypes.byref(entra), None, None, None, None, 1, ctypes.byref(sale)):          # 1: sin ventanas de Windows
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(sale.datos, sale.largo)
    finally:
        libre = ctypes.WinDLL("kernel32").LocalFree
        libre.argtypes = (ctypes.c_void_p,)
        libre(sale.datos)


def recordado() -> dict[str, Any]:
    """El usuario de los Linux y, si se pidió, la contraseña cifrada."""
    try:
        return json.loads(RECUERDO.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def recordar(datos: dict[str, Any]) -> None:
    RECUERDO.parent.mkdir(parents=True, exist_ok=True)
    RECUERDO.write_text(json.dumps(datos), encoding="utf-8")


def clave_guardada(usuario: str) -> str:
    antes = recordado()
    try:
        return _dpapi(base64.b64decode(antes["clave"]), False).decode() if antes.get("clave") and antes["usuario"] == usuario else ""
    except (OSError, ValueError):
        return ""


def mi_cuenta() -> str:
    """La de esta sesión de Windows, si es de un dominio."""
    return os.environ.get("USERNAME", "") if os.environ.get("USERDNSDOMAIN") else ""


def clave_del_dominio(clave: str) -> bool:
    """Le pregunta al dominio, una sola vez, si es la contraseña de quien abrió esta sesión: probar una equivocada en cada Linux podría bloquear la cuenta."""
    import ctypes
    from ctypes import wintypes
    api, sesion = ctypes.WinDLL("advapi32", use_last_error=True), wintypes.HANDLE()
    api.LogonUserW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    if api.LogonUserW(mi_cuenta(), os.environ["USERDNSDOMAIN"], clave, 3, 0, ctypes.byref(sesion)):          # 3: de red, no abre nada en pantalla
        cerrar = ctypes.WinDLL("kernel32").CloseHandle
        cerrar.argtypes = (wintypes.HANDLE,)
        cerrar(sesion)
        return True
    if (error := ctypes.get_last_error()) == 1326:
        return False
    raise ctypes.WinError(error)


def pagina(t: dict[str, Any], idioma: str, alcance: str, elegir: bool, solo: bool) -> str:
    v = t["ventana"]
    opciones = "".join(f'<button data-alcance="{a}">{v[a]}</button>' for a in ("dominio", "equipo")) if elegir else ""
    datos = json.dumps(v | {"alcance": alcance, "solo": solo}, ensure_ascii=False)
    antes = recordado()
    solo_al_abrir = f'<label class="tilde"><input id="solo" type="checkbox"{" checked" if antes.get("solo", True) else ""}>{v["solo_al_abrir"]}</label>' if elegir else ""
    suma = f"""<details><summary>{v["linux"]}</summary><p>{v["linux_txt"]}</p>
<label>{v["linux_equipos"]}<textarea id="equipos" rows="1" spellcheck="false">{escape(antes.get("equipos", ""))}</textarea></label>
<div class="par"><label>{v["usuario"]}<input id="usuario" autocomplete="off" spellcheck="false" value="{escape(antes.get("usuario", ""))}"></label><label>{v["clave"]}<input id="clave" type="password" autocomplete="off" placeholder="{v["guardada"] if antes.get("clave") else ""}"></label></div>
<label class="tilde"><input id="recordar" type="checkbox" checked>{v["recordar"]}</label></details>"""
    return f"""<!doctype html><html lang="{idioma}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Prestrike</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'%3E%3Crect width='256' height='256' rx='54' fill='%230a0a0f'/%3E%3Cpath d='M128 24 218 56v72c0 54-38 87-90 106-52-19-90-52-90-106V56z' fill='%23ffe600'/%3E%3Cpath d='M152 28 82 140h40l-20 92 78-122h-44z' fill='%23fff' stroke='%230a0a0f' stroke-width='22' paint-order='stroke'/%3E%3C/svg%3E">
<style>{CSS}</style></head><body class="ventana"><main><section class="tapa"><div>{MARCA}<h1 data-t="{t["lema"]}">{t["lema"]}</h1><p>{t["lema_txt"]}</p>
<div id="botones">{f'<div class="alcance" role="group" aria-label="{v["que"]}">{opciones}</div>' if opciones else ""}<button id="nuevas" class="fuerte">{v["nuevas"]}</button><button id="viejas" hidden></button>{solo_al_abrir}{suma}</div>
<p id="trabajando" role="status" hidden><b></b></p><p id="error" role="alert"></p></div><div class="der" id="der"></div></section></main>
<script>const T={datos};{LATIDO}{JS}</script></body></html>"""


def _navegador(url: str) -> bool:
    """En una ventana propia, con Edge o Chrome. Un Windows sin ninguno de los dos usa el navegador que tenga."""
    for base in filter(None, map(os.environ.get, ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"))):
        for programa in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
            if (ruta := Path(base) / programa).exists():
                # de invitado: sin historial ni los avisos de bienvenida del navegador, que tapan la ventana
                perfil = Path(os.environ.get("LOCALAPPDATA", base)) / "Prestrike" / "ventana"
                subprocess.Popen([str(ruta), f"--app={url}", f"--user-data-dir={perfil}", "--window-size=1240,800", "--guest", "--no-first-run", "--no-default-browser-check"])
                return True
    return webbrowser.open(url)


class Ventana:
    """revisar(bajar, alcance, acceso, ventana) hace el trabajo, va contando en listas y equipos, y devuelve el informe y con qué código terminar."""

    def __init__(self, t: dict[str, Any], idioma: str, alcance: str, elegir: bool, fuentes: dict[str, int], fecha: Callable[[], str], revisar: Callable[..., tuple[Path, int]], instalar: Callable[[str], Iterable[dict[str, Any]]] = lambda _: ()) -> None:
        self.t, self.idioma, self.alcance, self.elegir, self.fuentes, self.fecha, self.revisar = t, idioma, alcance, elegir, fuentes, fecha, revisar
        self.fase, self.error, self.codigo = "inicio", "", 0
        self.listas, self.equipos, self.total = dict.fromkeys(fuentes, 0), [], 0
        self.informe: Path | None = None
        self.instalar, self.parchables, self.parches = instalar, {}, {}          # nombre y dirección de los Windows con parches pendientes, y cómo va cada instalación
        self.candado, self.limite, self.cierre, self.vista = threading.Lock(), 0.0, 0.0, False
        self.clave = secrets.token_urlsafe(24)

    def senal(self, ruta: str) -> None:
        """Mueve la hora de apagarse. Una consulta de estado que ya venía en camino al cerrar la ventana no la mantiene viva."""
        with self.candado:
            ahora, self.vista = time.monotonic(), True
            if ruta == "cerrar":          # si solo cambió de página, el pedido de la nueva llega antes de este plazo
                self.cierre, self.limite = ahora, ahora + CIERRE
            elif ruta != "estado" or ahora > self.cierre + 1:
                self.limite = ahora + SIN_SENALES

    def bajo(self, fuente: str) -> None:
        with self.candado:
            self.listas[fuente] += 1

    def leyo(self, equipo: str, motivo: str, total: int) -> None:
        self.fase, self.total = "leyendo", total
        self.equipos.append((equipo, motivo))

    def estado(self) -> dict[str, Any]:
        return {"fase": self.fase, "error": self.error, "fecha": self.fecha(), "equipos": self.equipos, "total": self.total, "listas": {f: (self.listas[f], n) for f, n in self.fuentes.items()}}

    def empezar(self, bajar: bool, alcance: str, acceso: Acceso) -> None:
        with self.candado:
            if self.fase in ("bajando", "leyendo"):
                return
            self.fase, self.error, self.equipos, self.total, self.listas = "bajando" if bajar else "leyendo", "", [], 0, dict.fromkeys(self.fuentes, 0)
        threading.Thread(target=self._trabajar, args=(bajar, alcance, acceso), daemon=True).start()

    def arranca_solo(self) -> bool:
        """Al abrir, si la última vez se pidió. Al volver del informe, no."""
        return self.fase == "inicio" and not self.error and self.elegir and self.alcance == "dominio" and bool(recordado().get("solo"))

    def pedir(self, bajar: bool, equipos: str, usuario: str, clave: str, guardar: bool, solo: bool, comprobada: bool = False) -> None:
        try:
            acceso = Acceso.desde(equipos, usuario, clave or clave_guardada(usuario.strip()))
        except ValueError as e:
            self.error = explicar(self.t, e)
            return
        acceso.comprobada = comprobada
        if not clave and acceso.clave and recordado().get("comprobada"):          # la guardada: puede haber cambiado en el dominio
            try:
                acceso.comprobada = clave_del_dominio(acceso.clave)
            except OSError:
                pass
            if not acceso.comprobada:
                acceso.usuario = acceso.clave = ""
        cifrada = base64.b64encode(_dpapi(acceso.clave.encode(), True)).decode() if guardar and acceso.clave and os.name == "nt" else ""
        recordar({"equipos": equipos, "usuario": acceso.usuario, "clave": cifrada, "comprobada": acceso.comprobada, "solo": solo and self.alcance == "dominio"})
        self.empezar(bajar, self.alcance, acceso)

    def leer_linux(self, clave: str) -> str:
        """El botón del informe: vuelve a leer con la cuenta de esta sesión. Devuelve qué decir si no se puede."""
        v, antes = self.t["ventana"], recordado()
        try:
            if not clave or not clave_del_dominio(clave):
                return v["clave_mal"]
        except OSError as e:
            return str(e)
        self.pedir(False, antes.get("equipos", ""), mi_cuenta(), clave, True, bool(antes.get("solo", True)), True)
        return self.error

    def instalar_en(self, equipo: str) -> None:
        """Solo en los que la última revisión leyó y encontró atrasados, y de a una instalación por equipo."""
        with self.candado:
            if equipo not in self.parchables or self.parches.get(equipo, {}).get("paso", "listo") not in ("listo", "permiso", "error"):
                return
            self.parches[equipo] = {"paso": "pedido"}
        threading.Thread(target=self._instalar, args=(equipo, self.parchables[equipo]), daemon=True).start()

    def _instalar(self, equipo: str, direccion: str) -> None:
        try:
            for paso in self.instalar(direccion):
                self.parches[equipo] = paso
        except Exception as e:  # noqa: BLE001 - la persona solo ve la ventana: cualquier falla se dice ahí
            self.parches[equipo] = {"paso": "error", "actual": str(e)}
        if self.parches[equipo]["paso"] not in ("listo", "permiso", "error"):
            self.parches[equipo] = {"paso": "error", "actual": ""}

    def _trabajar(self, bajar: bool, alcance: str, acceso: Acceso) -> None:
        try:
            self.informe, self.codigo = self.revisar(bajar, alcance, acceso, self)
            if acceso.rechazada:          # repetirla en cada apertura podría bloquear la cuenta
                recordar({k: v for k, v in recordado().items() if k not in ("clave", "usuario")})
            self.fase = "listo"
        except Exception as e:  # noqa: BLE001 - la persona solo ve la ventana: cualquier falla se dice ahí
            self.error, self.codigo, self.fase = self.t["error"].format(e=explicar(self.t, e)), 2, "inicio"

    def _con_botones(self) -> str:
        v = self.t["ventana"]
        diagnostico = f'<a href="diagnostico.txt" download>{v["diagnostico"]}</a>' if self.informe and self.informe.with_name("diagnostico.txt").exists() else ""
        faltan = sum(m in ("acceso", "permiso", "clave", "afuera") for _, m in self.equipos)
        linux = f"""<details open><summary>{v["por_dentro"].format(n=faltan)}</summary><p>{v["por_dentro_txt"].format(cuenta=escape(mi_cuenta()))}</p>
<label>{v["clave_windows"]}<input id="clave" type="password" autocomplete="off"></label><button id="leer" class="fuerte">{v["leer_linux"]}</button><p id="error" role="alert"></p></details>
<script>{JS_LINUX}</script>""" if faltan and mi_cuenta() and self.alcance == "dominio" else ""
        filas = "".join(f'<div class="fila parche"><b>{escape(q)}</b><button data-equipo="{escape(q)}">{v["instalar"]}</button><p role="status"></p></div>' for q in self.parchables)
        datos = json.dumps({k: v[k] for k in ("seguro", "instalar", "van", "parches")}, ensure_ascii=False)
        parches = f'<details id="parches" open><summary>{v["instalar_parches"].format(n=len(self.parchables))}</summary><p>{v["instalar_parches_txt"]}</p><div class="equipos">{filas}</div></details><script>const P={datos};{JS_PARCHES}</script>' if filas else ""
        extra = f'{linux}{parches}<nav class="otra"><a href="./">{v["otra"]}</a><a href="detalle.csv" download>{v["detalle"]}</a>{diagnostico}</nav><script>{LATIDO}setInterval(()=>fetch("estado").catch(()=>0),2000);fetch("estado")</script></div>\n<div class="der">'
        return self.informe.read_text(encoding="utf-8").replace('</div>\n<div class="der">', extra, 1) if self.informe else ""

    def _pedidos(self) -> type[BaseHTTPRequestHandler]:
        ventana = self

        class Pedidos(BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None:
                pass

            def _ruta(self) -> str | None:
                """Solo a quien trae la clave y llama por la dirección local."""
                _, clave, *resto = (*self.path.split("/", 2), "")
                propio = self.headers.get("Host") == f"127.0.0.1:{self.server.server_address[1]}"
                if not propio or not secrets.compare_digest(clave.encode(), ventana.clave.encode()):
                    self.send_error(404)
                    return None
                ventana.senal(resto[0])
                return resto[0]

            def _contestar(self, cuerpo: str | bytes, tipo: str) -> None:
                datos = cuerpo.encode() if isinstance(cuerpo, str) else cuerpo
                self.send_response(200)
                for k, v in (("Content-Type", tipo), ("Content-Length", str(len(datos))), ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"),
                             ("X-Content-Type-Options", "nosniff"), ("Content-Security-Policy", SEGURIDAD)):
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(datos)

            def do_GET(self) -> None:
                ruta = self._ruta()
                if ruta == "":
                    self._contestar(pagina(ventana.t, ventana.idioma, ventana.alcance, ventana.elegir, ventana.arranca_solo()), "text/html; charset=utf-8")
                elif ruta == "estado":
                    self._contestar(json.dumps(ventana.estado()), "application/json")
                elif ruta == "parches":
                    self._contestar(json.dumps(ventana.parches), "application/json")
                elif ruta == "informe" and ventana.informe:
                    self._contestar(ventana._con_botones(), "text/html; charset=utf-8")
                elif ruta == "detalle.csv" and ventana.informe:
                    self._contestar(ventana.informe.with_name("detalle.csv").read_bytes(), "text/csv; charset=utf-8")
                elif ruta == "diagnostico.txt" and ventana.informe and (archivo := ventana.informe.with_name(ruta)).exists():
                    self._contestar(archivo.read_bytes(), "text/plain; charset=utf-8")
                elif ruta is not None:
                    self.send_error(404)

            def do_POST(self) -> None:
                ruta = self._ruta()
                if ruta is None:
                    return
                cuerpo = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 50_000))
                if ruta == "revisar":
                    pedido = json.loads(cuerpo)
                    ventana.alcance = pedido["alcance"] if ventana.elegir and pedido["alcance"] in ("dominio", "equipo") else ventana.alcance
                    ventana.pedir(bool(pedido["bajar"]), pedido.get("equipos", ""), pedido.get("usuario", ""), pedido.get("clave", ""), bool(pedido.get("recordar")), bool(pedido.get("solo")))
                if ruta == "instalar":
                    ventana.instalar_en(json.loads(cuerpo)["equipo"])
                self._contestar(ventana.leer_linux(json.loads(cuerpo)["clave"]) if ruta == "linux" else "", "text/plain; charset=utf-8")

        return Pedidos

    def abrir(self) -> int:
        servidor = ThreadingHTTPServer(("127.0.0.1", 0), self._pedidos())
        servidor.daemon_threads = True
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{servidor.server_address[1]}/{self.clave}/"
        _navegador(url)
        self.limite = time.monotonic() + 25
        segundo_intento = False
        while time.monotonic() < self.limite:
            time.sleep(0.3)
            if not self.vista and not segundo_intento and time.monotonic() > self.limite - 5:          # la ventana propia no abrió
                segundo_intento, self.limite = True, time.monotonic() + 60
                webbrowser.open(url)
        servidor.shutdown()
        servidor.server_close()
        return self.codigo if self.vista else 2

