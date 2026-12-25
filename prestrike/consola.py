"""El informe a pantalla completa en la terminal, con flechas, buscar y entrar a cada servidor."""
from __future__ import annotations

import locale
import os
import random
import textwrap
from typing import Any, NamedTuple

from .informe import COLOR, Informe, estado
from .textos import LOGO, tramos

try:
    import curses
except ImportError:          # Windows
    from . import curses_windows as curses

MARCA = "█▓░ " if os.name == "nt" else "▰▱ "          # la letra de la consola de Windows no tiene los otros
TINTA = {"rojo": (198, curses.COLOR_MAGENTA), "celeste": (51, curses.COLOR_CYAN), "ambar": (226, curses.COLOR_YELLOW),
         "verde": (119, curses.COLOR_GREEN), "gris": (245, curses.COLOR_WHITE)}


class Linea(NamedTuple):
    partes: tuple[tuple[str, str], ...] = ()          # texto y color
    abre: dict[str, Any] | None = None                # el servidor al que se entra con ENTER

    @property
    def texto(self) -> str:
        return "".join(t for t, _ in self.partes)


def _titulo(texto: str) -> list[Linea]:
    return [Linea(), Linea(((MARCA, "rojo"), (texto.upper(), "celeste")))]


def _parrafo(texto: str, ancho: int, color: str = "", vineta: str = "") -> list[Linea]:
    return [Linea(((x, color),)) for x in textwrap.wrap(texto, max(20, ancho), initial_indent=vineta, subsequent_indent=" " * len(vineta))]


def _falla(inf: Informe, v: dict[str, Any], resto: str) -> tuple[tuple[str, str], ...]:
    riesgo = (inf.t["ataques"], "rojo") if v["explotada"] else (inf.porciento(v["epss"]), "ambar" if v["epss"] >= 0.1 else "gris")
    return (f'{v["cve"]:<17}', "celeste"), (f"{riesgo[0]:>7}  ", riesgo[1]), (resto, "")


def inicio(inf: Informe, equipos: list[dict[str, Any]], ancho: int, todas: bool = False) -> list[Linea]:
    t, largo = inf.t, max((len(r["equipo"]) for r in equipos), default=0) + 2
    salida = [Linea(tuple(p for n, k, c in inf.cifras(equipos) for p in ((inf.n(n), c if n else ""), (f" {t[k]}   ", "gris"))))]
    salida += _titulo(t["pegar"])
    pegan = inf.por_pegar(equipos)
    salida += [Linea(_falla(inf, v, f'{v["titulo"]}  [{", ".join(inf.quienes(nombres))}]')) for v, nombres in (pegan if todas else pegan[:10])] or _parrafo(t["pegar_nada"], ancho, "gris")
    if len(pegan) > 10 and not todas:
        salida += _parrafo(t["pegar_mas"].format(n=inf.n(len(pegan))), ancho, "gris")
    salida += _titulo(t["cada_uno"])
    etiqueta = max(len(t[e]) for e in COLOR) + 2
    for r in inf.ordenar(equipos):
        e = estado(r)
        salida.append(Linea(((f'{r["equipo"]:<{largo}}', ""), (f"{t[e]:<{etiqueta}}", COLOR[e]), (f'{inf.n(len(r["confirmadas"])):>7}  ', ""), (r["sistema"], "gris")), r))
    return salida


def servidor(inf: Informe, r: dict[str, Any], antes: dict[str, Any] | None, ancho: int) -> list[Linea]:
    t, e = inf.t, estado(r)
    salida = [Linea(((r["equipo"], ""), ("  ", ""), (t[e], COLOR[e]))), Linea((('  '.join(inf.ficha(r)), "gris"),)), Linea()]
    for nota in inf.notas(r, antes):
        salida += _parrafo(nota, ancho, "", "• ")
    salida += [Linea(((f'{t["comando"]}  ', "gris"), (i["comando"], "verde"))) for i in r["instalar"] if "comando" in i]
    if r["confirmadas"]:
        salida += _titulo(f'{t["confirmadas"]} ({inf.n(len(r["confirmadas"]))})')
        salida += [Linea(_falla(inf, v, f'{v["cvss"] or "":>4}  {v["parche"]:<12} {v["titulo"]}' if v["cvss"] else f'{v["parche"]}  >= {v["corregida"]}')) for v in r["confirmadas"]]
    return salida


def filtrar(lineas: list[Linea], buscado: str) -> list[Linea]:
    return [x for x in lineas if buscado.lower() in x.texto.lower()] if buscado else lineas


def _colores() -> dict[str, int]:
    if not curses.has_colors():
        return {}
    curses.use_default_colors()
    pares = {}
    for i, (nombre, (rico, basico)) in enumerate(TINTA.items(), 1):
        curses.init_pair(i, rico if curses.COLORS >= 256 else basico, -1)
        pares[nombre] = curses.color_pair(i) | (0 if nombre == "gris" else curses.A_BOLD)
    return pares


def _escribir(v: Any, y: int, x: int, partes: tuple[tuple[str, str], ...], pares: dict[str, int], extra: int = 0) -> None:
    alto, ancho = v.getmaxyx()
    for texto, color in partes:
        if not 0 <= y < alto or x >= ancho - 1:
            return
        v.addnstr(y, x, texto, ancho - 1 - x, pares.get(color, 0) | extra)
        x += len(texto)


def _pantalla(v: Any, inf: Informe, equipos: list[dict[str, Any]], antes: dict[str, dict[str, Any]], titulo: str) -> None:
    pares, t = _colores(), inf.t
    curses.set_escdelay(25)
    curses.curs_set(0)
    v.timeout(180)                                  # cada tanto redibuja, para la interferencia del logo
    abierto, buscado, fila, arriba, recordada, escribiendo = None, "", 0, 0, 0, False
    clave, lineas = None, []
    while True:
        alto, ancho = v.getmaxyx()
        if clave != (id(abierto), buscado, ancho):
            clave = (id(abierto), buscado, ancho)
            todo = servidor(inf, abierto, antes.get(abierto["equipo"]), ancho - 6) if abierto else inicio(inf, equipos, ancho - 6, bool(buscado))
            lineas = filtrar(todo, buscado) or [Linea(((t["nada_encontrado"], "gris"),))]
        grande = alto >= 24 and ancho >= 74
        cabeza = 9 if grande else 3 if alto >= 12 else 1
        visibles = max(1, alto - cabeza - 2)
        fila = max(0, min(fila, len(lineas) - 1))
        arriba = max(0, min(max(arriba, fila - visibles + 1), fila, max(0, len(lineas) - visibles)))

        v.erase()
        if grande:
            corrida = random.randrange(6) if random.random() < 0.12 else -1
            for i, texto in enumerate(LOGO):
                _escribir(v, i + 1, 2 + (2 if i == corrida else 0), tuple(tramos(texto)), pares)
            _escribir(v, 7, 2, ((titulo or t["lema"], "gris"),), pares)
        elif cabeza == 3:
            _escribir(v, 1, 2, ((" PRESTRIKE ", "ambar"),), pares, curses.A_REVERSE)
            _escribir(v, 1, 15, ((titulo or t["lema"], "gris"),), pares)
        for i, x in enumerate(lineas[arriba:arriba + visibles]):
            actual = arriba + i == fila
            _escribir(v, cabeza + i, 0, (("▌ " if actual else "  ", "rojo"), *x.partes), pares, curses.A_REVERSE if actual and x.abre else 0)
        pie = f'{t["buscar"]}{buscado}{"_" if escribiendo else ""}' if escribiendo or buscado else t["teclas"]
        _escribir(v, alto - 1, 2, ((pie, "ambar" if buscado or escribiendo else "gris"), (f"   {fila + 1}/{len(lineas)}", "gris")), pares)
        v.refresh()

        try:
            tecla = v.get_wch()
        except curses.error:                        # nadie tocó nada
            continue
        if escribiendo:
            if tecla in ("\n", "\r", curses.KEY_ENTER):
                escribiendo = False
            elif tecla == "\x1b":
                escribiendo, buscado = False, ""
            elif tecla in ("\x7f", "\b", curses.KEY_BACKSPACE):
                buscado = buscado[:-1]
            elif isinstance(tecla, str) and tecla.isprintable():
                buscado, fila = buscado + tecla, 0
        elif tecla in ("q", "Q"):
            return
        elif tecla == "/":
            escribiendo, buscado, fila = True, "", 0
        elif tecla in ("\n", "\r", curses.KEY_ENTER, curses.KEY_RIGHT) and lineas[fila].abre:
            abierto, buscado, recordada, fila, arriba = lineas[fila].abre, "", fila if not buscado else 0, 0, 0
        elif tecla in ("\x1b", "\x7f", "\b", curses.KEY_BACKSPACE, curses.KEY_LEFT):
            if buscado:
                buscado = ""
            elif abierto:
                abierto, fila = None, recordada
        else:
            fila += {curses.KEY_UP: -1, "k": -1, curses.KEY_DOWN: 1, "j": 1, curses.KEY_PPAGE: -visibles, curses.KEY_NPAGE: visibles, " ": visibles,
                     curses.KEY_HOME: -len(lineas), "g": -len(lineas), curses.KEY_END: len(lineas), "G": len(lineas)}.get(tecla, 0)


def ver(inf: Informe, equipos: list[dict[str, Any]], antes: dict[str, dict[str, Any]], titulo: str) -> None:
    if os.name != "nt":          # curses lo necesita para los acentos
        locale.setlocale(locale.LC_ALL, "")
    try:
        curses.wrapper(_pantalla, inf, equipos, antes, titulo)
    except KeyboardInterrupt:
        pass
