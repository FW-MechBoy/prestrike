"""El informe: una página HTML que se lee en pantalla o se imprime, y el detalle completo en CSV."""
from __future__ import annotations

import csv
import json
import os
import subprocess
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any

from . import motor
from .textos import TEXTOS

CSS = (Path(__file__).with_name("informe.css")).read_text(encoding="utf-8")
MARCA = ('<div class="marca"><svg viewBox="0 0 34 34" fill="none" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17 3 30 8v9c0 8-6 12-13 14C10 29 4 25 4 17V8z"/>'
         '<path d="M19.500 7.500 11 18.500h5l-2 8.500 9-12h-5.500z" fill="#0a0a0f" stroke="none"/></svg>Prestrike</div>')
VISIBLES = 5
COLOR = {"urgente": "rojo", "alto": "rojo", "faltan": "ambar", "sin_confirmar": "ambar", "revisar": "gris", "al_dia": "verde"}


def estado(r: dict[str, Any]) -> str:
    if any(v["explotada"] for v in r["confirmadas"]):
        return "urgente"
    if any(v["epss"] >= motor.RIESGO_ALTO for v in r["confirmadas"]):
        return "alto"
    if r["confirmadas"]:
        return "faltan"
    if r["sin_confirmar"]:
        return "sin_confirmar"
    return "revisar" if r["dudosas"] else "al_dia"


class Informe:
    def __init__(self, idioma: str) -> None:
        self.t = TEXTOS[idioma]
        self.idioma = idioma

    def n(self, x: int) -> str:
        return f"{x:,}".replace(",", self.t["miles"])

    def fecha(self, iso: str) -> str:
        return datetime.fromisoformat(iso).strftime(self.t["fecha"])

    def etiqueta(self, e: str) -> str:
        return f'<span class="et {COLOR[e]}">{self.t[e]}</span>'

    def ficha(self, r: dict[str, Any]) -> list[str]:
        """Sistema, versión y fecha de lectura; lo que no se sabe, no se pone."""
        entro = all(c not in motor.NO_LEIDO.values() for c, _ in r["sin_confirmar"])
        return [x for x in (r["sistema"], r["version"], self.t["leido"].format(fecha=self.fecha(r["fecha"])) if entro else "") if x]

    def acciones(self, r: dict[str, Any]) -> list[str]:
        return [self.t["instalar_ms"].format(**i) if "kb" in i else self.t["instalar_linux"].format(n=self.n(i["n"])) for i in r["instalar"]]

    def _fallas(self, r: dict[str, Any]) -> str:
        """Con puntaje (Microsoft), las más graves. Sin puntaje (Linux), los paquetes con más fallas. Las que ya se usan en ataques van siempre."""
        t, todas = self.t, r["confirmadas"]
        uso = f' <span class="et rojo">{t["ataques"]}</span>'
        if any(v["cvss"] for v in todas):
            ver = todas[:max(VISIBLES, sum(v["explotada"] for v in todas))]
            cabeza = (t["cve"], t["falla"], t["gravedad"], t["corrige"])
            filas = [(f'<code>{v["cve"]}</code>', escape(v["titulo"]) + (uso if v["explotada"] else ""), str(v["cvss"] or "-"), escape(v["parche"])) for v in ver]
            corto = len(ver) < len(todas)
        else:
            corregida, urgentes = {v["donde"]: v["corregida"] for v in todas}, {v["donde"] for v in todas if v["explotada"]}
            orden = sorted(Counter(v["donde"] for v in todas).items(), key=lambda x: (x[0] not in urgentes, -x[1]))
            ver = orden[:max(VISIBLES, len(urgentes))]
            cabeza = (t["paquete"], t["cantidad"], t["desde"])
            filas = [(escape(t["nucleo"].format(p=p) if p == "linux" or p.startswith("linux-") else p) + (uso if p in urgentes else ""), self.n(c), f"<code>{escape(corregida[p])}</code>") for p, c in ver]
            corto = len(ver) < len(orden)
        nota = f'<p class="nota">{t["mas"].format(n=self.n(len(todas)))}</p>' if corto else ""
        return self._tabla(cabeza, filas) + nota + self._todas(todas)

    def _todas(self, fallas: list[dict[str, Any]]) -> str:
        """Todas, plegadas: qué necesita quien ataca, la probabilidad de cada una y la página oficial."""
        t, microsoft = self.t, any(v["cvss"] for v in fallas)
        filas = []
        for v in fallas:
            url = ("https://msrc.microsoft.com/update-guide/vulnerability/" if microsoft else "https://nvd.nist.gov/vuln/detail/") + v["cve"]
            ataque = motor.ataque(v["vector"])
            medio = (str(v["cvss"] or "-"), t[ataque] if ataque else "-") if microsoft else (escape(v["corregida"]),)
            filas.append((f'<a href="{escape(url)}" target="_blank" rel="noreferrer"><code>{escape(v["cve"])}</code></a>', escape(v["titulo"]) + (f' <span class="et rojo">{t["ataques"]}</span>' if v["explotada"] else ""),
                          *medio, self.porciento(v["epss"]), *((escape(v["parche"]),) if microsoft else ())))
        cabeza = (t["cve"], t["falla"], t["gravedad"], t["ataque"], t["probabilidad"], t["corrige"]) if microsoft else (t["cve"], t["paquete"], t["desde"], t["probabilidad"])
        return f'<details class="todas"><summary>{t["ver_todas"].format(n=self.n(len(fallas)))}</summary>{self._tabla(cabeza, filas)}</details>'

    @staticmethod
    def _tabla(cabeza: tuple[str, ...], filas: list[tuple[str, ...]]) -> str:
        return (f'<div class="tabla"><table><thead><tr>{"".join(f"<th>{c}</th>" for c in cabeza)}</tr></thead>'
                f'<tbody>{"".join("<tr>" + "".join(f"<td>{c}</td>" for c in f) + "</tr>" for f in filas)}</tbody></table></div>')

    def porciento(self, p: float) -> str:
        return "< 1 %" if p < 0.01 else f"{p * 100:.0f} %"

    @staticmethod
    def por_pegar(equipos: list[dict[str, Any]]) -> list[tuple[dict[str, Any], list[str]]]:
        """Las CVE con más chance de usarse, de todos los servidores juntos, y en cuáles está cada una."""
        donde: dict[str, tuple[dict[str, Any], list[str]]] = {}
        for r in equipos:
            for v in r["confirmadas"]:
                if (v["explotada"] or v["epss"] >= motor.RIESGO_ALTO) and r["equipo"] not in donde.setdefault(v["cve"], (v, []))[1]:
                    donde[v["cve"]][1].append(r["equipo"])
        return sorted(donde.values(), key=lambda x: (not x[0]["explotada"], -x[0]["epss"]))

    @classmethod
    def recien_llegadas(cls, equipos: list[dict[str, Any]], antes: dict[str, dict[str, Any]]) -> list[str]:
        """Las CVE por pegar que en la revisión anterior no estaban, o estaban pero todavía no se usaban en ataques."""
        def pegan(r: dict[str, Any]) -> list[str]:
            return [v["cve"] for v, _ in cls.por_pegar([r])]
        return list(dict.fromkeys(cve for r in equipos for cve in pegan(r) if r["equipo"] not in antes or cve not in pegan(antes[r["equipo"]])))

    def quienes(self, nombres: list[str]) -> list[str]:
        return nombres if len(nombres) <= 5 else [*nombres[:4], self.t["y_mas"].format(n=self.n(len(nombres) - 4))]

    def _por_pegar(self, equipos: list[dict[str, Any]]) -> str:
        t, orden = self.t, self.por_pegar(equipos)
        if not orden:
            return f'<p>{t["pegar_nada"]}</p>'
        filas = [(f'<code>{v["cve"]}</code>', escape(v["titulo"]), self.etiqueta("urgente").replace(t["urgente"], t["ataques"]) if v["explotada"] else self.porciento(v["epss"]),
                  ", ".join(f'<span class="junto">{escape(q)}</span>' for q in self.quienes(nombres))) for v, nombres in orden[:10]]
        nota = f'<p class="nota">{t["pegar_mas"].format(n=self.n(len(orden)))}</p>' if len(orden) > 10 else ""
        return f'<p class="bajada">{t["pegar_txt"]}</p>' + self._tabla((t["cve"], t["falla"], t["probabilidad"], t["donde"]), filas) + nota

    def notas(self, r: dict[str, Any], antes: dict[str, Any] | None) -> list[str]:
        t, e, notas = self.t, estado(r), []
        if antes:
            c = motor.cambios(antes, r)
            notas.append(t["cambios"].format(fecha=self.fecha(antes["fecha"]), a=self.n(len(c["corregidas"])), b=self.n(len(c["nuevas"])), c=self.n(len(c["siguen"]))))
        if e in ("urgente", "alto"):
            notas.append(t[f"que_{e}"])
        if puntajes := [v["cvss"] for v in r["confirmadas"] if v["cvss"]]:
            grados = [sum(a <= p < b for p in puntajes) for a, b in ((9, 11), (7, 9), (0, 7))]
            notas.append(t["por_gravedad"].format(a=self.n(grados[0]), b=self.n(grados[1]), c=self.n(grados[2])))
            if solas := sum(motor.ataque(v["vector"]) == "atq_solo" for v in r["confirmadas"]):
                notas.append(t["por_red"].format(n=self.n(solas)))
        notas += [t[clave].format(donde=donde) for clave, donde in r["sin_confirmar"]] + [f"{a}." for a in self.acciones(r)]
        if r["falta_reiniciar"]:
            notas.append(t["reinicio"])
        if r["dudosas"]:
            notas.append(t["dudosas"].format(n=self.n(len(r["dudosas"])), cves=", ".join(v["cve"] for v in r["dudosas"][:3])))
        notas += [t[k].format(n=self.n(len(r[k]))) for k in ("sin_rol", "otro_nucleo", "pago") if r[k]]
        if r.get("sin_parche"):
            notas.append(t["sin_parche"].format(n=self.n(r["sin_parche"])))
        return notas

    def _equipo(self, r: dict[str, Any], antes: dict[str, Any] | None) -> str:
        t, e, notas = self.t, estado(r), self.notas(r, antes)
        comandos = "".join(f'<p class="comando"><span>{t["comando"]}</span><code>{escape(i["comando"])}</code></p>' for i in r["instalar"] if "comando" in i)
        return (f'<section class="equipo"><header><h3>{escape(r["equipo"])}</h3>{self.etiqueta(e)}</header>'
                f'<p class="gris">{" · ".join(map(escape, self.ficha(r)))}</p>'
                f'{"<ul>" + "".join(f"<li>{escape(x)}</li>" for x in notas) + "</ul>" if notas else ""}{comandos}{self._fallas(r) if r["confirmadas"] else ""}</section>')

    def _fila(self, r: dict[str, Any]) -> str:
        """Un servidor en la tapa: la versión que tiene contra la que lo corrige o, si no se comparan así, qué hacer."""
        t, windows = self.t, [v["corregida"] for v in r["confirmadas"] if v["donde"] == "Windows"]
        if windows:
            corregida = ".".join(max(windows, key=motor._num).split(".")[-2:])
            cuerpo = f'<div class="v"><div class="r"><small>{t["instalada"]}</small>{escape(r["version"])}</div><i>&lt;</i><div><small>{t["corregida"]}</small>{escape(corregida)}</div></div>'
        else:
            cuerpo = f'<p>{escape((self.acciones(r) or self.notas(r, None) or [t["nada"]])[0])}</p>'
        return f'<div class="fila"><header><b>{escape(r["equipo"])}</b>{self.etiqueta(estado(r))}</header>{cuerpo}</div>'

    @staticmethod
    def ordenar(equipos: list[dict[str, Any]]) -> list[dict[str, Any]]:
        orden = list(COLOR)
        return sorted(equipos, key=lambda r: (orden.index(estado(r)), -len(r["confirmadas"]), r["equipo"]))

    @staticmethod
    def cifras(equipos: list[dict[str, Any]]) -> tuple[tuple[int, str, str], ...]:
        """Cuántos, qué son (clave de textos.py) y de qué color."""
        distintas = {v["cve"]: v["explotada"] for r in equipos for v in r["confirmadas"]}
        return ((sum(all(c not in motor.NO_LEIDO.values() for c, _ in r["sin_confirmar"]) for r in equipos), "revisados", ""), (sum(bool(r["confirmadas"]) for r in equipos), "pendientes", "ambar"),
                (len(distintas), "confirmadas", ""), (sum(distintas.values()), "en_uso", "rojo"))

    def html(self, titulo: str, equipos: list[dict[str, Any]], antes: dict[str, dict[str, Any]], desde: str, actualizadas: str) -> str:
        t, equipos, cifras = self.t, self.ordenar(equipos), self.cifras(equipos)
        primero = [(escape(r["equipo"]), self.etiqueta(estado(r)), "<br>".join(map(escape, self.acciones(r))) or t["planificar" if r["sin_confirmar"] or r["dudosas"] else "nada"]) for r in equipos]
        hoy = datetime.now().strftime(t["fecha"])
        return f"""<!doctype html><html lang="{self.idioma}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{t["titulo"]}</title><style>{CSS}</style></head><body><main>
<section class="tapa"><div>{MARCA}<h1 data-t="{t["lema"]}">{t["lema"]}</h1><p>{t["bajada"]}</p><p class="gris">{escape(titulo) + " · " if titulo else ""}{hoy} · {t["listas_del"].format(fecha=self.fecha(actualizadas))}</p></div>
<div class="der">{"".join(self._fila(r) for r in equipos[:4])}{f'<p class="nota">{t["y_mas"].format(n=self.n(len(equipos) - 4))}</p>' if len(equipos) > 4 else ""}</div></section>
<dl class="cifras">{"".join(f'<div class="{c if n else ""}"><dd>{self.n(n)}</dd><dt>{t[k]}</dt></div>' for n, k, c in cifras)}</dl>
<h2>{t["pegar"]}</h2>{self._por_pegar(equipos)}
<h2>{t["primero"]}</h2>{self._tabla((t["servidor"], t["estado"], t["accion"]), primero)}
<h2>{t["cada_uno"]}</h2>{"".join(self._equipo(r, antes.get(r["equipo"])) for r in equipos)}
<h2>{t["antes"]}</h2><ul>{"".join(f"<li>{t[k]}</li>" for k in ("antes_1", "antes_2", "antes_3"))}</ul>
<h2>{t["alcance"]}</h2><p class="gris">{t["alcance_txt"].format(desde=desde)}</p></main></body></html>"""

    def armar(self, titulo: str, origen: Path, listas: dict[str, Any], salida: Path) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        """Devuelve lo revisado hoy y, de cada equipo que se puede comparar, la revisión anterior."""
        archivos = sorted(origen.glob("versiones-*"))
        if not archivos:
            raise ValueError(self.t["vacia"].format(ruta=origen))
        equipos = [motor.revisar(motor.leer(f), listas) for f in archivos]
        nueva = not salida.exists()
        salida.mkdir(mode=0o700, parents=True, exist_ok=True)          # dice qué le falta al servidor: solo lo lee quien lo corrió
        if nueva and os.name == "nt":          # corrido como administrador, Windows deja afuera al navegador, que abre sin ese permiso
            cuenta = f"{os.environ.get('USERDOMAIN', '.')}\\{os.environ.get('USERNAME', '')}"
            subprocess.run(["icacls", str(salida), "/grant", f"{cuenta}:(OI)(CI)F"], check=False, capture_output=True, creationflags=motor.SIN_CONSOLA)
        historia = salida / "ultima_revision.json"
        guardados = {r["equipo"]: r for r in json.loads(historia.read_text(encoding="utf-8"))} if historia.exists() else {}
        con_datos = [r for r in equipos if not motor.SIN_DATOS & {clave for clave, _ in r["sin_confirmar"]}]
        antes = {r["equipo"]: guardados[r["equipo"]] for r in con_datos if r["equipo"] in guardados and r["fecha"] > guardados[r["equipo"]]["fecha"]}
        desde = datetime.strptime(listas["desde"], "%Y-%b").strftime("%m/%Y")
        (salida / "informe.html").write_text(self.html(titulo, equipos, antes, desde, listas["actualizadas"]), encoding="utf-8")
        with (salida / "detalle.csv").open("w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(self.t["csv"])
            w.writerows([r["equipo"], v["cve"], v["titulo"], v["cvss"] or "", self.t["si"] if v["explotada"] else "", self.porciento(v["epss"]), v["parche"], v["corregida"], self.t[f"csv_{k}"]]
                        for r in equipos for k in ("confirmadas", "dudosas", "sin_rol", "otro_nucleo", "pago") for v in r[k])
        historia.write_text(json.dumps(list((guardados | {r["equipo"]: r for r in con_datos}).values()), ensure_ascii=False), encoding="utf-8")
        return equipos, antes
