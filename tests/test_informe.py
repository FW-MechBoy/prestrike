import contextlib
import io
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from unittest import mock

from prestrike import __main__ as comando
from prestrike import motor
from prestrike.informe import Informe, estado
from prestrike.textos import TEXTOS, idioma_del_sistema
from prestrike.ventana import Ventana

try:
    from prestrike import consola
except ImportError:
    consola = None

from .test_motor import LISTAS, linux, windows

EJEMPLO = Path(__file__).parent.parent / "ejemplo"


class Pruebas(unittest.TestCase):
    def test_los_dos_idiomas_dicen_lo_mismo(self):
        self.assertEqual(TEXTOS["es"].keys(), TEXTOS["en"].keys())

    def test_ingles_salvo_que_el_sistema_este_en_espanol(self):
        if os.name != "nt":
            for entorno, esperado in (({"LANG": "es_AR.UTF-8"}, "es"), ({"LANG": "es_AR.UTF-8", "LC_ALL": "C"}, "en"), ({}, "en")):
                with mock.patch.dict(os.environ, entorno, clear=True):
                    self.assertEqual(idioma_del_sistema(), esperado)
        for idioma, texto in (("es", "no es un nombre"), ("en", "is not a name")):
            with mock.patch("sys.argv", ["prestrike", "--lang", idioma, "--linux", "a;b,c"]), contextlib.redirect_stderr(io.StringIO()) as dijo, self.assertRaises(SystemExit):
                comando.main()
            self.assertIn(texto, dijo.getvalue())

    def test_el_urgente_va_primero_y_lo_no_comparado_no_figura_al_dia(self):
        for idioma, t in TEXTOS.items():
            h = Informe(idioma).html("", [linux("debian"), windows("17763.950", ["X"]) | {"equipo": "SANO"}, windows("17763.800", ["X"]) | {"equipo": "MALO"}], {}, "01/2026", "2026-12-24T10:00:00")
            self.assertLess(h.index("MALO"), h.index("SANO"))
            self.assertIn(t["desconocido"], h)
            self.assertEqual(h.count(f">{t['al_dia']}<"), 3)          # solo SANO: en la tapa, en la tabla y en su ficha

    def test_lo_que_manda_el_servidor_no_puede_meter_codigo(self):
        r = linux("ubuntu", codigo="noble", paquetes=[]) | {"equipo": "<script>x</script>", "sistema": "<img src=x>"}
        h = Informe("es").html("<b>", [r], {}, "01/2026", "2026-12-24T10:00:00")
        self.assertNotIn("<script", h)
        self.assertNotIn("<img", h)

    def test_la_actualizacion_se_pregunta_siempre_salvo_programado(self):
        for programado, respuesta, horas in ((False, "", 0), (False, "s", 0), (False, "n", float("inf")), (True, None, 6)):
            with mock.patch.object(motor, "fecha_listas", return_value=datetime(2026, 12, 24)), mock.patch.object(motor, "bajar_listas") as bajar, \
                    mock.patch("builtins.input", return_value=respuesta) as pregunta, mock.patch("builtins.print"):
                comando.pedir_listas(TEXTOS["es"], programado)
            self.assertEqual((bajar.call_args.args[1], pregunta.called), (horas, not programado))

    def test_el_que_no_contesta_no_figura_sano_ni_pisa_la_revision_anterior(self):
        inf = Informe("es")
        with tempfile.TemporaryDirectory() as d:
            origen, salida = Path(d) / "o", Path(d) / "s"
            origen.mkdir()
            archivo = origen / "versiones-PC.json"
            base = {"formato": 1, "familia": "windows", "equipo": "PC", "sistema": "W"}
            for fecha, mas, estado_, anteriores in (("2026-12-01T00:00:00", {"compilacion": "17763.800"}, "urgente", 0), ("2026-12-02T00:00:00", {"sin_respuesta": True}, "sin_confirmar", 0),
                                                    ("2026-12-03T00:00:00", {"compilacion": "17763.950"}, "al_dia", 1)):
                archivo.write_text(json.dumps(base | mas | {"fecha": fecha}), encoding="utf-8")
                equipos, antes = inf.armar("", origen, LISTAS, salida)
                self.assertEqual((estado(equipos[0]), len(antes)), (estado_, anteriores))
            self.assertEqual(len(antes["PC"]["confirmadas"]), 2)          # compara con la primera, no con la que no contestó

    @unittest.skipUnless(os.name == "nt", "solo en Windows")
    def test_el_navegador_puede_abrir_el_informe_corrido_como_administrador(self):
        with tempfile.TemporaryDirectory() as tmp:
            salida = Path(tmp) / "informe"
            Informe("es").armar("", EJEMPLO, LISTAS, salida)
            permisos = subprocess.run(["icacls", str(salida / "informe.html")], capture_output=True, text=True, errors="replace", check=True).stdout
            self.assertIn(f"\\{os.environ['USERNAME']}:".lower(), permisos.lower())

    def test_avisa_solo_lo_que_recien_empezo_a_pegar(self):
        hoy = windows("17763.800")
        ayer = hoy | {"confirmadas": [v | {"explotada": False} for v in hoy["confirmadas"]]}          # ayer estaba, pero nadie la usaba
        self.assertEqual([Informe.recien_llegadas([hoy], antes) for antes in ({}, {"A": ayer}, {"A": hoy})], [["CVE-2026-1"], ["CVE-2026-1"], []])

    def test_muchos_equipos_no_llenan_la_tabla(self):
        self.assertEqual(Informe("es").quienes([str(i) for i in range(300)]), ["0", "1", "2", "3", "y 296 más"])

    @unittest.skipIf(consola is None, "sin curses")
    def test_la_terminal_muestra_lo_mismo_que_el_informe(self):
        for idioma in TEXTOS:
            inf, malo = Informe(idioma), windows("17763.800", ["X"]) | {"equipo": "MALO"}
            lineas = consola.inicio(inf, [linux("debian"), malo], 80)
            self.assertEqual([x.abre["equipo"] for x in lineas if x.abre], ["MALO", "L"])
            self.assertTrue(any("CVE-2026-1" in x.texto and "MALO" in x.texto for x in lineas))
            detalle = consola.servidor(inf, malo, None, 80)
            self.assertEqual(len(consola.filtrar(detalle, "cve-2026-1")), 1)

    @unittest.skipUnless(os.name == "nt", "solo en Windows")
    def test_la_pantalla_de_windows_se_maneja_con_el_teclado(self):
        inf, malo = Informe("es"), windows("17763.800", ["X"]) | {"equipo": "MALO"}
        teclas = iter(["/", *"MALO", "\r", "\x1b", "\xe0", "P", "\xe0", "G", "q"])
        with mock.patch("msvcrt.kbhit", return_value=True), mock.patch("msvcrt.getwch", side_effect=lambda: next(teclas)), mock.patch("sys.stdout") as salida:
            consola.ver(inf, [malo], {}, "")
        dibujado = "".join(x.args[0] for x in salida.write.call_args_list)
        self.assertIn("MALO", dibujado)
        self.assertTrue(dibujado.endswith("\033[?1049l"))          # deja la consola como estaba

    def test_la_ventana_solo_atiende_a_quien_trae_la_clave(self):
        with tempfile.TemporaryDirectory() as d:
            def revisar(bajar, alcance, acceso, ventana):
                ventana.leyo(f"{bajar} {alcance} {acceso.equipos} {acceso.usuario} {acceso.clave}", "", 1)
                Informe("es").armar("", EJEMPLO, LISTAS, Path(d) / "s")
                return Path(d) / "s" / "informe.html", 1
            v = Ventana(TEXTOS["es"], "es", "dominio", True, {"CISA": 1}, lambda: "", revisar)
            urls, vistos = [], {}

            def navegar(url):
                urls.append(url)
                def pedir(ruta, base=url, **k):
                    try:
                        with urllib.request.urlopen(urllib.request.Request(base + ruta, **k), timeout=5) as r:
                            return r.read().decode()
                    except urllib.error.HTTPError as e:
                        return e.code

                def persona():
                    vistos["sin clave"] = pedir("estado", url.rsplit("/", 2)[0] + "/otra/")
                    vistos["otro nombre"] = pedir("estado", headers={"Host": "malo.example"})
                    vistos["antes"] = pedir("informe")
                    vistos["inicio"] = pedir("")
                    pedir("revisar", data=b'{"bajar": true, "alcance": "equipo", "equipos": "-oProxyCommand=x", "usuario": "ana"}')
                    vistos["direccion mala"] = json.loads(pedir("estado"))
                    pedir("revisar", data=b'{"bajar": true, "alcance": "equipo", "equipos": "10.0.0.5, web-02", "usuario": "ana", "clave": "secreta"}')
                    for _ in range(100):
                        if json.loads(pedir("estado"))["fase"] == "listo":
                            break
                        time.sleep(0.05)
                    vistos["estado"], vistos["informe"] = json.loads(pedir("estado")), pedir("informe")
                    pedir("cerrar", data=b"")
                threading.Thread(target=persona).start()
            with mock.patch("prestrike.ventana._navegador", navegar), mock.patch("prestrike.ventana.CIERRE", 0.2), mock.patch("prestrike.ventana.RECUERDO", Path(d) / "linux.json"):
                self.assertEqual(v.abrir(), 1)
            self.assertEqual(json.loads((Path(d) / "linux.json").read_text(encoding="utf-8")), {"equipos": "10.0.0.5, web-02", "usuario": "ana", "clave": "", "comprobada": False, "solo": False})          # no se pidió recordarla
        self.assertEqual((vistos["sin clave"], vistos["otro nombre"], vistos["antes"]), (404, 404, 404))
        self.assertIn("Todo el dominio", vistos["inicio"])
        self.assertEqual((vistos["estado"]["equipos"], vistos["estado"]["error"]), ([["True equipo ['10.0.0.5', 'web-02'] ana secreta", ""]], ""))
        self.assertEqual((vistos["direccion mala"]["fase"], "-oProxyCommand" in vistos["direccion mala"]["error"]), ("inicio", True))
        self.assertIn("Volver a revisar", vistos["informe"])

    @unittest.skipUnless(os.name == "nt", "solo en Windows")
    def test_el_boton_de_los_linux_comprueba_la_contrasena_antes(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("prestrike.ventana.RECUERDO", Path(d) / "linux.json"), mock.patch("prestrike.ventana._dpapi", lambda x, _: x[::-1]), \
                mock.patch.dict("os.environ", {"USERNAME": "ana", "USERDNSDOMAIN": "LAB.LOCAL"}), mock.patch("prestrike.ventana.clave_del_dominio", lambda c: c == "buena"):
            accesos = []

            def revisar(bajar, alcance, acceso, ventana):
                accesos.append(acceso)
                ventana.equipos = [("LX", "afuera"), ("DC", ""), ("APAGADO", "red")] if len(accesos) == 1 else [("LX", "")]
                Informe("es").armar("", EJEMPLO, LISTAS, Path(d) / "s")
                return Path(d) / "s" / "informe.html", 0

            def esperar():
                while v.fase != "listo":
                    time.sleep(0.01)
            v = Ventana(TEXTOS["es"], "es", "dominio", True, {}, lambda: "", revisar)
            v.pedir(False, "", "", "", True, True)
            esperar()
            self.assertIn("Linux sin leer por dentro: 1", v._con_botones())
            self.assertIn("No se probó en ningún equipo", v.leer_linux("mala"))
            self.assertEqual(len(accesos), 1)
            self.assertEqual(v.leer_linux("buena"), "")
            esperar()
            self.assertEqual((accesos[1].usuario, accesos[1].clave, accesos[1].comprobada), ("ana", "buena", True))
            self.assertNotIn('id="leer"', v._con_botones())
            for vale, usuario in ((True, "ana"), (False, "")):          # al volver a abrir; si la cambió en el dominio, no se prueba en los Linux
                with mock.patch("prestrike.ventana.clave_del_dominio", return_value=vale):
                    v.pedir(False, "", "ana", "", True, True)
                    esperar()
                self.assertEqual((accesos[-1].usuario, accesos[-1].comprobada), (usuario, vale))

    def test_los_parches_solo_se_instalan_en_lo_que_se_reviso(self):
        pedidos, seguir = [], threading.Event()

        def instalar(direccion):
            pedidos.append(direccion)
            yield {"paso": "instalando", "n": 1, "total": 1, "actual": "KB1"}
            seguir.wait(5)
            yield {"paso": "listo", "n": 1, "total": 1, "bien": 1, "reiniciar": True, "fallas": []}

        def esperar(paso):
            for _ in range(500):
                if v.parches["SRV"]["paso"] == paso:
                    return
                time.sleep(0.01)
            self.fail(v.parches)
        v = Ventana(TEXTOS["es"], "es", "dominio", True, {}, lambda: "", mock.Mock(), instalar)
        v.parchables = {"SRV": "srv.lab.local"}
        v.instalar_en("OTRO")
        v.instalar_en("SRV")
        esperar("instalando")
        v.instalar_en("SRV")          # ya está en eso
        seguir.set()
        esperar("listo")
        self.assertEqual((pedidos, list(v.parches)), (["srv.lab.local"], ["SRV"]))

    def test_el_informe_trae_todas_y_dice_que_necesita_quien_ataca(self):
        for vector, clave in (("CVSS:3.1/AV:N/AC:L/PR:N/UI:N", "atq_solo"), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R", "atq_clic"), ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N", "atq_cuenta"),
                              ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N", "atq_dentro"), ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N", "atq_cerca"), ("", "")):
            self.assertEqual(motor.ataque(vector), clave)
        falla = windows("17763.800")["confirmadas"][0]
        r = windows("17763.800") | {"confirmadas": [falla | {"cve": f"CVE-2026-{i}", "cvss": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N"} for i in range(1000, 1040)]}
        h = Informe("es").html("", [r], {}, "01/2026", "2026-12-24T10:00:00")
        self.assertIn("Ver las 40, una por una", h)
        self.assertIn("vulnerability/CVE-2026-1039", h)
        self.assertIn("sin cuenta y sin que nadie abra nada: 40", h)

    @unittest.skipUnless(os.name == "nt", "solo en Windows")
    def test_la_contrasena_se_guarda_cifrada_y_se_olvida_si_no_sirve(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("prestrike.ventana.RECUERDO", Path(d) / "p" / "linux.json") as archivo:
            usadas = []

            def revisar(bajar, alcance, acceso, ventana):
                usadas.append(acceso.clave)
                acceso.rechazada = len(usadas) == 2
                return Path(d) / "informe.html", 0

            def correr(clave):
                v = Ventana(TEXTOS["es"], "es", "dominio", True, {}, lambda: "", revisar)
                antes = v.arranca_solo()
                v.pedir(True, "", "ana", clave, True, True)
                while v.fase != "listo":
                    time.sleep(0.01)
                return antes, v.arranca_solo()
            self.assertEqual(correr("ñandú %1&"), (False, False))
            self.assertNotIn("and", json.loads(archivo.read_text(encoding="utf-8"))["clave"])
            self.assertEqual(correr(""), (True, False))          # la segunda vez arranca sola, y esa contraseña ya no servía
            guardado = json.loads(archivo.read_text(encoding="utf-8"))
            self.assertEqual((guardado.get("clave"), guardado.get("usuario"), guardado["solo"]), (None, None, True))          # vuelve a la sesión de Windows
            self.assertEqual(correr(""), (True, False))
            self.assertEqual(usadas, ["ñandú %1&", "ñandú %1&", ""])

    def test_una_consulta_en_camino_no_anula_el_cierre(self):
        v = Ventana(TEXTOS["es"], "es", "equipo", False, {}, lambda: "", mock.Mock())
        with mock.patch("prestrike.ventana.time.monotonic", side_effect=[100, 100.2, 200, 200.2, 300, 301.5]):
            v.senal("cerrar")
            v.senal("estado")
            self.assertEqual(v.limite, 104)
            v.senal("cerrar")
            v.senal("informe")          # solo cambió de página
            self.assertGreater(v.limite, 210)
            v.senal("cerrar")
            v.senal("estado")          # la ventana sigue ahí
            self.assertGreater(v.limite, 310)

    def test_los_ejemplos_arman_el_informe(self):
        with tempfile.TemporaryDirectory() as d:
            equipos, _ = Informe("es").armar("Ejemplo", EJEMPLO, LISTAS, Path(d))
            self.assertEqual(len(equipos), 4)
            self.assertTrue((Path(d) / "informe.html").stat().st_size and (Path(d) / "detalle.csv").stat().st_size)


if __name__ == "__main__":
    unittest.main()
