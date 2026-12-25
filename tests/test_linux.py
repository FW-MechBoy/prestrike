import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from prestrike import __main__ as comando
from prestrike import linux, motor

RESPUESTA = "Hola\nformato=1\nfamilia=linux\nequipo=web\nfecha=2026-12-24T10:00:00\nsistema=Ubuntu 24.04\nid=ubuntu\ncodigo=noble\n[paquetes]\nii |bash|5\n[fin]\n"


class Pruebas(unittest.TestCase):
    def setUp(self):
        for parche in (mock.patch.object(linux, "_existe", return_value=True), mock.patch.object(linux, "_contesta", return_value="SSH-2.0-OpenSSH_8.7"), mock.patch.dict("os.environ", {"USERDNSDOMAIN": ""})):
            parche.start()
            self.addCleanup(parche.stop)

    def leer(self, contesta, equipos, usuario="ana", clave="secreta", juntos=1):
        vistos, ordenes = [], []

        def correr(orden, **k):
            ordenes.append((orden, k["env"]))
            salida, error = contesta(orden[-2])
            return subprocess.CompletedProcess(orden, 0, salida.encode(), error.encode())
        with tempfile.TemporaryDirectory() as d, mock.patch("shutil.which", return_value="ssh"), mock.patch("subprocess.run", correr), mock.patch.object(linux, "A_LA_VEZ", juntos):
            linux.leer(equipos, linux.Acceso([], usuario, clave), Path(d), lambda e, m: vistos.append((e, m)))
            datos = {s["equipo"]: s for s in map(motor.leer, Path(d).glob("versiones-*"))}
        return vistos, datos, ordenes

    def test_cada_uno_queda_leido_o_con_su_motivo(self):
        respuestas = {"10.0.0.1": (RESPUESTA, ""), "10.0.0.2": (RESPUESTA, ""), "ad.local": (RESPUESTA, ""), "10.0.0.3": ("", "ana@x: Permission denied (password)."),
                      "10.0.0.4": ("", "Connection timed out"), "10.0.0.5": (RESPUESTA[:-6], ""), "10.0.0.6": ("", "REMOTE HOST IDENTIFICATION HAS CHANGED!")}
        vistos, datos, ordenes = self.leer(respuestas.get, [("AD" if x == "ad.local" else "", x, "Linux") for x in respuestas])
        self.assertEqual(vistos, [("web", ""), ("web (10.0.0.2)", ""), ("AD", ""), ("10.0.0.3", "rechazo"), ("10.0.0.4", "red"), ("web (10.0.0.5)", "red"), ("10.0.0.6", "huella")])
        self.assertEqual(datos.keys(), {e for e, _ in vistos})
        self.assertEqual({motor.revisar(datos[e], {"kev": [], "epss": {}, "usn": {"paquetes": {"noble": {}}, "ultimo": {"noble": 1}}})["sin_confirmar"] == [] for e, m in vistos if not m}, {True})
        self.assertFalse([o for o, _ in ordenes if "secreta" in " ".join(o)])          # la contraseña no va en la línea de comandos

    def test_con_la_contrasena_mal_deja_de_probar(self):
        vistos, _, ordenes = self.leer(lambda _: ("", "Permission denied"), [("", f"10.0.0.{i}", "") for i in range(6)])
        self.assertEqual((len(ordenes), [m for _, m in vistos]), (2, ["permiso"] * 2 + ["clave"] * 4))

    def test_con_la_contrasena_buena_dice_quien_rechaza_la_cuenta(self):
        with mock.patch.object(linux, "_contesta", lambda d, _: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" if d == "b" else "SSH-2.0-OpenSSH_8.7"):
            vistos, datos, _ = self.leer(lambda d: (RESPUESTA, "") if d == "a" else ("", "Permission denied"), [(x, x, "") for x in "abc"])
        self.assertEqual((vistos, datos["b"]["rechazo"]), ([("a", ""), ("b", "rechazo"), ("c", "rechazo")], "si"))

    def test_el_nombre_que_el_dominio_corto_se_busca_entero(self):
        en_dns = [("servidor-de-reportes.lab.local", "10.0.0.1"), ("servidor-de-dos-a.lab.local", "10.0.0.2"), ("servidor-de-dos-b.lab.local", "10.0.0.3")]
        cuentas = [("SERVIDOR-DE-REP", "SERVIDOR-DE-REP", "pc-linux-gnu"), ("SERVIDOR-DE-DOS", "x.lab.local", ""), ("LX", "lx.lab.local", "")]
        self.assertEqual(linux.completar(cuentas, en_dns), ([("servidor-de-reportes", "servidor-de-reportes.lab.local", "pc-linux-gnu"), *cuentas[1:]], {"servidor-de-reportes.lab.local"}))

    def test_un_nombre_que_no_existe_no_figura_apagado(self):
        with mock.patch.object(linux, "_existe", return_value=False), tempfile.TemporaryDirectory() as d:
            linux.leer([("LX", "lx.lab.local", "pc-linux-gnu")], linux.Acceso(), Path(d), lambda e, m: self.assertEqual(m, "nombre"))
            self.assertIn('"sistema": "Linux"', next(Path(d).glob("versiones-*")).read_text(encoding="utf-8"))

    def test_el_usuario_corto_se_prueba_tambien_con_su_dominio(self):
        with mock.patch.dict("os.environ", {"USERNAME": "admin", "USERDNSDOMAIN": "LAB.LOCAL"}):
            usados = []

            def correr(orden, **k):
                usados.append((orden[orden.index("-l") + 1], "PRESTRIKE_CLAVE" in k["env"]))
                bien = usados[-1] == ("ana@lab.local", True)
                return subprocess.CompletedProcess(orden, 0, RESPUESTA.encode() if bien else b"", b"" if bien else b"Permission denied (password).")
            with tempfile.TemporaryDirectory() as d, mock.patch("shutil.which", return_value="ssh"), mock.patch("subprocess.run", correr):
                linux.leer([("LX", "lx.lab.local", "")], linux.Acceso([], "ana", "secreta"), Path(d), lambda e, m: self.assertEqual(m, ""))
                diagnostico = (Path(d) / "diagnostico.txt").read_text(encoding="utf-8")
        self.assertEqual(usados, [("admin@lab.local", False), ("admin", False), ("ana@lab.local", True)])
        self.assertIn("LX | lx.lab.local | Linux | leido | SSH: admin@lab.local: Permission denied (password). / admin: Permission denied (password). / ana@lab.local: entro", diagnostico)
        self.assertNotIn("secreta", diagnostico)

    def test_sin_usuario_no_se_conecta_y_lo_dice(self):
        with mock.patch.dict("os.environ", {"USERDNSDOMAIN": ""}), mock.patch.object(linux, "_contesta", return_value="SSH-2.0-OpenSSH_8.7"):
            vistos, datos, ordenes = self.leer(None, [("SRV", "srv.local", "pc-linux-gnu")], usuario="")
        self.assertEqual((vistos, ordenes, datos["SRV"]["motivo"]), ([("SRV", "acceso")], [], "acceso"))

    def test_sin_usuario_usa_la_sesion_de_windows_y_si_no_mira_desde_afuera(self):
        saludos = {"unido": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "suelto": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4\r\n", "deb": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "otro": "SSH-2.0-OpenSSH_8.7", "raro": "SSH-2.0-OpenSSH_6.6 Ubuntu-1"}
        with mock.patch.dict("os.environ", {"USERNAME": "ana", "USERDNSDOMAIN": "LAB.LOCAL"}), mock.patch.object(linux, "_contesta", lambda d, _: saludos.get(d)):
            vistos, datos, ordenes = self.leer(lambda d: (RESPUESTA, "") if d == "unido" else ("", "Permission denied (publickey)."), [(d, d, "") for d in (*saludos, "apagado")], usuario="", clave="")
        self.assertEqual(dict(vistos), {"unido": "", "suelto": "afuera", "deb": "afuera", "otro": "acceso", "raro": "afuera", "apagado": "red"})
        self.assertEqual([o[o.index("-l") + 1] for o, _ in ordenes][:3], ["ana@lab.local", "ana@lab.local", "ana"])
        for orden, _ in ordenes:
            self.assertIn("PreferredAuthentications=gssapi-with-mic,publickey", orden)
            self.assertIn("BatchMode=yes", orden)
        listas = {"kev": [], "epss": {}, "usn": {"avisos": {"1": ["CVE-2024-6387"]}, "ultimo": {"noble": 1, "jammy": 1},
                  "paquetes": {"noble": {"openssh-server": [["1:9.6p1-3ubuntu13.5", "security", "1"]]}, "jammy": {"openssh-server": [["1:8.9p1-3ubuntu0.10", "security", "1"]]}}},
                  "debian": {"paquetes": {"bookworm": {"openssh": [["1:9.2p1-2+deb12u4", "CVE-2025-1"]]}}, "abiertas": {}}}
        for equipo, cves in (("suelto", ["CVE-2024-6387"]), ("deb", ["CVE-2025-1"]), ("raro", [])):
            r = motor.revisar(datos[equipo], listas)
            self.assertEqual(([v["cve"] for v in r["confirmadas"]], r["sin_confirmar"]), (cves, [("desde_afuera", "")]))

    def test_un_corte_inesperado_termina_en_2_y_avisa(self):
        for corte, avisado in ((RuntimeError("x"), 2), (None, 1)):
            nuevas = mock.patch.object(comando.Informe, "recien_llegadas", return_value=["CVE-2026-1"])
            with mock.patch("sys.argv", ["prestrike", "--avisar"]), mock.patch.object(comando, "pedir_listas", side_effect=corte), mock.patch.object(comando, "revisar", return_value=([], {})), nuevas, \
                    mock.patch.object(comando, "avisar", return_value=False) as avisar, mock.patch("sys.stdout"), mock.patch("sys.stderr"):
                self.assertEqual(comando.main(), 2)          # la segunda: Windows no aceptó el aviso
                self.assertEqual(avisar.call_args.args[1], avisado)

    def test_reconoce_los_linux_por_como_se_presentan(self):
        puertos = {("1", 22): "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", ("2", 22): "SSH-2.0-OpenSSH_for_Windows_9.5", ("2", 3389): "", ("3", 22): "SSH-2.0-Cisco-1.25", ("4", 5985): "", ("5", 22): "SSH-2.0-OpenSSH_9.9 FreeBSD-1",
                   ("6", 22): "SSH-2.0-OpenSSH_8.7"}
        with mock.patch.object(linux, "_contesta", lambda ip, puerto: puertos.get((ip, puerto))):
            self.assertEqual(linux.reconocer([(f"n{i}", str(i)) for i in range(1, 8)]), ([("n1", "n1", "Linux"), ("n6", "n6", "Linux")], ["n2", "n4"]))

    def test_revisa_solo_lo_que_encuentra_en_el_dominio_y_el_dns(self):
        vistos = []
        with mock.patch.object(comando, "buscar_en_dns", return_value=[("lx", "1"), ("w", "2")]), mock.patch.object(linux, "reconocer", return_value=([("", "lx", "Linux")], ["w"])), \
                mock.patch.object(comando, "recolectar_dominio", side_effect=lambda c, ou, leyo, sumados: ([("AD", "ad", "")], 2 + sumados)), mock.patch.object(linux, "leer") as leer:
            informe = mock.Mock()
            comando.revisar(informe, mock.Mock(carpeta=None), {}, "", Path("s"), linux.Acceso(["LX", "otro"], "ana"), lambda *x: vistos.append(x))
        self.assertEqual(leer.call_args.args[0], [("AD", "ad", ""), ("", "lx", "Linux"), ("", "otro", "Linux")])
        self.assertEqual(vistos, [("w", "fuera", 6)])

    def test_una_direccion_no_puede_ser_una_opcion(self):
        for equipos, usuario in (("-oProxyCommand=x", "a"), ("a;b $(x)", "a"), ("a", "-l")):
            with self.assertRaises(ValueError):
                linux.Acceso.desde(equipos, usuario, "")
        self.assertNotIn("secreta", repr(linux.Acceso.desde("a", "b", "secreta")))

    def test_los_del_dominio_que_no_son_windows_se_separan(self):
        salida = "[=] 4\r\n[ssh] LX|lx.local|pc-linux-gnu\r\n[ssh] -oX|y|\r\n[1/2] DC01\r\n[--] DC03|permiso\r\n1 de 2 equipos leidos.\r\n"
        proceso, vistos = mock.MagicMock(stdout=io.StringIO(salida), returncode=0), []
        proceso.__enter__.return_value = proceso
        with mock.patch("subprocess.Popen", return_value=proceso):
            r = comando.recolectar_dominio(Path("x"), "", lambda *x: vistos.append(x), 1)
        self.assertEqual((r, vistos), (([("LX", "lx.local", "pc-linux-gnu")], 5), [("DC01", "", 5), ("DC03", "permiso", 5)]))


if __name__ == "__main__":
    unittest.main()
