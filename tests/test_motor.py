"""python -m unittest"""
import functools
import os
import ssl
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from prestrike import motor as c
from prestrike.informe import estado


def arreglo(build, kb, tipo="win", caliente=False):
    return [build, kb, tipo, caliente]


def falla(cve, titulo, *arreglos, mes=0, explotada=False):
    return {"cve": cve, "titulo": titulo, "cvss": 8.0, "vector": "", "explotada": explotada, "mes": mes, "arreglos": list(arreglos)}


DEBIAN = b'''{"curl": {"CVE-2026-6": {"scope": "remote", "releases": {"bookworm": {"status": "resolved", "fixed_version": "7.88.1-10+deb12u9", "urgency": "low"}}},
  "CVE-2026-8": {"releases": {"bookworm": {"status": "open", "urgency": "low"}}}, "CVE-2026-9": {"releases": {"bookworm": {"status": "open", "urgency": "unimportant"}}},
  "CVE-2026-10": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "low"}}}},
 "linux": {"CVE-2026-1": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "6.1.140-1", "urgency": "high"}}}}}'''
LISTAS = {
    "desde": "2026-Jan", "hasta": "2026-Dec", "kev": ["CVE-2026-1"], "epss": {"CVE-2026-6": 0.4}, "actualizadas": "2026-12-24T10:00:00",
    "msrc": [falla("CVE-2026-1", "Windows Kernel", arreglo("10.0.17763.900", "10")),
             falla("CVE-2026-2", "Internet Information Services", arreglo("10.0.17763.950", "11")),
             falla("CVE-2026-3", "Windows Kernel", arreglo("10.0.26100.500", "12"), arreglo("10.0.26100.400", "13", caliente=True)),
             falla("CVE-2026-4", "SQL Server", arreglo("15.0.2200.1", "20", "sql"), arreglo("15.0.4500.1", "21", "sql")),
             falla("CVE-2026-5", "Windows Kernel", arreglo("6.1.7601.100", "30"), mes=-11)],
    "usn": {"avisos": {"1": ["CVE-2026-6"], "2": ["CVE-2026-7"]}, "ultimo": {"noble": 10**9, "viejo": 0},
            "paquetes": {"noble": {"curl": [["8.5.0-2ubuntu10.17", "security", "1"]], "ffmpeg": [["7:6.1.1-3ubuntu5+esm1", "esm-apps", "2"]]}, "viejo": {}}},
    "arch": c.compactar_arch([{"packages": ["vim"], "status": "Fixed", "fixed": "9.0.1225-1", "issues": ["CVE-2026-6"]}, {"packages": ["vim"], "status": "Vulnerable", "fixed": None, "issues": ["CVE-2026-7"]}]),
    "debian": c.compactar_debian(c.leer_debian(DEBIAN)),
}


def windows(compilacion, roles=(), sql=()):
    return c.revisar({"familia": "windows", "equipo": "A", "sistema": "W", "fecha": "2026-12-24T00:00:00", "compilacion": compilacion, "roles": roles and list(roles), "sql": list(sql)}, LISTAS)


def linux(id_, **mas):
    return c.revisar({"familia": "linux", "equipo": "L", "sistema": "X", "fecha": "2026-12-24T00:00:00", "id": id_, **mas}, LISTAS)


def cves(lista):
    return [v["cve"] for v in lista]


class Pruebas(unittest.TestCase):
    def test_debian_compara_por_origen_y_dice_lo_que_no_miro(self):
        for version, nucleo, esperadas in (("7.88.1-10+deb12u8", "6.1.139-1", ["CVE-2026-1", "CVE-2026-6"]), ("7.88.1-10+deb12u9", "6.1.140-1", [])):
            r = linux("debian", por_origen="si", codigo="bookworm", paquetes=[f"ii |curl|{version}", f"ii |linux|{nucleo}"])
            self.assertEqual((cves(r["confirmadas"]), r["sin_parche"], r["sin_confirmar"]), (esperadas, 1, []))
        r = linux("debian", por_origen="si", codigo="bookworm", proxmox="8.4.1", paquetes=["ii |pve-manager|8.4.1"])
        self.assertEqual(r["sin_confirmar"], [("proxmox_propio", "")])

    def test_versiones_de_debian(self):
        for menor, mayor in (("1.0~rc1-1", "1.0-1"), ("8.5.0-2ubuntu10.9", "8.5.0-2ubuntu10.17"), ("9.0", "1:1.0"), ("1.0-1", "1.0-1ubuntu1"), ("1.0-1", "1.0-1+esm1"), ("1.0a", "1.0.1")):
            self.assertLess(c.comparar_deb(menor, mayor), 0, (menor, mayor))
            self.assertGreater(c.comparar_deb(mayor, menor), 0, (mayor, menor))
        self.assertEqual(c.comparar_deb("1:2.0-1", "1:2.0-1"), 0)

    def test_windows_atrasado_y_al_dia(self):
        r = windows("17763.800", ["Web-Server"])
        self.assertEqual(cves(r["confirmadas"]), ["CVE-2026-1", "CVE-2026-2"])
        self.assertTrue(r["confirmadas"][0]["explotada"])
        self.assertEqual(r["instalar"], [{"donde": "Windows", "kb": "KB11"}])
        self.assertEqual(windows("17763.950", ["Web-Server"])["confirmadas"], [])

    def test_sin_el_rol_no_se_confirma_y_sin_saberlo_si(self):
        self.assertEqual(cves(windows("17763.910", ["DNS"])["sin_rol"]), ["CVE-2026-2"])
        self.assertEqual(cves(windows("17763.910", None)["confirmadas"]), ["CVE-2026-2"])

    def test_parche_en_caliente_queda_dudoso(self):
        self.assertEqual(cves(windows("26100.450")["dudosas"]), ["CVE-2026-3"])
        self.assertEqual(cves(windows("26100.350")["confirmadas"]), ["CVE-2026-3"])

    def test_sql_compara_dentro_de_su_rama(self):
        for version, faltan in (("15.0.4100.1", ["CVE-2026-4"]), ("15.0.4500.1", []), ("15.0.2200.1", []), ("15.0.2100.1", ["CVE-2026-4"])):
            r = windows("17763.950", ["X"], [{"instancia": "I", "version": version}])
            self.assertEqual(cves(r["confirmadas"]), faltan, version)

    def test_sql_2016_no_mezcla_sus_dos_caminos(self):
        self.assertNotEqual(c._rama_sql((13, 0, 6400, 1)), c._rama_sql((13, 0, 7000, 1)))
        self.assertEqual(c._rama_sql((17, 0, 4006, 2)), c._rama_sql((17, 0, 5075, 4)))

    def test_probabilidad_de_ataque(self):
        self.assertEqual(c.compactar_epss("#modelo\ncve,epss,percentile\nCVE-2026-6,0.4,0.9\nCVE-2026-7,0.002,0.1\n"), {"CVE-2026-6": 0.4})
        r = linux("ubuntu", codigo="noble", paquetes=["ii |curl|8.5.0-2ubuntu10.16"])
        self.assertEqual((r["confirmadas"][0]["epss"], estado(r)), (0.4, "alto"))

    def test_fuera_de_soporte_nunca_figura_sano(self):
        self.assertTrue(windows("7601.200")["sin_confirmar"])
        self.assertTrue(windows("9999.1")["sin_confirmar"])
        self.assertTrue(linux("ubuntu", codigo="viejo", paquetes=[])["sin_confirmar"])
        self.assertTrue(linux("debian")["sin_confirmar"])
        self.assertTrue(linux("debian", por_origen="si", codigo="buster", paquetes=["ii |curl|1"])["sin_confirmar"])
        self.assertTrue(linux("ol", version="9.4", consulta="1", avisos=[])["sin_confirmar"])
        r = linux("ol", version="10.3", consulta="0", repos_caidos="roto, otro", avisos=["CVE-2026-8 Critical/Sec. openssl-1:3.0.7-28.el9.x86_64"])
        self.assertEqual((cves(r["confirmadas"]), r["sin_confirmar"]), (["CVE-2026-8"], [("repos_caidos", "roto, otro")]))
        self.assertTrue(linux("rhel", version="7.9", consulta="0", avisos=[])["sin_confirmar"])
        self.assertTrue(linux("centos", version="8", consulta="0", avisos=[])["sin_confirmar"])

    def test_ubuntu_separa_lo_pago(self):
        r = linux("ubuntu", codigo="noble", paquetes=["ii |curl|8.5.0-2ubuntu10.16", "ii |ffmpeg|7:6.1.1-3ubuntu5"])
        self.assertEqual((cves(r["confirmadas"]), cves(r["pago"])), (["CVE-2026-6"], ["CVE-2026-7"]))

    def test_ubuntu_compara_el_nucleo_que_corre(self):
        def b(v): return {"version": v}
        usn = c.compactar_usn({"9": {"cves": ["CVE-2026-1"], "timestamp": 1, "releases": {"noble": {"allbinaries": {
            "linux-image-6.8.0-60-generic": b("6.8.0-60.63"), "linux-image-6.8.0-1010-aws": b("6.8.0-1010.11"), "linux-generic": b("6.8.0-60.63"), "bpftool": b("7.4.0+6.8.0-60.63")}}}}})
        def r(corre, *otros):
            paquetes = [f"ii |{n}|{v}" for n, v in (("bpftool", "7.4.0+6.8.0-50.51"), *otros)]
            return c.revisar({"familia": "linux", "equipo": "L", "sistema": "X", "fecha": "2026-12-24T00:00:00", "id": "ubuntu", "codigo": "noble", "nucleo": corre, "paquetes": paquetes}, LISTAS | {"usn": usn})
        viejo, nuevo = ("linux-image-6.8.0-50-generic", "6.8.0-50.51"), ("linux-image-6.8.0-60-generic", "6.8.0-60.63")
        atrasado, sin_reiniciar, al_dia = r("6.8.0-50-generic", viejo, ("linux-generic", "6.8.0-50.51")), r("6.8.0-50-generic", viejo, nuevo), r("6.8.0-60-generic", viejo, nuevo)
        self.assertEqual([(v["cve"], v["donde"]) for v in atrasado["confirmadas"]], [("CVE-2026-1", viejo[0])])
        self.assertTrue(atrasado["instalar"])
        self.assertEqual((cves(sin_reiniciar["confirmadas"]), sin_reiniciar["instalar"]), (["CVE-2026-1"], []))          # ya está instalado: solo falta reiniciar
        self.assertEqual(al_dia["confirmadas"], [])
        self.assertEqual(cves(r("6.6.87-microsoft")["confirmadas"]), ["CVE-2026-1"])          # sin el núcleo a la vista, no se descarta nada

    def test_oracle_cuenta_el_nucleo_que_corre(self):
        avisos = ["CVE-2026-1 Important/Sec. kernel-core-6.12.0-264.el10.x86_64", "CVE-2026-8 Important/Sec. kernel-6.12.0-264.el10.x86_64", "CVE-2026-8 Important/Sec. kernel-uek-6.12.0-209.el10uek.x86_64"]
        for nucleo, faltan, otras in (("6.12.0-200.el10uek.x86_64", ["CVE-2026-8"], ["CVE-2026-1"]), ("6.12.0-200.el10.x86_64", ["CVE-2026-1", "CVE-2026-8"], [])):
            r = linux("ol", version="10.3", consulta="0", nucleo=nucleo, avisos=avisos)
            self.assertEqual((cves(r["confirmadas"]), cves(r["otro_nucleo"]), r["instalar"][0]["n"]), (faltan, otras, 3))
        self.assertEqual(c.cambios(r, linux("ol", version="10.3", consulta="0", nucleo="6.12.0-200.el10uek.x86_64", avisos=avisos))["corregidas"], [])          # cambió de núcleo, no se corrigió

    def test_red_hat(self):
        r = linux("ol", version="9.4", consulta="0", avisos=["CVE-2026-8 Critical/Sec. openssl-libs-1:3.0.7-28.el9.x86_64", "CVE-2026-8 Critical/Sec. openssl-1:3.0.7-28.el9.x86_64"])
        self.assertEqual((cves(r["confirmadas"]), r["confirmadas"][0]["donde"]), (["CVE-2026-8"], "openssl-libs"))

    def test_sin_avisos_publicados_no_figura_sano(self):
        claves = lambda r: [x for x, _ in r["sin_confirmar"]]
        self.assertEqual(claves(linux("centos", version="9", consulta="0", publica_avisos="no", avisos=[])), ["sin_avisos"])
        self.assertEqual(claves(linux("fedora", version="42", consulta="0", soporte="2026-05-13", avisos=[])), ["red_hat_fuera"])
        self.assertEqual(claves(linux("amzn", version="2023", consulta="0", soporte="2029-06-30", avisos=[])), [])

    def test_fedora_muestra_los_avisos_sin_cve(self):
        r = linux("fedora", version="43", consulta="0", avisos=["CVE-2026-8 Moderate/Sec. vim-9.2.390-1.fc43", "SIN-CVE Moderate/Sec. openssl-3.2.6-4.fc43"])
        self.assertEqual((cves(r["confirmadas"]), r["sin_confirmar"], r["instalar"][0]["n"]), (["CVE-2026-8"], [("sin_numero", "openssl")], 2))

    def test_suse(self):
        r = linux("opensuse-leap", version="15.6", consulta="0", vencidos="2026-10-13", avisos=["CVE-2026-8 critical/Sec. openSUSE-SLE-15.6-2026-1 Security update for the Linux Kernel"])
        self.assertEqual((cves(r["confirmadas"]), r["confirmadas"][0]["donde"], r["sin_confirmar"]), (["CVE-2026-8"], "Linux Kernel", [("repos_vencidos", "2026-10-13")]))
        self.assertTrue(linux("sles", version="15.7", consulta="6", avisos=[])["sin_confirmar"])

    def test_arch(self):
        for version, faltan in (("9.0.1224-1", ["CVE-2026-6"]), ("9.0.1225-1", [])):
            r = linux("arch", paquetes=[f"ii |vim|{version}"])
            self.assertEqual((cves(r["confirmadas"]), r["sin_confirmar"]), (faltan, [("arch_parcial", "")]))
        orden = ["1.0rc1-1", "1.0-1", "1.0.a-1", "1.0.1-1", "1:0.1-1"]          # igual que vercmp, el de Arch
        self.assertEqual(sorted(orden, key=functools.cmp_to_key(lambda a, b: c.comparar_deb(c._de_arch(a), c._de_arch(b)))), orden)

    def test_archivo_cortado_se_rechaza(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "versiones-x.txt"
            f.write_text("formato=1\nfamilia=linux\n[paquetes]\nii |a|1\n", encoding="utf-8")
            self.assertRaises(ValueError, c.leer, f)

    def test_insiste_si_el_sitio_esta_saturado_y_dice_cual_es(self):
        def error(codigo):
            return c.urllib.error.HTTPError(c.DEBIAN, codigo, "x", {}, None)
        bien = mock.MagicMock()
        bien.__enter__.return_value.read.return_value, bien.__enter__.return_value.headers = b"ok", {}
        with mock.patch.object(c.time, "sleep") as espera, mock.patch.object(c.urllib.request, "urlopen", side_effect=[error(503)] * 4 + [bien]):
            self.assertEqual(c._bajar(c.DEBIAN), b"ok")
            self.assertEqual(espera.call_count, 4)
        for codigo, veces in ((503, 5), (404, 1)):
            with mock.patch.object(c.time, "sleep"), mock.patch.object(c.urllib.request, "urlopen", side_effect=error(codigo)) as abrir, self.assertRaisesRegex(OSError, "debian.org: HTTP Error"):
                c._bajar(c.DEBIAN)
            self.assertEqual(abrir.call_count, veces)

    @unittest.skipUnless(os.name == "nt", "solo en Windows")
    def test_si_a_python_le_falta_el_certificado_baja_windows(self):
        falla = urllib.error.URLError(ssl.SSLCertVerificationError("unable to get local issuer certificate"))
        with mock.patch.object(c.urllib.request, "urlopen", side_effect=falla), mock.patch.object(c, "_bajar_con_windows", return_value=b"ok") as windows:
            self.assertEqual(c._bajar(c.KEV), b"ok")
        windows.assert_called_once_with(c.KEV)

    def test_seguimiento(self):
        self.assertEqual(c.cambios(windows("17763.800", ["Web-Server"]), windows("17763.910", ["Web-Server"])),
                         {"corregidas": ["CVE-2026-1"], "nuevas": [], "siguen": ["CVE-2026-2"]})


if __name__ == "__main__":
    unittest.main()
