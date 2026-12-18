"""Versiones vulnerables (C07). La base de las pruebas es SINTÉTICA, con filas copiadas de la copia real de la NVD
(15/11/2026) para OpenSSH, nginx y vsftpd; los XML de Nmap también son sintéticos, con los CPE vistos en la VM."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import aislar  # noqa: F401
from criba import __main__ as cli
from criba import nvd
from criba.escaneo import leer_xml_nmap
from criba.evaluadores import Contexto, evaluar_control
from criba.i18n import fijar_idioma
from criba.matriz import cargar_matriz
from criba.vulnerabilidades import (
    CatalogoEquivalenciasInvalido, cargar_equivalencias, comparar, consultar, consultar_fichero, criterio_coincide,
    partir_cpe22, partir_version,
)

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = cargar_matriz(str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"))
EQUIV = cargar_equivalencias(RAIZ / "catalogos")
FECHA = "2026-11-14T17:25:54+00:00"
AHORA = datetime(2026, 11, 15, 9, 0, tzinfo=timezone.utc)

# (cve, parte, vendedor, producto, version, actualizacion, desde_inc, desde_exc, hasta_inc, hasta_exc, condicional)
FILAS = [
    ("CVE-2024-6387", "a", "openbsd", "openssh", "*", "*", "8.6", None, "9.8", None, 0),  # copiada de la NVD
    ("CVE-2024-6387", "a", "openbsd", "openssh", "8.5", "p1", None, None, None, None, 0),
    ("CVE-2025-26466", "a", "openbsd", "openssh", "9.6", "p1", None, None, None, None, 0),
    ("CVE-2025-26466", "a", "openbsd", "openssh", "9.6", "-", None, None, None, None, 0),
    ("CVE-2025-32728", "a", "openbsd", "openssh", "*", "*", "7.4", None, None, "10.0", 0),
    ("CVE-2000-0143", "a", "openbsd", "openssh", "*", "*", None, None, "1.2.1", None, 0),
    ("CVE-2023-0001", "a", "openbsd", "openssh", "*", "*", None, None, None, "9.7", 1),  # solo en combinación
    ("CVE-2025-26466", "a", "openbsd", "openssh", "*", "*", None, None, None, "9.7", 1),  # firme y en combinación
    ("CVE-2019-0001", "a", "openbsd", "openssh", "*", "*", None, None, None, "9.6p2", 0),  # id menor, menos grave
    ("CVE-2023-0002", "a", "openbsd", "openssh", "9.6", "p1", None, None, None, None, 0),  # rechazada
    ("CVE-2024-7347", "a", "f5", "nginx_open_source", "*", "*", "1.5.13", None, None, "1.26.2", 0),  # copiada de la NVD
    ("CVE-2023-44487", "a", "f5", "nginx", "*", "*", "1.9.5", None, "1.25.2", None, 0),  # copiada de la NVD
    ("CVE-2021-3618", "a", "vsftpd_project", "vsftpd", "3.0.3", "*", None, None, None, None, 0),
    ("CVE-2015-1419", "a", "beasts", "vsftpd", "*", "*", None, None, "3.0.5", None, 0),
]
CVES = [("CVE-2024-6387", "Modified", "HIGH", 8.1), ("CVE-2025-26466", "Analyzed", "MEDIUM", 5.9),
        ("CVE-2025-32728", "Analyzed", "MEDIUM", 4.3), ("CVE-2000-0143", "Modified", "MEDIUM", 4.6),
        ("CVE-2023-0001", "Analyzed", "LOW", 2.0), ("CVE-2023-0002", "Rejected", None, None),
        ("CVE-2024-7347", "Analyzed", "MEDIUM", 4.7), ("CVE-2021-3618", "Modified", "HIGH", 7.4),
        ("CVE-2015-1419", "Modified", "LOW", 3.0), ("CVE-2019-0001", "Analyzed", "LOW", 3.1),
        ("CVE-2023-44487", "Analyzed", "HIGH", 7.5)]


def crear_base(ruta, fecha=FECHA):
    con = nvd.abrir_base(ruta)
    con.executemany("INSERT INTO cve (id, publicado, modificado, estado, gravedad, puntuacion) VALUES (?, '', '', ?, ?, ?)", CVES)
    con.executemany("INSERT INTO afecta VALUES (?,?,?,?,?,?,?,?,?,?,?)", FILAS)
    if fecha:
        nvd._poner_meta(con, "ultima_actualizacion", fecha)
    con.commit()
    return con


def puerto(num, nombre, cpe=None, version=None, metodo="probed", estado="open", extra=None):
    c = f"<cpe>{cpe}</cpe>" if cpe else ""
    v = f' version="{version}"' if version else ""
    if extra:
        v += f' extrainfo="{extra}"'
    return (f'<port protocol="tcp" portid="{num}"><state state="{estado}"/>'
            f'<service name="{nombre}"{v} method="{metodo}" conf="10">{c}</service></port>')


def tcp(*puertos, pedidos="1-65535"):
    return leer_xml_nmap(
        f'<nmaprun scanner="nmap" args="nmap" start="1794550000" version="7.993">'
        f'<scaninfo type="connect" protocol="tcp" numservices="65535" services="{pedidos}"/>'
        f'<host><status state="up"/><ports>{"".join(puertos)}</ports></host>'
        f'<runstats><finished exit="success"/></runstats></nmaprun>')


SSH = puerto(22, "ssh", "cpe:/a:openbsd:openssh:9.6p1", "9.6p1 Ubuntu 3ubuntu13.20")
NGINX = puerto(80, "http", "cpe:/a:igor_sysoev:nginx:1.24.0", "1.24.0")
FTP = puerto(21, "ftp", "cpe:/a:vsftpd:vsftpd:3.0.5", "3.0.5")
MQTT = puerto(1883, "mqtt")


class VersionesTest(unittest.TestCase):
    def test_partir_cpe(self):
        self.assertEqual(partir_cpe22("cpe:/a:openbsd:openssh:9.6p1"), ("a", "openbsd", "openssh", "9.6p1"))
        self.assertEqual(partir_cpe22("cpe:/o:linux:linux_kernel"), ("o", "linux", "linux_kernel", ""))
        self.assertEqual(partir_cpe22("cpe:/a:Igor_Sysoev:Nginx:1.24.0"), ("a", "igor_sysoev", "nginx", "1.24.0"))
        self.assertEqual(partir_cpe22("cpe:/a:foo%3abar:app:1.0"), ("a", "foo:bar", "app", "1.0"))
        for malo in (None, "", "cpe:2.3:a:x:y:1", "cpe:/x:a:b:1", "cpe:/a::b:1", "cpe:/a:a", "cpe:/a:a:" + "b" * 600):
            self.assertIsNone(partir_cpe22(malo), malo)

    def test_partir_version(self):
        self.assertEqual(partir_version("9.6p1"), ("9.6", "p1"))
        self.assertEqual(partir_version("1.24.0"), ("1.24.0", ""))
        self.assertEqual(partir_version("2.0rc1"), ("2.0", "rc1"))
        self.assertEqual(partir_version(" 3.0.5 "), ("3.0.5", ""))
        self.assertEqual(partir_version("1.2-beta"), ("1.2-beta", ""))

    def test_comparar(self):
        menores = [("9.6", "9.8"), ("9.6p1", "9.8"), ("9.6", "9.6p1"), ("1.9", "1.10"), ("1.0rc1", "1.0"),
                   ("1.0beta", "1.0rc1"), ("1.0", "1.0.1"), ("1.24.0", "1.27.1"), ("7.4", "10.0"), ("2.0a", "2.0b"),
                   ("1.0a1", "1.0"), ("1.a", "1.0"), ("2.0a", "2.0.1")]
        for a, b in menores:
            self.assertEqual((comparar(a, b), comparar(b, a)), (-1, 1), (a, b))
        for a, b in (("9.6", "9.6"), ("1.0.0", "1.0.0"), ("V1.0", "v1.0")):
            self.assertEqual(comparar(a, b), 0, (a, b))
        self.assertEqual(comparar("1.0", "1.0a"), 1)  # "a" se trata como prelanzamiento

    def test_criterio(self):
        c = lambda *f: criterio_coincide(f, "9.6", "p1")  # noqa: E731
        self.assertTrue(c("*", "*", "8.6", None, "9.8", None))
        self.assertFalse(c("*", "*", "9.7", None, None, None))
        self.assertTrue(c("*", "*", "9.6p1", None, None, None))
        self.assertFalse(c("*", "*", None, "9.6p1", None, None))
        self.assertTrue(c("*", "*", None, None, "9.6p1", None))
        self.assertFalse(c("*", "*", None, None, None, "9.6p1"))
        self.assertTrue(c("*", "*", None, None, None, "9.7"))
        self.assertTrue(c("*", "*", None, None, None, None))  # cualquier versión
        self.assertTrue(c("9.6", "p1", None, None, None, None))
        self.assertTrue(c("9.6", "*", None, None, None, None))
        self.assertFalse(c("9.6", "-", None, None, None, None))
        self.assertFalse(c("9.6", "p2", None, None, None, None))
        self.assertFalse(c("9.5", "p1", None, None, None, None))
        self.assertFalse(c("-", "*", None, None, None, None))
        self.assertTrue(criterio_coincide(("9.6", "-", None, None, None, None), "9.6", ""))
        self.assertFalse(criterio_coincide(("-", "*", None, None, None, None), "", ""))


class EquivalenciasTest(unittest.TestCase):
    def test_catalogo_del_proyecto(self):
        self.assertEqual(EQUIV["igor_sysoev:nginx"], ("f5:nginx", "f5:nginx_open_source", "nginx:nginx"))
        self.assertIn("vsftpd_project:vsftpd", EQUIV["vsftpd:vsftpd"])

    def test_sin_fichero_y_no_validos(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(cargar_equivalencias(d), {})
            ruta = Path(d) / "vulnerabilidades" / "equivalencias_cpe.yaml"
            ruta.parent.mkdir()
            for malo in ("[", "x: 1", "equivalencias: [{nmap: a}]", "equivalencias: [{nmap: 'a:b', nvd: []}]",
                         "equivalencias: [{nmap: 'a:b', nvd: ['c']}]", "equivalencias: [{nmap: 'a b:c', nvd: ['c:d']}]",
                         "equivalencias: [{nmap: 'a:b', nvd: ['c:d:e']}]"):
                ruta.write_text(malo, encoding="utf-8")
                with self.assertRaises(CatalogoEquivalenciasInvalido, msg=malo):
                    cargar_equivalencias(d)


class ConsultaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ruta = Path(self.tmp.name) / "nvd.sqlite"
        crear_base(self.ruta).close()
        self.con = nvd.abrir_base(self.ruta, crear=False)
        self.addCleanup(self.con.close)

    def test_openssh_de_la_vm(self):
        c = consultar(self.con, tcp(SSH), EQUIV, AHORA)
        self.assertEqual((c.fecha_base, c.dias, c.total_cves_base, c.actualizada), (FECHA, 0, 11, True))
        (s,) = c.servicios
        self.assertEqual((s.numero, s.servicio, s.cpe, s.version), (22, "ssh", "cpe:/a:openbsd:openssh:9.6p1", "9.6p1"))
        # ordenadas por puntuación (no por identificador); la rechazada y la que solo es vulnerable en combinación no cuentan
        self.assertEqual([x.cve for x in s.coincidencias],
                         ["CVE-2024-6387", "CVE-2025-26466", "CVE-2025-32728", "CVE-2019-0001"])
        self.assertEqual(s.coincidencias[0].gravedad, "HIGH")
        self.assertEqual(s.condicionales, ("CVE-2023-0001",))  # CVE-2025-26466 ya es firme: no se repite
        self.assertTrue(s.aviso_distribucion)
        self.assertEqual(s.productos_nvd, ("openbsd:openssh",))

    def test_equivalencias_de_fabricante(self):
        c = consultar(self.con, tcp(NGINX, FTP), EQUIV, AHORA)
        web, ftp = c.servicios  # en el orden del XML
        # nombre antiguo (f5:nginx) y nuevo (f5:nginx_open_source) del mismo producto
        self.assertEqual([x.cve for x in web.coincidencias], ["CVE-2023-44487", "CVE-2024-7347"])
        self.assertEqual(web.productos_nvd, ("igor_sysoev:nginx", "f5:nginx", "f5:nginx_open_source", "nginx:nginx"))
        self.assertEqual([x.cve for x in ftp.coincidencias], ["CVE-2015-1419"])  # 3.0.3 no; <=3.0.5 sí
        self.assertFalse(web.aviso_distribucion)

    def test_aviso_de_distribucion_en_extrainfo(self):
        # Contraste manual del 18/12/2026: nginx de Ubuntu lleva la distribución en extrainfo, no en la versión
        nginx_ubuntu = puerto(80, "http", "cpe:/a:igor_sysoev:nginx:1.24.0", "1.24.0", extra="Ubuntu")
        (web,) = consultar(self.con, tcp(nginx_ubuntu), EQUIV, AHORA).servicios
        self.assertTrue(web.aviso_distribucion)
        self.assertEqual([x.cve for x in web.coincidencias], ["CVE-2023-44487", "CVE-2024-7347"])  # el aviso no quita nada
        # sin el catálogo, Nmap y la NVD no coinciden y no se encuentra nada
        sin = consultar(self.con, tcp(NGINX, FTP), {}, AHORA)
        self.assertEqual([s.coincidencias for s in sin.servicios], [(), ()])

    def test_servicios_sin_version_o_no_identificados(self):
        c = consultar(self.con, tcp(MQTT, puerto(23, "telnet", metodo="table"), puerto(25, "smtp", estado="closed"),
                                    puerto(8080, "http", "cpe:/a:igor_sysoev:nginx"),
                                    puerto(8443, "http", "cpe:/o:linux:linux_kernel:5.4")), EQUIV, AHORA)
        self.assertEqual([(s.numero, s.version, s.cpe) for s in c.servicios],
                         [(1883, None, None), (8080, None, None), (8443, None, None)])  # un CPE de sistema no vale

    def test_antiguedad(self):
        c = consultar(self.con, tcp(SSH), EQUIV, AHORA + timedelta(days=7))
        self.assertEqual((c.dias, c.actualizada), (7, True))
        c = consultar(self.con, tcp(SSH), EQUIV, AHORA + timedelta(days=8))
        self.assertEqual((c.dias, c.actualizada), (8, False))

    def test_fichero(self):
        self.assertIsNone(consultar_fichero(Path(self.tmp.name) / "no.sqlite", tcp(SSH), EQUIV))
        self.assertEqual(len(consultar_fichero(self.ruta, tcp(SSH), EQUIV, AHORA).servicios[0].coincidencias), 4)
        malo = Path(self.tmp.name) / "malo.sqlite"
        malo.write_text("no es una base " * 100, encoding="utf-8")
        with self.assertRaises(nvd.ErrorNvd):
            consultar_fichero(malo, tcp(SSH), EQUIV)

    def test_copia_incompleta(self):
        ruta = Path(self.tmp.name) / "a_medias.sqlite"
        crear_base(ruta, fecha=None).close()
        c = consultar_fichero(ruta, tcp(SSH), EQUIV, AHORA)
        self.assertEqual((c.fecha_base, c.dias, c.actualizada), (None, None, False))


class C07Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ruta = Path(self.tmp.name) / "nvd.sqlite"
        crear_base(self.ruta).close()

    def ev(self, esc, ahora=AHORA, base=True):
        cons = consultar_fichero(self.ruta, esc, EQUIV, ahora) if base and esc is not None else None
        r = evaluar_control(MATRIZ, "CRIBA-C07", Contexto(tcp=esc, vulns=cons))
        return r.resultado.estado.value, r.resultado.regla, r

    def test_version_vulnerable_no_cumple(self):
        estado, regla, r = self.ev(tcp(SSH, FTP, NGINX))
        self.assertEqual((estado, regla), ("no_cumple", "1"))
        ssh = next(s for s in r.evidencia["servicios"] if s["puerto"] == "22/tcp")
        self.assertEqual([c["cve"] for c in ssh["identificadores_encontrados"]],
                         ["CVE-2024-6387", "CVE-2025-26466", "CVE-2025-32728", "CVE-2019-0001"])
        self.assertEqual(ssh["total_por_gravedad"], {"HIGH": 1, "MEDIUM": 2, "LOW": 1})
        self.assertEqual(ssh["solo_vulnerables_en_combinacion"], ["CVE-2023-0001"])
        self.assertIs(ssh["posible_parche_de_distribucion"], True)
        self.assertEqual(ssh["version_detectada"], "9.6p1")
        self.assertIn(FECHA, r.evidencia["base_de_vulnerabilidades_y_fecha"])
        self.assertEqual(len(r.evidencia["limitaciones"]), 2)
        self.assertTrue(r.evidencia["fecha"])

    def test_sin_coincidencias_nunca_cumple(self):
        sin = tcp(puerto(22, "ssh", "cpe:/a:openbsd:openssh:10.2p1", "10.2p1"))
        self.assertEqual(self.ev(sin)[:2], ("sin_evidencia_suficiente", "4"))

    def test_solo_condicionales_no_es_incumplimiento(self):
        x = tcp(puerto(22, "ssh", "cpe:/a:openbsd:openssh:9.6p2", "9.6p2"))  # solo CVE-2023-0001 y rangos
        cons = consultar_fichero(self.ruta, x, EQUIV, AHORA)
        self.assertEqual([c.cve for c in cons.servicios[0].coincidencias], ["CVE-2024-6387", "CVE-2025-32728"])
        sol = tcp(puerto(22, "ssh", "cpe:/a:openbsd:openssh:9.9", "9.9"))
        self.assertEqual([c.cve for c in consultar_fichero(self.ruta, sol, EQUIV, AHORA).servicios[0].coincidencias],
                         ["CVE-2025-32728"])

    def test_precondiciones(self):
        _, regla, r = self.ev(tcp(puerto(22, "ssh", "cpe:/a:openbsd:openssh:10.2p1", "10.2p1"), MQTT))
        self.assertEqual((regla, r.resultado.precondiciones_fallidas), ("2", ("PRE-VERSION-IDENTIFICADA",)))
        sin_base = tcp(puerto(22, "ssh", "cpe:/a:openbsd:openssh:10.2p1", "10.2p1"))
        _, regla, r = self.ev(sin_base, base=False)
        self.assertEqual((regla, r.resultado.precondiciones_fallidas), ("2", ("PRE-BASE-VULN-ACTUALIZADA",)))
        self.assertIn("vulns update", r.evidencia["base_de_vulnerabilidades_y_fecha"])
        _, regla, r = self.ev(sin_base, ahora=AHORA + timedelta(days=30))
        self.assertEqual((regla, r.resultado.precondiciones_fallidas), ("2", ("PRE-BASE-VULN-ACTUALIZADA",)))

    def test_el_incumplimiento_gana_aunque_la_base_sea_antigua_o_falten_versiones(self):
        self.assertEqual(self.ev(tcp(SSH, MQTT), ahora=AHORA + timedelta(days=60))[:2], ("no_cumple", "1"))

    def test_sin_servicios_o_sin_escaneo(self):
        self.assertEqual(self.ev(tcp())[:2], ("sin_evidencia_suficiente", "0"))  # nunca cumple por ausencia
        self.assertEqual(self.ev(tcp(MQTT))[0], "sin_evidencia_suficiente")
        self.assertEqual(self.ev(None)[:2], ("sin_evidencia_suficiente", "2"))
        self.assertEqual(self.ev(tcp(SSH, pedidos="1-1000"))[:2], ("no_cumple", "1"))


class CliTest(unittest.TestCase):
    def setUp(self):
        fijar_idioma("es")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dis = Path(self.tmp.name) / "vm"
        with redirect_stdout(io.StringIO()):
            cli.main(["new-device", "vm", "--ip", "192.168.56.101", "--name", "VM", "--root", self.tmp.name])
        (self.dis / "tcp.xml").write_text(
            '<nmaprun scanner="nmap" args="nmap" start="1794550000" version="7.993">'
            '<scaninfo type="connect" protocol="tcp" numservices="65535" services="1-65535"/>'
            f'<host><status state="up"/><ports>{SSH}</ports></host><runstats><finished exit="success"/></runstats></nmaprun>',
            encoding="utf-8")
        self.base = Path(self.tmp.name) / "nvd.sqlite"

    def report(self, *extra, entorno=None):
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch.dict("os.environ", entorno or {}):
            rc = cli.main(["report", str(self.dis), *extra])
        inf = json.loads((self.dis / "informe.json").read_text(encoding="utf-8"))
        return rc, buf.getvalue(), next(c for c in inf["controles"] if c["control"] == "CRIBA-C07")

    def test_sin_base_avisa_y_queda_sin_evidencia(self):
        rc, salida, c07 = self.report()
        self.assertEqual((rc, c07["estado"]), (0, "sin_evidencia_suficiente"))
        self.assertIn("no hay copia local de la NVD", salida)
        self.assertIn("vulns update", salida)

    def test_con_base_por_variable_de_entorno(self):
        crear_base(self.base, fecha=datetime.now(timezone.utc).replace(microsecond=0).isoformat()).close()
        rc, salida, c07 = self.report(entorno={"CRIBA_NVD": str(self.base)})
        self.assertEqual((rc, c07["estado"]), (0, "no_cumple"))
        self.assertNotIn("Aviso", salida)
        self.assertEqual(c07["evidencia"]["servicios"][0]["identificadores_encontrados"][0]["cve"], "CVE-2024-6387")

    def test_base_antigua_avisa(self):
        crear_base(self.base, fecha="2026-01-01T00:00:00+00:00").close()
        rc, salida, c07 = self.report(entorno={"CRIBA_NVD": str(self.base)})
        self.assertEqual((rc, c07["estado"]), (0, "no_cumple"))
        self.assertIn("la copia local de la NVD es del 2026-01-01", salida)

    def test_base_no_valida_es_un_error(self):
        self.base.write_text("no soy una base " * 100, encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch.dict("os.environ", {"CRIBA_NVD": str(self.base)}):
            rc = cli.main(["report", str(self.dis)])
        self.assertEqual(rc, 1)
        self.assertIn("Error", buf.getvalue())

    def test_evaluate_con_nvd(self):
        crear_base(self.base, fecha=datetime.now(timezone.utc).replace(microsecond=0).isoformat()).close()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["evaluate", "--tcp", str(self.dis / "tcp.xml"), "--nvd", str(self.base)])
        res = {c["control"]: c for c in json.loads(buf.getvalue())}
        self.assertEqual((rc, res["CRIBA-C07"]["estado"]), (0, "no_cumple"))


if __name__ == "__main__":
    unittest.main()
