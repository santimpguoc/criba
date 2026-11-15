"""Comparación opcional con vulners (C07). Los XML son SINTÉTICOS, con la estructura comprobada el 15/11/2026
en un escaneo real (Nmap 7.993). Ninguna prueba sale a Internet."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

import aislar  # noqa: F401
from criba.escaneo import leer_xml_nmap
from criba.evaluadores import Contexto, evaluar_control
from criba.matriz import cargar_matriz
from criba.vulnerabilidades import consultar_fichero, cargar_equivalencias
from criba.vulners import comando_vulners, leer_xml_vulners, puertos_vulners_de
from test_vulnerabilidades import AHORA, FTP, MQTT, NGINX, SSH, crear_base, tcp

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = cargar_matriz(str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"))
EQUIV = cargar_equivalencias(RAIZ / "catalogos")


def entrada(ident, cvss="5.0", tipo="cve", exploit=False):
    return (f'<table><elem key="id">{ident}</elem><elem key="cvss">{cvss}</elem><elem key="type">{tipo}</elem>'
            f'<elem key="is_exploit">{"true" if exploit else "false"}</elem></table>')


def xml_vulners(puertos=None, host="up", exit_="success"):
    """puertos: número -> lista de entradas (None = sin salida del script)."""
    puertos = {22: [entrada("CVE-2024-6387", "8.1"), entrada("CVE-2025-99999", "6.0"),
                    entrada("PACKETSTORM:179290", "8.1", "packetstorm", True)]} if puertos is None else puertos
    cuerpo = ""
    for n, entradas in puertos.items():
        script = ("" if entradas is None else
                  f'<script id="vulners" output="..."><table key="cpe:/a:x:y:1">{"".join(entradas)}</table></script>')
        cuerpo += f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="x" method="probed"/>{script}</port>'
    return (f'<nmaprun scanner="nmap" args="nmap" start="1794550000" version="7.993">'
            f'<scaninfo type="connect" protocol="tcp" numservices="1" services="{",".join(map(str, puertos)) or "22"}"/>'
            f'<host><status state="{host}"/><ports>{cuerpo}</ports></host>'
            f'<runstats><finished exit="{exit_}"/></runstats></nmaprun>')


class LectorTest(unittest.TestCase):
    def test_lectura(self):
        e = leer_xml_vulners(xml_vulners({22: [entrada("CVE-2024-6387"), entrada("cve-2025-0001"),
                                               entrada("EDB-ID:1", tipo="exploitdb", exploit=True),
                                               entrada("PACKETSTORM:1", tipo="packetstorm", exploit=True),
                                               entrada("CVE-2024-6387; DROP", tipo="cve")],
                                          80: None}))
        self.assertTrue(e.host_arriba and e.terminado)
        self.assertEqual((e.protocolo, e.version_nmap), ("vulners", "7.993"))
        p = e.puerto(22)
        self.assertEqual((p.cves, p.exploits, p.con_datos), (frozenset({"CVE-2024-6387", "CVE-2025-0001"}), 2, True))
        self.assertEqual((e.puerto(80).cves, e.puerto(80).con_datos), (frozenset(), False))
        self.assertIsNone(e.puerto(443))

    def test_ignora_otros_scripts_y_limita_entradas(self):
        x = xml_vulners({22: [entrada("CVE-2024-0001")]}).replace(
            '<script id="vulners"', '<script id="otro" output="x"><table key="k">' + entrada("CVE-2020-0001") + '</table></script><script id="vulners"')
        self.assertEqual(leer_xml_vulners(x).puerto(22).cves, frozenset({"CVE-2024-0001"}))
        muchas = [entrada(f"CVE-2024-{i:05d}") for i in range(5100)]
        self.assertEqual(len(leer_xml_vulners(xml_vulners({22: muchas})).puerto(22).cves), 5000)

    def test_no_validos_y_estado(self):
        for malo in ("x", "<a/>", "<nmaprun/>", xml_vulners().replace("</host>", "</host><host/>")):
            with self.assertRaises(ValueError):
                leer_xml_vulners(malo)
        self.assertFalse(leer_xml_vulners(xml_vulners(host="down")).host_arriba)

    def test_puertos_y_comando(self):
        self.assertEqual(puertos_vulners_de(tcp(SSH, NGINX, MQTT)), frozenset({22, 80}))  # MQTT no tiene versión
        self.assertEqual(puertos_vulners_de(None), frozenset())
        self.assertEqual(comando_vulners("192.168.56.101", frozenset({22, 80}), "v.xml"),
                         ["nmap", "-sT", "--unprivileged", "-sV", "-p", "22,80", "--script", "vulners", "-T3", "-oX",
                          "v.xml", "192.168.56.101"])


class C07ComparacionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ruta = Path(self.tmp.name) / "nvd.sqlite"
        crear_base(self.ruta).close()

    def ev(self, esc, vulners=None, base=True):
        cons = consultar_fichero(self.ruta, esc, EQUIV, AHORA) if base else None
        r = evaluar_control(MATRIZ, "CRIBA-C07", Contexto(tcp=esc, vulns=cons,
                                                          vulners=leer_xml_vulners(vulners) if vulners else None))
        return r.resultado.estado.value, r

    def test_comparacion_por_servicio(self):
        estado, r = self.ev(tcp(SSH, FTP), xml_vulners({22: [entrada("CVE-2024-6387"), entrada("CVE-2025-99999"),
                                                             entrada("PACKETSTORM:1", tipo="packetstorm", exploit=True)],
                                                        21: None}))
        self.assertEqual(estado, "no_cumple")
        ssh, ftp = r.evidencia["servicios"]
        self.assertEqual(ssh["comparacion_vulners"], {
            "en_ambas": 1,
            "solo_en_la_copia_local": ["CVE-2019-0001", "CVE-2025-26466", "CVE-2025-32728"],
            "solo_en_vulners": ["CVE-2025-99999"],
            "referencias_a_exploits_publicos": 1,
        })
        self.assertIn("sin datos de vulners", ftp["comparacion_vulners"])
        self.assertIn("no decide el estado", r.evidencia["comparacion_en_linea"])

    def test_vulners_no_decide_el_estado(self):
        limpio = tcp(MQTT.replace("1883", "22").replace('name="mqtt"', 'name="ssh"').replace(
            "</service>", "<cpe>cpe:/a:openbsd:openssh:10.2p1</cpe></service>").replace(
            'method="probed"', 'version="10.2p1" method="probed"'))
        # la copia local no ve nada; vulners sí: sigue sin incumplimiento
        estado, r = self.ev(limpio, xml_vulners({22: [entrada("CVE-2026-0001", "9.8")]}))
        self.assertEqual(estado, "sin_evidencia_suficiente")
        self.assertEqual(r.evidencia["servicios"][0]["comparacion_vulners"]["solo_en_vulners"], ["CVE-2026-0001"])
        # y sin base local tampoco: vulners nunca sustituye a la copia local
        estado, _ = self.ev(tcp(SSH), xml_vulners(), base=False)
        self.assertEqual(estado, "sin_evidencia_suficiente")

    def test_sin_comparacion_no_aparece(self):
        _, r = self.ev(tcp(SSH))
        self.assertNotIn("comparacion_vulners", r.evidencia["servicios"][0])
        self.assertNotIn("comparacion_en_linea", r.evidencia)


if __name__ == "__main__":
    unittest.main()
