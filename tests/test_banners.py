"""Captura de banners y control C09. Los XML son SINTÉTICOS, con la estructura comprobada el 14/11/2026
en un escaneo real (Nmap 7.993). Sin contrastar: un banner real con un patrón sensible."""

import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import quoteattr

from criba.banners import (
    CatalogoPatronesInvalido, _validar_patrones, cargar_catalogo_patrones, comando_banners, leer_xml_banners,
)
from criba.escaneo import leer_xml_nmap
from criba.evaluadores import Contexto, evaluar_control
from criba.matriz import cargar_matriz
from test_evaluadores import xml

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = cargar_matriz(str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"))
CAT = cargar_catalogo_patrones(RAIZ / "catalogos")
SSH = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"
CABECERAS = "\n  Server: nginx/1.24.0 (Ubuntu)\n  WWW-Authenticate: Basic realm=\"CRIBA\"\n  Set-Cookie: sid=1; path=/\n  (Request type: HEAD)\n"


def xml_banners(puertos=None, host="up", exit_="success", pedidos=None, estado="open"):
    """XML de Nmap SINTÉTICO de la captura de banners. puertos: número -> {script: texto}."""
    puertos = {22: {"banner": SSH}} if puertos is None else puertos
    cuerpo = ""
    for n, textos in puertos.items():
        scripts = "".join(f'<script id="{sid}" output={quoteattr(t)}/>' for sid, t in textos.items())
        cuerpo += (f'<port protocol="tcp" portid="{n}"><state state="{estado}"/>'
                   f'<service name="x" method="table" conf="3"/>{scripts}</port>')
    servicios = pedidos or ",".join(str(n) for n in puertos) or "1"
    return (
        f'<nmaprun scanner="nmap" args="nmap test" start="1794309119" version="7.993">'
        f'<scaninfo type="connect" protocol="tcp" numservices="1" services="{servicios}"/>'
        f'<host><status state="{host}"/><ports>{cuerpo}</ports></host>'
        f'<runstats><finished exit="{exit_}"/></runstats></nmaprun>'
    )


class LectorTest(unittest.TestCase):
    def test_lectura(self):
        e = leer_xml_banners(xml_banners({22: {"banner": SSH}, 80: {"http-headers": CABECERAS}, 1883: {}}))
        self.assertTrue(e.host_arriba and e.terminado)
        self.assertEqual((e.protocolo, e.version_nmap, e.pedidos), ("banners", "7.993", frozenset({22, 80, 1883})))
        self.assertEqual(dict(e.puerto(22).textos), {"banner": SSH})
        self.assertIn("Server: nginx", e.puerto(80).textos["http-headers"])
        self.assertEqual(dict(e.puerto(1883).textos), {})
        self.assertIsNone(e.puerto(443))

    def test_ignora_otros_scripts_textos_vacios_y_puertos_cerrados(self):
        e = leer_xml_banners(xml_banners({22: {"banner": "  ", "http-title": "password=x", "http-headers": "a"}}))
        self.assertEqual(dict(e.puerto(22).textos), {"http-headers": "a"})
        self.assertIsNone(leer_xml_banners(xml_banners(estado="closed")).puerto(22))

    def test_recorta_textos_enormes(self):
        e = leer_xml_banners(xml_banners({22: {"banner": "x" * 100_000}}))
        self.assertEqual(len(e.puerto(22).textos["banner"]), 64 * 1024)

    def test_estado_y_no_validos(self):
        self.assertFalse(leer_xml_banners(xml_banners(host="down")).host_arriba)
        self.assertFalse(leer_xml_banners(xml_banners(exit_="error")).terminado)
        for malo in ("no es xml", "<otro/>", "<nmaprun/>", xml_banners().replace("</host>", "</host><host/>"),
                     xml_banners().replace('protocol="tcp" numservices', 'protocol="udp" numservices')):
            with self.assertRaises(ValueError):
                leer_xml_banners(malo)

    def test_comando(self):
        self.assertEqual(comando_banners("192.168.1.20", frozenset({22, 80}), "s.xml"),
                         ["nmap", "-sT", "--unprivileged", "-p", "22,80", "--script", "banner,http-headers", "-T3",
                          "-oX", "s.xml", "192.168.1.20"])


class CatalogoTest(unittest.TestCase):
    def test_patrones_del_proyecto(self):
        casos = {
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE": ["clave_privada"],
            "-----BEGIN PRIVATE KEY-----": ["clave_privada"],
            "220 FTP listo. Password: admin123": ["credencial"],
            "X-Debug: user=admin;passwd=1234": ["credencial"],
            "X-Config: api_key=abcdef": ["token"],
            "X-Auth: Access-Token: zzz": ["token"],
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc": ["token_bearer"],
            "X-Path: /home/pi/app/server.py": ["ruta_interna"],
            "Error en C:\\Users\\admin\\app": ["ruta_interna"],
            "X-Wifi: ssid=MiCasa psk=secreto1": ["configuracion_red"],
            "password=a api_key=b": ["credencial", "token"],
        }
        for texto, esperado in casos.items():
            self.assertEqual(CAT.encontrados(texto), esperado, texto)

    def test_textos_normales_no_coinciden(self):
        for texto in (SSH, CABECERAS, "220 (vsFTPd 3.0.5)", "Server: lighttpd/1.4.59", "WWW-Authenticate: Bearer realm=\"api\"",
                      "Please enter your password", "Location: /login?next=/", "X-Powered-By: PHP/8.1", ""):
            self.assertEqual(CAT.encontrados(texto), [], texto)

    def test_solo_se_examina_el_principio(self):
        self.assertEqual(CAT.encontrados("x" * 70_000 + " password=abc"), [])

    def test_sin_fichero(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(cargar_catalogo_patrones(d))

    def test_no_validos(self):
        base = {"nombre": "n", "version": "1", "fecha": "f", "estado": "e", "fuente": "x",
                "patrones": [{"id": "a", "regex": "abc"}]}
        self.assertEqual(_validar_patrones(base, "x").encontrados("xABCx"), ["a"])
        malos = [[], {**base, "estado": ""}, {**base, "patrones": "x"}, {**base, "patrones": ["abc"]},
                 {**base, "patrones": [{"id": "a"}]}, {**base, "patrones": [{"regex": "a"}]},
                 {**base, "patrones": [{"id": "a", "regex": "("}]}, {**base, "patrones": [{"id": "a", "regex": "a*"}]},
                 {**base, "patrones": [{"id": "a", "regex": "a"}, {"id": "a", "regex": "b"}]}]
        for m in malos:
            with self.assertRaises(CatalogoPatronesInvalido, msg=m):
                _validar_patrones(m, "x")


def tcp(*puertos):
    return leer_xml_nmap(xml(puertos=list(puertos)))


DOS = ((22, "open", "ssh", "OpenSSH"), (80, "open", "http", "nginx"))
LIMPIO = {22: {"banner": SSH}, 80: {"http-headers": CABECERAS}}


class C09Test(unittest.TestCase):
    def ev(self, tcp_=None, banners=None, cat=CAT):
        ctx = Contexto(tcp=tcp_, banners=leer_xml_banners(banners) if banners else None, patrones=cat)
        r = evaluar_control(MATRIZ, "CRIBA-C09", ctx)
        return r.resultado.estado.value, r.resultado.regla, r

    def test_sin_patrones_nunca_cumple(self):
        estado, regla, r = self.ev(tcp(*DOS), xml_banners(LIMPIO))
        self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "4"))
        self.assertEqual(r.evidencia["servicios_examinados"], {"22/tcp": ["banner"], "80/tcp": ["http-headers"]})
        self.assertEqual(r.evidencia["patrones_encontrados"], [])
        self.assertIn("patrones_sensibles@", r.evidencia["version_catalogo_patrones"])
        self.assertTrue(r.evidencia["fecha"])
        self.assertIn("condiciones_red", r.evidencia)

    def test_patron_sensible_no_cumple_y_no_se_copia_el_texto(self):
        sucio = {22: {"banner": SSH}, 80: {"http-headers": CABECERAS + "  X-Debug: api_key=SECRETO123\n"}}
        estado, regla, r = self.ev(tcp(*DOS), xml_banners(sucio))
        self.assertEqual((estado, regla), ("no_cumple", "1"))
        self.assertEqual(r.evidencia["patrones_encontrados"], [{"puerto": "80/tcp", "origen": "http-headers", "patron": "token"}])
        self.assertNotIn("SECRETO123", repr(r.evidencia))

    def test_sin_puertos_abiertos_no_hay_nada_que_examinar(self):
        self.assertEqual(self.ev(tcp())[:2], ("sin_evidencia_suficiente", "0"))
        self.assertEqual(self.ev(tcp((22, "closed", "ssh", None)), xml_banners({22: {"banner": "password=x"}}))[0],
                         "sin_evidencia_suficiente")

    def test_sin_escaneo_o_sin_banners(self):
        self.assertEqual(self.ev()[0], "sin_evidencia_suficiente")
        estado, regla, r = self.ev(tcp(*DOS))
        self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
        self.assertEqual(r.resultado.precondiciones_fallidas, ("PRE-BANNERS-CAPTURADOS",))
        for x in (xml_banners(LIMPIO, host="down"), xml_banners(LIMPIO, exit_="error"), xml_banners({22: {"banner": SSH}})):
            _, regla, r = self.ev(tcp(*DOS), x)
            self.assertEqual((regla, r.resultado.precondiciones_fallidas), ("2", ("PRE-BANNERS-CAPTURADOS",)))

    def test_servicio_que_no_envia_nada_se_anota_sin_examinar(self):
        estado, regla, r = self.ev(tcp(*DOS), xml_banners({22: {"banner": SSH}, 80: {}}))
        self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "4"))
        self.assertEqual(r.evidencia["servicios_examinados"]["80/tcp"], [])

    def test_sin_catalogo(self):
        sucio = xml_banners({22: {"banner": "password=x"}, 80: {}})
        estado, regla, r = self.ev(tcp(*DOS), sucio, cat=None)
        self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
        self.assertEqual(r.resultado.precondiciones_fallidas, ("PRE-CATALOGO-PATRONES",))
        self.assertEqual(r.evidencia["version_catalogo_patrones"], "no disponible")

    def test_el_incumplimiento_gana_a_las_precondiciones(self):
        # el escaneo de banners no cubre el puerto 80, pero lo visto en el 22 ya es un incumplimiento
        self.assertEqual(self.ev(tcp(*DOS), xml_banners({22: {"banner": "220 passwd=1234"}}))[:2], ("no_cumple", "1"))

    def test_banner_de_un_puerto_que_el_tcp_no_ve_abierto_no_cuenta(self):
        x = xml_banners({22: {"banner": SSH}, 80: {}, 8080: {"banner": "password=x"}})
        self.assertEqual(self.ev(tcp(*DOS), x)[0], "sin_evidencia_suficiente")


if __name__ == "__main__":
    unittest.main()
