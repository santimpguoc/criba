"""Escaneo TLS y control C04. Los XML son SINTÉTICOS, con la estructura comprobada el 13/11/2026 en un escaneo real
(Nmap 7.993 contra nginx 1.24). Sin contrastar: versiones obsoletas y cifrados débiles reales."""

import tempfile
import unittest
from pathlib import Path

from criba.escaneo import leer_xml_nmap
from criba.evaluadores import Contexto, evaluar_control
from criba.matriz import cargar_matriz
from criba.rutas import PuertoWeb, RutaSondeada, SondeoHttp
from criba.tls import CatalogoTlsInvalido, _validar_tls, cargar_catalogo_tls, comando_tls, leer_xml_tls
from test_evaluadores import xml

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = cargar_matriz(str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"))
CAT = cargar_catalogo_tls(RAIZ / "catalogos")
FUERTES = ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
MODERNO = {"TLSv1.2": FUERTES, "TLSv1.3": ("TLS_AKE_WITH_AES_256_GCM_SHA384",)}


def _puerto(numero, versiones, estado="open"):
    script = ""
    if versiones is not None:
        tablas = ""
        for v, cifrados in versiones.items():
            cs = "".join(f'<table><elem key="name">{c}</elem><elem key="kex_info">ecdh_x25519</elem>'
                         f'<elem key="strength">A</elem></table>' for c in cifrados)
            tablas += (f'<table key="{v}"><table key="ciphers">{cs}</table><table key="compressors"><elem>NULL</elem></table>'
                       f'<elem key="cipher preference">server</elem></table>')
        script = f'<script id="ssl-enum-ciphers" output="...">{tablas}<elem key="least strength">A</elem></script>'
    return (f'<port protocol="tcp" portid="{numero}"><state state="{estado}"/>'
            f'<service name="https" method="table" conf="3"/>{script}</port>')


def xml_tls(versiones=MODERNO, puerto=443, host="up", exit_="success", puertos=None, estado="open"):
    """XML de Nmap SINTÉTICO del escaneo TLS. versiones=None -> puerto sin salida del script.
    puertos: lista de (número, versiones) para varios puertos."""
    lista = puertos if puertos is not None else [(puerto, versiones)]
    cuerpo = "".join(_puerto(n, v, estado) for n, v in lista)
    return (
        f'<nmaprun scanner="nmap" args="nmap test" start="1794309119" version="7.993">'
        f'<scaninfo type="connect" protocol="tcp" numservices="1" services="{",".join(str(n) for n, _ in lista)}"/>'
        f'<host><status state="{host}"/><ports>{cuerpo}</ports></host>'
        f'<runstats><finished exit="{exit_}"/></runstats></nmaprun>'
    )


class LectorTest(unittest.TestCase):
    def test_lectura(self):
        e = leer_xml_tls(xml_tls({"TLSv1.0": ("TLS_RSA_WITH_RC4_128_SHA",), **MODERNO}))
        self.assertTrue(e.host_arriba and e.terminado)
        self.assertEqual((e.protocolo, e.version_nmap, e.pedidos), ("tls", "7.993", frozenset({443})))
        p = e.puerto(443)
        self.assertEqual(list(p.versiones), ["TLSv1.0", "TLSv1.2", "TLSv1.3"])
        self.assertEqual(p.versiones["TLSv1.2"], FUERTES)  # solo los nombres, no kex_info ni strength
        self.assertTrue(p.negociado)
        self.assertIsNone(e.puerto(8443))

    def test_puerto_sin_salida_del_script(self):
        p = leer_xml_tls(xml_tls(None)).puerto(443)
        self.assertEqual((dict(p.versiones), p.negociado), ({}, False))
        self.assertFalse(leer_xml_tls(xml_tls({"TLSv1.2": ()})).puerto(443).negociado)
        self.assertIsNone(leer_xml_tls(xml_tls(estado="closed")).puerto(443))

    def test_ignora_tablas_que_no_son_versiones_y_otros_scripts(self):
        x = xml_tls().replace('<elem key="least strength">A</elem>',
                              '<table key="warnings"><elem>x</elem></table><elem key="least strength">A</elem>')
        x = x.replace("<script id=", '<script id="http-title" output="x"><table key="TLSv1.0">'
                      '<table key="ciphers"><table><elem key="name">FALSO</elem></table></table></table></script><script id=', 1)
        self.assertEqual(list(leer_xml_tls(x).puerto(443).versiones), ["TLSv1.2", "TLSv1.3"])

    def test_estado_del_escaneo(self):
        self.assertFalse(leer_xml_tls(xml_tls(host="down")).host_arriba)
        self.assertFalse(leer_xml_tls(xml_tls(exit_="error")).terminado)

    def test_no_validos(self):
        for malo in ("no es xml", "<otro/>", "<nmaprun/>", xml_tls().replace('protocol="tcp" numservices', 'protocol="udp" numservices'),
                     xml_tls().replace("</host>", "</host><host/>")):
            with self.assertRaises(ValueError):
                leer_xml_tls(malo)

    def test_comando(self):
        self.assertEqual(comando_tls("192.168.1.20", frozenset({443, 8443}), "s.xml"),
                         ["nmap", "-sT", "--unprivileged", "-p", "443,8443", "--script", "ssl-enum-ciphers", "-T3",
                          "--stats-every", "15s", "-oX", "s.xml", "192.168.1.20"])


class CatalogoTest(unittest.TestCase):
    def test_catalogo_del_proyecto(self):
        self.assertEqual(CAT.versiones_vigentes, frozenset({"TLSv1.2", "TLSv1.3"}))
        self.assertEqual(CAT.versiones_obsoletas, frozenset({"SSLv3", "TLSv1.0", "TLSv1.1"}))
        for debil in ("TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_NULL_SHA256",
                      "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "TLS_DH_anon_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_DES_CBC_SHA",
                      "TLS_RSA_WITH_RC4_128_MD5", " tls_rsa_with_rc4_128_sha "):
            self.assertTrue(CAT.cifrado_debil(debil), debil)
        for fuerte in FUERTES + ("TLS_AKE_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                                 "TLS_RSA_WITH_AES_128_CBC_SHA"):
            self.assertFalse(CAT.cifrado_debil(fuerte), fuerte)

    def test_sin_fichero(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(cargar_catalogo_tls(d))

    def test_no_validos(self):
        base = {"nombre": "n", "version": "1", "fecha": "f", "estado": "e", "fuente": "x",
                "versiones_vigentes": ["TLSv1.3"], "versiones_obsoletas": ["TLSv1.0"], "cifrados_debiles": ["*_RC4_*"]}
        self.assertEqual(_validar_tls(base, "x").cifrados_debiles, ("*_RC4_*",))
        malos = [[], {**base, "fuente": ""}, {**base, "versiones_vigentes": []}, {**base, "versiones_obsoletas": "TLSv1.0"},
                 {**base, "cifrados_debiles": [3]}, {**base, "cifrados_debiles": ["*_rc4_*"]},
                 {**base, "versiones_obsoletas": ["TLSv1.3"]}, {**base, "versiones_vigentes": ["1.3"]}]
        for m in malos:
            with self.assertRaises(CatalogoTlsInvalido, msg=m):
                _validar_tls(m, "x")


def tcp(*puertos):
    return leer_xml_nmap(xml(puertos=list(puertos)))


HTTPS = (443, "open", "http", "nginx", "ssl")
HTTP = (80, "open", "http", "nginx")


def R(ruta, codigo=None, red=None):
    return RutaSondeada(ruta, "respuesta" if codigo is not None else "sin_respuesta", codigo, red)


def http(*puertos):
    return SondeoHttp("192.168.1.20", "2026-11-13T08:00:00+00:00", "rutas_admin@t1", tuple(puertos))


def web80(*rutas, control=None):
    return PuertoWeb(80, False, control or R("/criba-x", 301, "https"), tuple(rutas) or (R("/", 301, "https"), R("/admin", 301, "https")))


class C04Test(unittest.TestCase):
    def ev(self, tcp_=None, tls=None, http_=None, cat=CAT):
        ctx = Contexto(tcp=tcp_, tls=leer_xml_tls(tls) if tls else None, http=http_, catalogo_tls=cat)
        r = evaluar_control(MATRIZ, "CRIBA-C04", ctx)
        return r.resultado.estado.value, r.resultado.regla, r

    def test_sin_interfaz_web_y_escaneo_valido_cumple_por_ausencia(self):
        self.assertEqual(self.ev(tcp((22, "open", "ssh", "OpenSSH")))[:2], ("cumple", "0"))
        self.assertEqual(self.ev(tcp(), xml_tls({"TLSv1.0": FUERTES}))[:2], ("cumple", "0"))  # tls.xml sobrante

    def test_sin_escaneo_o_escaneo_no_valido(self):
        self.assertEqual(self.ev()[0], "sin_evidencia_suficiente")
        self.assertEqual(self.ev(None, xml_tls())[0], "sin_evidencia_suficiente")
        self.assertEqual(self.ev(leer_xml_nmap(xml(pedidos="1-1000")))[0], "sin_evidencia_suficiente")

    def test_solo_versiones_vigentes_cumple(self):
        estado, regla, r = self.ev(tcp(HTTPS), xml_tls())
        self.assertEqual((estado, regla), ("cumple", "3"))
        ev = r.evidencia["443/tcp"]
        self.assertEqual(ev["versiones_tls_aceptadas"], ["TLSv1.2", "TLSv1.3"])
        self.assertEqual(ev["conjuntos_de_cifrado"]["TLSv1.2"], list(FUERTES))
        self.assertEqual((ev["versiones_obsoletas"], ev["cifrados_debiles"]), ([], []))
        self.assertEqual(r.evidencia["herramienta_y_version"], "nmap 7.993 (ssl-enum-ciphers)")
        self.assertTrue(r.evidencia["fecha"])
        self.assertIn("tls_obsoleto@", r.evidencia["catalogo_tls"])

    def test_version_obsoleta_no_cumple(self):
        for v in ("SSLv3", "TLSv1.0", "TLSv1.1"):
            estado, regla, r = self.ev(tcp(HTTPS), xml_tls({v: FUERTES, **MODERNO}))
            self.assertEqual((estado, regla), ("no_cumple", "1"), v)
            self.assertEqual(r.evidencia["443/tcp"]["versiones_obsoletas"], [v])

    def test_cifrado_debil_no_cumple(self):
        estado, _, r = self.ev(tcp(HTTPS), xml_tls({"TLSv1.2": FUERTES + ("TLS_RSA_WITH_3DES_EDE_CBC_SHA",)}))
        self.assertEqual(estado, "no_cumple")
        self.assertEqual(r.evidencia["443/tcp"]["cifrados_debiles"], ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"])

    def test_version_desconocida_no_es_concluyente(self):
        self.assertEqual(self.ev(tcp(HTTPS), xml_tls({"TLSv1.4": FUERTES}))[:2], ("sin_evidencia_suficiente", "4"))
        # una versión sin cifrados aceptados no cuenta como aceptada
        self.assertEqual(self.ev(tcp(HTTPS), xml_tls({"TLSv1.0": (), **MODERNO}))[0], "cumple")

    def test_sin_negociacion_o_escaneo_incompleto(self):
        for x in (None, xml_tls(None), xml_tls(puerto=8443), xml_tls(estado="closed")):
            estado, regla, r = self.ev(tcp(HTTPS), x)
            self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
            self.assertEqual(r.resultado.precondiciones_fallidas, ("PRE-TLS-NEGOCIADO", "PRE-TLS-ENUMERACION-COMPLETA"))
        for x in (xml_tls(host="down"), xml_tls(exit_="error")):
            estado, regla, r = self.ev(tcp(HTTPS), x)
            self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
            self.assertEqual(r.resultado.precondiciones_fallidas, ("PRE-TLS-ENUMERACION-COMPLETA",))

    def test_sin_catalogo_no_se_decide_nada(self):
        self.assertEqual(self.ev(tcp(HTTPS), xml_tls(), cat=None)[:2], ("sin_evidencia_suficiente", "2"))
        self.assertEqual(self.ev(tcp(HTTPS), xml_tls({"TLSv1.0": FUERTES}), cat=None)[0], "sin_evidencia_suficiente")

    def test_varios_puertos_con_tls(self):
        dos = tcp(HTTPS, (8443, "open", "https-alt", "x"))
        ok = lambda v8443: xml_tls(puertos=[(443, MODERNO), (8443, v8443)])  # noqa: E731
        self.assertEqual(self.ev(dos, ok(MODERNO))[0], "cumple")
        self.assertEqual(self.ev(dos, ok({"TLSv1.0": FUERTES}))[0], "no_cumple")
        self.assertEqual(self.ev(dos, ok(None))[:2], ("sin_evidencia_suficiente", "2"))  # falta un puerto
        self.assertEqual(self.ev(dos, xml_tls())[:2], ("sin_evidencia_suficiente", "2"))
        # el incumplimiento observado gana aunque falte el otro puerto
        self.assertEqual(self.ev(dos, xml_tls(puertos=[(443, None), (8443, {"TLSv1.1": FUERTES})]))[0], "no_cumple")

    def test_acceso_en_claro_no_cumple(self):
        dos = tcp(HTTP, HTTPS)
        for rutas in ((R("/", 200),), (R("/", 401),), (R("/", 404),), (R("/", 302, "login"),), (R("/", 301, "otra"),),
                      (R("/", 301, "https"), R("/status", 200))):
            estado, regla, r = self.ev(dos, xml_tls(), http(web80(*rutas)))
            self.assertEqual((estado, regla), ("no_cumple", "1"), rutas)
            self.assertIs(r.evidencia["80/tcp"]["acceso_en_claro"], True)
        # la petición de control también cuenta
        self.assertEqual(self.ev(dos, xml_tls(), http(web80(control=R("/criba-x", 404))))[0], "no_cumple")

    def test_http_que_redirige_todo_a_https_cumple(self):
        estado, _, r = self.ev(tcp(HTTP, HTTPS), xml_tls(), http(web80()))
        self.assertEqual(estado, "cumple")
        self.assertIs(r.evidencia["80/tcp"]["acceso_en_claro"], False)
        self.assertEqual((r.evidencia["puertos_web_con_tls"], r.evidencia["puertos_web_sin_tls"]), ([443], [80]))

    def test_puerto_sin_tls_sin_datos_del_sondeo(self):
        dos = tcp(HTTP, HTTPS)
        sin = web80(R("/"), control=R("/criba-x"))
        for h in (None, http(), http(sin)):
            estado, regla, r = self.ev(dos, xml_tls(), h)
            self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
            self.assertEqual(r.resultado.precondiciones_fallidas, ("PRE-TLS-ENUMERACION-COMPLETA",))
        # y con TLS obsoleto sigue siendo no_cumple
        self.assertEqual(self.ev(dos, xml_tls({"TLSv1.0": FUERTES}))[0], "no_cumple")

    def test_solo_http_sin_tls(self):
        solo = tcp(HTTP)
        self.assertEqual(self.ev(solo, None, http(web80(R("/", 200))))[:2], ("no_cumple", "1"))
        self.assertEqual(self.ev(solo)[:2], ("sin_evidencia_suficiente", "2"))
        # sin ningún puerto con TLS nunca hay evidencia positiva
        self.assertEqual(self.ev(solo, None, http(web80()))[0], "sin_evidencia_suficiente")

    def test_puerto_habitual_sin_identificar(self):
        e = tcp((443, "open", "https", None, None, "table"))
        self.assertEqual(self.ev(e, xml_tls())[0], "sin_evidencia_suficiente")
        self.assertEqual(self.ev(e, xml_tls({"TLSv1.0": FUERTES}))[:2], ("no_cumple", "1"))

    def test_tls_de_un_puerto_que_no_es_web_no_cuenta(self):
        e = tcp((443, "open", "ssh", "OpenSSH"))
        self.assertEqual(self.ev(e, xml_tls({"TLSv1.0": FUERTES}))[0], "cumple")  # ausencia de interfaz web


if __name__ == "__main__":
    unittest.main()
