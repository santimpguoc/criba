"""Sondeo de rutas de administración y control C05. El servidor web de las pruebas es SINTÉTICO (http.server local
en 127.0.0.1); hay que contrastarlo con interfaces web reales."""

import json
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from criba.escaneo import leer_xml_nmap
from criba.evaluadores import Contexto, evaluar_control
from criba.matriz import cargar_matriz
from criba.rutas import (
    CatalogoRutas, CatalogoRutasInvalido, PuertoWeb, RutaSondeada, SondeoHttp, _validar_catalogo, a_json,
    cargar_catalogo_rutas, clasificar_redireccion, guardar, leer_fichero_http, leer_json, pedir, puertos_web_de, sondear,
)
from test_evaluadores import xml

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = cargar_matriz(str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"))
LOGIN = b"<html><form><input name='u'><input TYPE = \"password\" name='p'></form></html>"
PANEL = b"<html><h1>Configuracion</h1><input type='text' name='ssid'></html>"


class Servidor:
    """Servidor local: `rutas` es ruta -> (código, cabeceras, cuerpo); el resto usa `defecto`."""

    def __init__(self, rutas=None, defecto=(404, {}, b"no")):
        vistas = self.vistas = []
        rutas = rutas or {}

        class M(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def responder(self):
                vistas.append((self.command, self.path, dict(self.headers)))
                codigo, cab, cuerpo = rutas.get(self.path, defecto)
                self.send_response(codigo)
                for k, v in cab.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(cuerpo)))
                self.end_headers()
                self.wfile.write(cuerpo)

            do_GET = do_POST = do_HEAD = responder

        self.srv = HTTPServer(("127.0.0.1", 0), M)
        self.srv.handle_error = lambda *a: None  # sin trazas cuando un cliente corta la conexión a propósito
        self.puerto = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def cerrar(self):
        self.srv.shutdown()
        self.srv.server_close()


def catalogo(*rutas, portadas=("/",)):
    rutas = rutas or ("/", "/admin", "/config")
    return CatalogoRutas("rutas_admin", "t1", "2026-11-12", "borrador", "prueba", tuple(rutas),
                         frozenset(p for p in portadas if p in rutas))


def R(ruta, codigo=None, red=None, pwd=False, resultado=None):
    return RutaSondeada(ruta, resultado or ("respuesta" if codigo is not None else "sin_respuesta"), codigo, red, pwd)


class ClaseTest(unittest.TestCase):
    def test_clases(self):
        casos = [
            (R("/a", 401), "protegida"), (R("/a", 403), "protegida"), (R("/a", 302, "login"), "protegida"),
            (R("/a", 200, pwd=True), "protegida"), (R("/a", 200), "accesible"), (R("/a", 206), "accesible"),
            (R("/a", 204), "no_interpretable"), (R("/a", 404), "no_existe"), (R("/a", 410), "no_existe"),
            (R("/a", 301, "https"), "redirige_https"), (R("/a", 302, "otra"), "no_interpretable"),
            (R("/a", 302), "no_interpretable"), (R("/a", 500), "no_interpretable"), (R("/a", 503), "no_interpretable"),
            (R("/a", 400), "no_interpretable"), (R("/a", 405), "no_interpretable"), (R("/a", 101), "no_interpretable"),
            (R("/a"), "sin_respuesta"), (R("/a", resultado="error_tls"), "sin_respuesta"),
        ]
        for r, esperado in casos:
            self.assertEqual(r.clase, esperado, r)

    def test_servidor_que_responde_200_a_todo(self):
        p = PuertoWeb(80, False, R("/criba-x", 200), (R("/admin", 200), R("/config", 401)))
        self.assertTrue(p.responde_200_a_todo)
        self.assertEqual([p.clase_de(r) for r in p.rutas], ["no_interpretable", "protegida"])
        normal = PuertoWeb(80, False, R("/criba-x", 404), (R("/admin", 200),))
        self.assertEqual(normal.clase_de(normal.rutas[0]), "accesible")
        # sin petición de control válida no se puede fiar un 200
        sin_control = PuertoWeb(80, False, R("/criba-x"), (R("/admin", 200), R("/config", 401)))
        self.assertEqual([sin_control.clase_de(r) for r in sin_control.rutas], ["no_interpretable", "protegida"])

    def test_redirecciones(self):
        ip, puertos = "192.168.1.20", {80: False, 443: True, 8080: False}
        c = lambda loc, puerto=80, tls=False: clasificar_redireccion(loc, ip, puerto, tls, puertos)  # noqa: E731
        self.assertIsNone(c(None))
        self.assertIsNone(c(""))
        self.assertEqual(c("/login.html"), "login")
        self.assertEqual(c("/cgi-bin/luci?Auth=1"), "login")
        self.assertEqual(c("http://192.168.1.20/Login"), "login")
        self.assertEqual(c("https://192.168.1.20/admin"), "https")
        self.assertEqual(c("https://192.168.1.20:443/"), "https")
        self.assertEqual(c("/admin/"), "otra")
        self.assertEqual(c("https://192.168.1.20:8443/"), "otra")  # puerto que no se sondea
        self.assertEqual(c("https://192.168.1.20:8080/"), "otra")  # ese puerto no va sobre TLS
        self.assertEqual(c("https://192.168.1.20/admin", 443, True), "otra")  # ya estaba en HTTPS
        self.assertEqual(c("https://otro.example/login"), "otra")  # fuera del dispositivo: no se interpreta
        self.assertEqual(c("http://[::1"), "otra")
        self.assertEqual(c("https://192.168.1.20:puerto/"), "otra")


class PedirTest(unittest.TestCase):
    def setUp(self):
        self.s = Servidor({
            "/admin": (200, {}, PANEL), "/login": (200, {}, LOGIN), "/priv": (401, {"WWW-Authenticate": "Basic"}, b""),
            "/ir": (302, {"Location": "/login"}, b""), "/fuera": (302, {"Location": "http://example.org/x"}, b""),
            "/error": (500, {}, LOGIN), "/grande": (200, {}, b"x" * 300_000 + LOGIN),
        })
        self.addCleanup(self.s.cerrar)

    def pedir(self, ruta):
        return pedir("127.0.0.1", self.s.puerto, False, ruta, {self.s.puerto: False}, tiempo=2.0)

    def test_respuestas(self):
        self.assertEqual(self.pedir("/admin"), R("/admin", 200))
        self.assertEqual(self.pedir("/login"), R("/login", 200, pwd=True))
        self.assertEqual(self.pedir("/priv"), R("/priv", 401))
        self.assertEqual(self.pedir("/ir"), R("/ir", 302, "login"))
        self.assertEqual(self.pedir("/fuera"), R("/fuera", 302, "otra"))
        self.assertEqual(self.pedir("/nada"), R("/nada", 404))
        self.assertEqual(self.pedir("/error"), R("/error", 500))  # el cuerpo de un error no se examina
        self.assertEqual(self.pedir("/grande"), R("/grande", 200))  # solo se examina el principio del cuerpo

    def test_solo_get_sin_credenciales_y_sin_seguir_redirecciones(self):
        self.pedir("/ir")
        self.assertEqual(len(self.s.vistas), 1)  # no sigue la redirección
        metodo, ruta, cab = self.s.vistas[0]
        self.assertEqual((metodo, ruta), ("GET", "/ir"))
        self.assertFalse({"authorization", "cookie"} & {k.lower() for k in cab})
        self.assertIn("CRIBA", cab["User-Agent"])

    def test_fallos_de_red(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        libre = s.getsockname()[1]
        s.close()
        # En Linux el rechazo es inmediato (error_conexion); en Windows tarda y puede vencer antes el tiempo de espera.
        r = pedir("127.0.0.1", libre, False, "/", {}, tiempo=1.0)
        self.assertIn(r.resultado, ("error_conexion", "sin_respuesta"))
        self.assertEqual((r.clase, r.codigo), ("sin_respuesta", None))
        self.assertEqual(pedir("127.0.0.1", self.s.puerto, True, "/", {}, tiempo=2.0).resultado, "error_tls")

    def test_respuesta_que_no_es_http(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def atender():
            c, _ = srv.accept()
            c.recv(1000)
            c.sendall(b"SSH-2.0-OpenSSH\r\n")
            c.close()

        threading.Thread(target=atender, daemon=True).start()
        r = pedir("127.0.0.1", srv.getsockname()[1], False, "/", {}, tiempo=2.0)
        srv.close()
        self.assertEqual((r.resultado, r.clase), ("respuesta_invalida", "sin_respuesta"))


class SondearTest(unittest.TestCase):
    def test_recorre_el_catalogo_y_anade_la_peticion_de_control(self):
        s = Servidor({"/": (200, {}, LOGIN), "/admin": (401, {}, b"")})
        self.addCleanup(s.cerrar)
        r = sondear("127.0.0.1", {s.puerto: False}, catalogo(), tiempo=2.0)
        self.assertEqual((r.objetivo, r.catalogo), ("127.0.0.1", "rutas_admin@t1"))
        p = r.puerto(s.puerto)
        self.assertEqual([x.ruta for x in p.rutas], ["/", "/admin", "/config"])
        self.assertEqual([p.clase_de(x) for x in p.rutas], ["protegida", "protegida", "no_existe"])
        self.assertTrue(p.control.ruta.startswith("/criba-"))
        self.assertEqual(p.control.codigo, 404)
        self.assertEqual([v[1] for v in s.vistas], [p.control.ruta, "/", "/admin", "/config"])
        self.assertTrue(all(v[0] == "GET" for v in s.vistas))

    def test_abandona_un_puerto_que_no_responde(self):
        intentos = []

        def conexion(ip, puerto, tls, tiempo):
            intentos.append(puerto)
            raise OSError("sin red")

        r = sondear("192.168.1.20", {80: False, 443: True}, catalogo("/a", "/b", "/c", "/d", "/e"), conexion=conexion)
        self.assertEqual(intentos, [80, 80, 80, 443, 443, 443])  # tres fallos seguidos por puerto y no insiste
        self.assertEqual([p.tls for p in r.puertos], [False, True])
        self.assertTrue(all(x.clase == "sin_respuesta" for p in r.puertos for x in p.rutas))
        self.assertEqual(len(r.puertos[0].rutas), 5)


class CatalogoTest(unittest.TestCase):
    def test_catalogo_del_proyecto(self):
        c = cargar_catalogo_rutas(RAIZ / "catalogos")
        self.assertIn("/admin", c.rutas)
        self.assertEqual(c.portadas, frozenset({"/"}))
        self.assertEqual(len(set(c.rutas)), len(c.rutas))

    def test_sin_fichero(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(cargar_catalogo_rutas(d))

    def test_no_validos(self):
        base = {"nombre": "n", "version": "1", "fecha": "f", "estado": "e", "fuente": "x", "rutas": [{"ruta": "/a"}]}
        self.assertEqual(_validar_catalogo(base, "x").rutas, ("/a",))
        malos = [
            [], {**base, "version": ""}, {**base, "rutas": "x"}, {**base, "rutas": ["/a"]},
            {**base, "rutas": [{"ruta": "admin"}]}, {**base, "rutas": [{"ruta": "/a b"}]},
            {**base, "rutas": [{"ruta": "/a?x=1"}]}, {**base, "rutas": [{"ruta": "/a\r\nHost: x"}]},
            {**base, "rutas": [{"ruta": "/a#b"}]}, {**base, "rutas": [{"ruta": "/á"}]},
            {**base, "rutas": [{"ruta": "/a"}, {"ruta": "/a"}]}, {**base, "rutas": [{"ruta": "/a", "portada": "si"}]},
            {**base, "rutas": [{"ruta": 3}]},
        ]
        for m in malos:
            with self.assertRaises(CatalogoRutasInvalido, msg=m):
                _validar_catalogo(m, "x")


def sondeo(*puertos: PuertoWeb) -> SondeoHttp:
    return SondeoHttp("192.168.1.20", "2026-11-12T08:00:00+00:00", "rutas_admin@t1", tuple(puertos))


def web(numero=80, tls=False, control=404, **codigos):
    """codigos: raiz, admin, config -> código, o un RutaSondeada."""
    nombres = {"raiz": "/", "admin": "/admin", "config": "/config"}
    datos = {"raiz": 404, "admin": 404, "config": 404, **codigos}
    rutas = tuple(v if isinstance(v, RutaSondeada) else R(nombres[k], v) for k, v in datos.items())
    return PuertoWeb(numero, tls, control if isinstance(control, RutaSondeada) else R("/criba-x", control), rutas)


class FicheroTest(unittest.TestCase):
    def test_ida_y_vuelta(self):
        s = sondeo(web(admin=401, config=R("/config", 302, "login"), raiz=R("/", 200, pwd=True)),
                   web(443, True, control=R("/criba-x", resultado="error_tls"), admin=R("/admin")))
        self.assertEqual(leer_json(a_json(s)), s)
        with tempfile.TemporaryDirectory() as d:
            destino = Path(d) / "http.json"
            guardar(s, destino)
            self.assertEqual(leer_fichero_http(destino), s)
            self.assertEqual([f.name for f in Path(d).iterdir()], ["http.json"])

    def test_no_guarda_contenido(self):
        r = json.loads(a_json(sondeo(web(admin=200))))["puertos"][0]["rutas"][0]
        self.assertEqual(set(r), {"ruta", "resultado", "codigo", "redireccion", "campo_contrasena"})

    def test_ficheros_no_validos(self):
        bueno = json.loads(a_json(sondeo(web(admin=R("/admin", 302, "login")))))

        def con(**cambios):
            d = json.loads(json.dumps(bueno))
            d["puertos"][0]["rutas"][1].update(cambios)
            return json.dumps(d)

        def puerto(**cambios):
            d = json.loads(json.dumps(bueno))
            d["puertos"][0].update(cambios)
            return json.dumps(d)

        malos = [
            "no es json", "[]", json.dumps({**bueno, "formato": "otro"}), json.dumps({**bueno, "catalogo": None}),
            json.dumps({**bueno, "puertos": {}}), json.dumps({**bueno, "puertos": ["x"]}),
            puerto(puerto=0), puerto(puerto="80"), puerto(puerto=True), puerto(tls=1), puerto(rutas="x"), puerto(control=None),
            con(ruta="admin"), con(resultado="otro"), con(codigo=99), con(codigo=600), con(codigo="302"), con(codigo=True),
            con(redireccion="quizá"), con(campo_contrasena="no"),
            con(codigo=200),  # redirección con un código que no es 3xx
            con(resultado="sin_respuesta"),  # sin respuesta no puede haber código
        ]
        for m in malos:
            with self.assertRaises(ValueError, msg=m):
                leer_json(m)


def tcp(*puertos):
    return leer_xml_nmap(xml(puertos=list(puertos)))


HTTP = (80, "open", "http", "lighttpd")
HTTPS = (443, "open", "http", "lighttpd", "ssl")


class PuertosWebTest(unittest.TestCase):
    def test_seleccion(self):
        e = tcp(HTTP, HTTPS, (8000, "open", "http-proxy", "x"), (8443, "open", "https-alt", "x"), (444, "open", "https", "x"),
                (81, "closed", "http", "x"), (22, "open", "ssh", "OpenSSH"), (9000, "open", "httpd", "x"),
                (8080, "open", "http-alt", None, None, "table"), (8081, "open", "http", None, None, "table"),
                (8888, "open", "unknown", None))
        self.assertEqual(puertos_web_de(e), {80: False, 443: True, 8000: False, 8443: True, 444: True, 8080: False})
        self.assertEqual(puertos_web_de(None), {})
        # puerto habitual identificado como otra cosa: no se sondea
        self.assertEqual(puertos_web_de(tcp((80, "open", "ssh", "OpenSSH"))), {})
        self.assertEqual(puertos_web_de(tcp((443, "open", "unknown", None))), {443: True})


class C05Test(unittest.TestCase):
    def ev(self, tcp_=None, http=None, cat=catalogo()):
        r = evaluar_control(MATRIZ, "CRIBA-C05", Contexto(tcp=tcp_, http=http, rutas_admin=cat))
        return r.resultado.estado.value, r.resultado.regla, r

    def test_sin_interfaz_web_y_escaneo_valido_cumple_por_ausencia(self):
        self.assertEqual(self.ev(tcp((22, "open", "ssh", "OpenSSH")))[:2], ("cumple", "0"))
        self.assertEqual(self.ev(tcp(), sondeo(web(admin=200)))[:2], ("cumple", "0"))  # http.json sobrante

    def test_sin_escaneo_o_escaneo_no_valido(self):
        self.assertEqual(self.ev()[0], "sin_evidencia_suficiente")
        self.assertEqual(self.ev(None, sondeo(web(admin=401)))[0], "sin_evidencia_suficiente")
        self.assertEqual(self.ev(leer_xml_nmap(xml(pedidos="1-1000")))[0], "sin_evidencia_suficiente")

    def test_ruta_de_administracion_accesible_no_cumple(self):
        estado, regla, r = self.ev(tcp(HTTP), sondeo(web(admin=200, config=401)))
        self.assertEqual((estado, regla), ("no_cumple", "1"))
        ev = r.evidencia["80/tcp"]
        self.assertEqual(ev["rutas_accesibles_sin_autenticar"], ["/admin"])
        self.assertEqual(ev["codigos_de_respuesta"], {"/": 404, "/admin": 200, "/config": 401})
        self.assertEqual(ev["rutas_probadas"], ["/", "/admin", "/config"])
        self.assertEqual(r.evidencia["version_lista_rutas"], "rutas_admin@t1")
        self.assertEqual(r.evidencia["fecha"], "2026-11-12T08:00:00+00:00")
        self.assertIn("condiciones_red", r.evidencia)

    def test_todas_protegidas_cumple(self):
        for kw in (dict(admin=401, config=403), dict(raiz=R("/", 200, pwd=True)), dict(admin=R("/admin", 302, "login")),
                   dict(raiz=401, admin=401, config=401, control=401)):
            self.assertEqual(self.ev(tcp(HTTP), sondeo(web(**kw)))[:2], ("cumple", "3"), kw)

    def test_ninguna_ruta_existe_la_lista_no_cubre_la_interfaz(self):
        self.assertEqual(self.ev(tcp(HTTP), sondeo(web()))[:2], ("sin_evidencia_suficiente", "4"))

    def test_portada_publica_no_es_incumplimiento_ni_evidencia(self):
        self.assertEqual(self.ev(tcp(HTTP), sondeo(web(raiz=200)))[:2], ("sin_evidencia_suficiente", "4"))
        estado, _, r = self.ev(tcp(HTTP), sondeo(web(raiz=200, admin=401)))
        self.assertEqual(estado, "cumple")
        self.assertEqual(r.evidencia["80/tcp"]["portada_con_contenido_publico"], ["/"])
        # la misma respuesta en una ruta que no es portada sí es incumplimiento
        self.assertEqual(self.ev(tcp(HTTP), sondeo(web(raiz=200, admin=401)), catalogo(portadas=()))[0], "no_cumple")

    def test_respuestas_no_interpretables(self):
        for kw in (dict(admin=401, config=500), dict(admin=401, config=R("/config", 302, "otra")),
                   dict(admin=401, config=200, control=200)):
            self.assertEqual(self.ev(tcp(HTTP), sondeo(web(**kw)))[:2], ("sin_evidencia_suficiente", "4"), kw)
        estado, _, r = self.ev(tcp(HTTP), sondeo(web(admin=401, config=200, control=200)))
        self.assertTrue(r.evidencia["80/tcp"]["responde_200_a_cualquier_ruta"])
        self.assertEqual(r.evidencia["80/tcp"]["rutas_accesibles_sin_autenticar"], [])

    def test_interfaz_que_no_responde(self):
        estado, regla, r = self.ev(tcp(HTTP), sondeo(web(admin=401, config=R("/config"))))
        self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
        self.assertEqual(r.resultado.precondiciones_fallidas, ("PRE-RUTAS-PROBADAS",))
        self.assertEqual(self.ev(tcp(HTTP))[:2], ("sin_evidencia_suficiente", "2"))
        self.assertEqual(self.ev(tcp(HTTP), sondeo())[2].evidencia["80/tcp"], "sin datos del sondeo de rutas")

    def test_sin_catalogo_no_se_decide_nada(self):
        self.assertEqual(self.ev(tcp(HTTP), sondeo(web(admin=200)), None)[:2], ("sin_evidencia_suficiente", "2"))
        self.assertEqual(self.ev(tcp(HTTP), sondeo(web(admin=401)), None)[0], "sin_evidencia_suficiente")

    def test_sondeo_hecho_con_una_lista_mas_corta(self):
        corto = PuertoWeb(80, False, R("/criba-x", 404), (R("/admin", 401),))
        self.assertEqual(self.ev(tcp(HTTP), sondeo(corto))[:2], ("sin_evidencia_suficiente", "2"))
        # pero un incumplimiento observado sigue valiendo
        corto = PuertoWeb(80, False, R("/criba-x", 404), (R("/admin", 200),))
        self.assertEqual(self.ev(tcp(HTTP), sondeo(corto))[:2], ("no_cumple", "1"))

    def test_varios_puertos(self):
        dos = tcp(HTTP, HTTPS)
        bien, mal = web(admin=401), web(443, True, admin=200)
        self.assertEqual(self.ev(dos, sondeo(bien, mal))[0], "no_cumple")
        self.assertEqual(self.ev(dos, sondeo(bien))[:2], ("sin_evidencia_suficiente", "2"))  # falta un puerto
        self.assertEqual(self.ev(dos, sondeo(mal))[0], "no_cumple")  # el incumplimiento gana
        self.assertEqual(self.ev(dos, sondeo(bien, web(443, True, config=403)))[0], "cumple")
        self.assertEqual(self.ev(dos, sondeo(bien, web(443, True)))[0], "sin_evidencia_suficiente")  # el 443 no pide nada

    def test_puerto_http_que_redirige_todo_a_https(self):
        dos = tcp(HTTP, HTTPS)
        a_https = lambda r: R(r, 301, "https")  # noqa: E731
        redirige = web(raiz=a_https("/"), admin=a_https("/admin"), config=a_https("/config"), control=a_https("/criba-x"))
        self.assertEqual(self.ev(dos, sondeo(redirige, web(443, True, admin=401)))[0], "cumple")
        self.assertEqual(self.ev(dos, sondeo(redirige, web(443, True, admin=200)))[0], "no_cumple")
        # solo algunas rutas redirigen y ninguna pide autenticación: no basta
        a_medias = web(raiz=a_https("/"))
        self.assertEqual(self.ev(dos, sondeo(a_medias, web(443, True, admin=401)))[0], "sin_evidencia_suficiente")

    def test_puerto_habitual_sin_identificar(self):
        e = tcp((80, "open", "http", None, None, "table"))
        self.assertEqual(self.ev(e, sondeo(web(admin=401)))[0], "sin_evidencia_suficiente")
        self.assertEqual(self.ev(e, sondeo(web(admin=200)))[:2], ("no_cumple", "1"))

    def test_sondeo_de_un_puerto_que_el_tcp_no_ve_como_web_no_cuenta(self):
        self.assertEqual(self.ev(tcp((80, "open", "ssh", "OpenSSH")), sondeo(web(admin=200)))[0], "cumple")


if __name__ == "__main__":
    unittest.main()
