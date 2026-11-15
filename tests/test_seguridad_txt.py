"""Comprobación de security.txt (C08). Las respuestas HTTP son SIMULADAS; hay que contrastar con un dominio real.
Ninguna prueba abre conexiones."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import aislar  # noqa: F401
from criba import __main__ as cli
from criba import seguridad_txt as st
from criba.evaluadores import Contexto, evaluar_control
from criba.i18n import fijar_idioma
from criba.matriz import cargar_matriz
from criba.seguridad_txt import ResultadoSecurityTxt, comprobar, interpretar, leer_json, normalizar_dominio

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = cargar_matriz(str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"))
EJEMPLO = ("# Comentario\nContact: mailto:security@acme.example\nContact: tel:+1-201-555-0123\n"
           "Expires: 2027-12-31T23:59:59.000Z\nEncryption: https://acme.example/pgp.txt\n"
           "Preferred-Languages: es, en\nPolicy: https://acme.example/vdp\n")


class FakeResp:
    def __init__(self, status, cuerpo=b"", tipo="text/plain", location=None):
        self.status = status
        self._c = cuerpo
        self._tipo = tipo
        self._loc = location

    def read(self, n=None):
        return self._c

    def getheader(self, k, d=None):
        if k.lower() == "content-type":
            return self._tipo
        if k.lower() == "location":
            return self._loc
        return d


class FakeCon:
    def __init__(self, host, mapa):
        self.host = host
        self.mapa = mapa
        self.pedidas = []

    def request(self, metodo, ruta, headers=None):
        self._ruta = ruta
        self.pedidas.append((metodo, ruta, dict(headers or {})))

    def getresponse(self):
        # busca (host, ruta) y, si no, solo la ruta (cualquier host)
        r = self.mapa.get((self.host, self._ruta), self.mapa.get(self._ruta))
        if isinstance(r, Exception):
            raise r
        return r if r is not None else FakeResp(404)

    def close(self):
        pass


def conexion_de(mapa, registro=None):
    def conexion(host, tiempo):
        c = FakeCon(host, mapa)
        if registro is not None:
            registro.append((host, c))
        return c
    return conexion


class DominioTest(unittest.TestCase):
    def test_normalizar(self):
        self.assertEqual(normalizar_dominio("https://ACME.example/x?y"), "acme.example")
        self.assertEqual(normalizar_dominio("acme.example:443"), "acme.example")
        self.assertEqual(normalizar_dominio("user@acme.example"), "acme.example")
        self.assertEqual(normalizar_dominio("sub.acme.example"), "sub.acme.example")
        for malo in ("", "   ", "localhost", "acme", "a..b", "-acme.example", "acme.example-", "espacio x.com", "a.b_c"):
            self.assertIsNone(normalizar_dominio(malo), malo)


class InterpretarTest(unittest.TestCase):
    def test_campos_contactos_expira(self):
        campos, contactos, expira = interpretar(EJEMPLO)
        self.assertEqual(contactos, ("mailto:security@acme.example", "tel:+1-201-555-0123"))
        self.assertEqual(expira, "2027-12-31T23:59:59.000Z")
        self.assertIn("contact", campos)
        self.assertIn("policy", campos)
        self.assertNotIn("# comentario", campos)

    def test_sin_contacto(self):
        campos, contactos, expira = interpretar("Expires: 2027-01-01T00:00:00Z\nEncryption: https://x/pgp\n")
        self.assertEqual((contactos, expira), ((), "2027-01-01T00:00:00Z"))
        self.assertEqual(campos, ("expires", "encryption"))

    def test_lineas_raras_y_campos_desconocidos(self):
        campos, contactos, _ = interpretar("no es un campo\nX-Raro: valor\nContact:   mailto:a@b.com  \n")
        self.assertEqual((campos, contactos), (("contact",), ("mailto:a@b.com",)))

    def test_los_comentarios_no_se_interpretan(self):
        # una línea que empieza por # no es un campo, aunque lleve dos puntos
        campos, contactos, _ = interpretar("# Contact: falso@comentario\nContact: real@b.com\n")
        self.assertEqual((campos, contactos), (("contact",), ("real@b.com",)))


class ComprobarTest(unittest.TestCase):
    def test_encontrado_en_well_known(self):
        reg = []
        con = conexion_de({"/.well-known/security.txt": FakeResp(200, EJEMPLO.encode())}, reg)
        r = comprobar("ACME.example", conexion=con)
        self.assertEqual((r.resultado, r.dominio, r.url), ("encontrado", "acme.example", "https://acme.example/.well-known/security.txt"))
        self.assertTrue(r.encontrado and r.tiene_contacto)
        self.assertEqual(r.contactos[0], "mailto:security@acme.example")
        self.assertEqual(r.expira, "2027-12-31T23:59:59.000Z")
        self.assertEqual(reg[0][0], "acme.example")  # se conecta al dominio normalizado
        self.assertEqual(reg[0][1].pedidas[0][0], "GET")  # solo GET

    def test_fallback_a_raiz(self):
        con = conexion_de({"/.well-known/security.txt": FakeResp(404), "/security.txt": FakeResp(200, EJEMPLO.encode())})
        r = comprobar("acme.example", conexion=con)
        self.assertEqual((r.resultado, r.url), ("encontrado", "https://acme.example/security.txt"))

    def test_sigue_redireccion_a_www(self):
        reg = []
        mapa = {("acme.example", "/.well-known/security.txt"): FakeResp(301, location="https://www.acme.example/.well-known/security.txt"),
                ("www.acme.example", "/.well-known/security.txt"): FakeResp(200, EJEMPLO.encode())}
        r = comprobar("acme.example", conexion=conexion_de(mapa, reg))
        self.assertEqual((r.resultado, r.url), ("encontrado", "https://www.acme.example/.well-known/security.txt"))
        self.assertEqual([h for h, _ in reg], ["acme.example", "www.acme.example"])

    def test_redireccion_relativa(self):
        mapa = {("acme.example", "/.well-known/security.txt"): FakeResp(302, location="/security.txt"),
                ("acme.example", "/security.txt"): FakeResp(200, EJEMPLO.encode())}
        self.assertEqual(comprobar("acme.example", conexion=conexion_de(mapa)).url, "https://acme.example/security.txt")

    def test_no_sigue_redireccion_fuera_del_dominio_ni_a_http(self):
        # el destino prohibido SÍ tiene un security.txt válido: aun así no debe seguirse
        for loc, destino in (("https://otro.example/s", ("otro.example", "/s")),
                             ("http://acme.example/s", ("acme.example", "/s")),
                             ("https://malacme.example/s", ("malacme.example", "/s"))):
            mapa = {("acme.example", "/.well-known/security.txt"): FakeResp(301, location=loc),
                    ("acme.example", "/security.txt"): FakeResp(404),
                    destino: FakeResp(200, EJEMPLO.encode())}
            self.assertEqual(comprobar("acme.example", conexion=conexion_de(mapa)).resultado, "no_encontrado", loc)

    def test_demasiadas_redirecciones(self):
        # un bucle de redirecciones dentro del dominio no cuelga y hace un número acotado de peticiones
        reg = []
        mapa = {("acme.example", p): FakeResp(301, location="https://acme.example" + p) for p in ("/.well-known/security.txt", "/security.txt")}
        self.assertEqual(comprobar("acme.example", conexion=conexion_de(mapa, reg)).resultado, "no_encontrado")
        self.assertLessEqual(len(reg), 2 * (st.MAX_REDIR + 1))  # acotado por el máximo de saltos

    def test_no_encontrado(self):
        r = comprobar("acme.example", conexion=conexion_de({"/.well-known/security.txt": FakeResp(404), "/security.txt": FakeResp(404)}))
        self.assertEqual((r.resultado, r.codigo, r.tiene_contacto), ("no_encontrado", 404, False))

    def test_200_que_no_es_texto_no_cuenta(self):
        # una página HTML de error 200 (SPA) no es un security.txt
        con = conexion_de({"/.well-known/security.txt": FakeResp(200, b"<html>no existe</html>", "text/html"),
                           "/security.txt": FakeResp(200, b"{}", "application/json")})
        r = comprobar("acme.example", conexion=con)
        self.assertEqual(r.resultado, "no_encontrado")

    def test_dominio_que_no_responde_no_insiste(self):
        reg = []
        # la conexión se abre pero la respuesta falla: sin_respuesta, y no se prueba la segunda ruta
        con = conexion_de({"/.well-known/security.txt": OSError("sin respuesta")}, reg)
        r = comprobar("acme.example", conexion=con)
        self.assertEqual(r.resultado, "sin_respuesta")
        self.assertEqual(sum(len(c.pedidas) for _, c in reg), 1)  # solo una petición en total

    def test_html_200_no_es_security_txt(self):
        con = conexion_de({"/.well-known/security.txt": FakeResp(200, b"<html>404</html>", "text/html"),
                           "/security.txt": FakeResp(200, b"<html>404</html>", "text/html")})
        self.assertEqual(comprobar("acme.example", conexion=con).resultado, "no_encontrado")

    def test_error_al_conectar_y_tls(self):
        import ssl

        def con_os(dominio, tiempo):
            raise OSError("no resuelve")
        self.assertEqual(comprobar("acme.example", conexion=con_os).resultado, "error_conexion")

        def con_tls(dominio, tiempo):
            raise ssl.SSLError("certificado")
        self.assertEqual(comprobar("acme.example", conexion=con_tls).resultado, "error_tls")

    def test_dominio_invalido_no_conecta(self):
        llamado = []
        comprobar("no es dominio", conexion=conexion_de({}, llamado))
        r = comprobar("no es dominio", conexion=conexion_de({}, llamado))
        self.assertEqual((r.resultado, r.dominio), ("dominio_invalido", "no es dominio"))
        self.assertEqual(llamado, [])  # no se conecta a nada


class FicheroTest(unittest.TestCase):
    def r(self):
        return ResultadoSecurityTxt("acme.example", "2026-11-15T09:00:00+00:00", "encontrado",
                                    "https://acme.example/.well-known/security.txt", 200, ("contact", "expires"),
                                    ("mailto:security@acme.example",), "2027-12-31")

    def test_ida_y_vuelta(self):
        self.assertEqual(leer_json(st.a_json(self.r())), self.r())
        with tempfile.TemporaryDirectory() as d:
            destino = Path(d) / "security_txt.json"
            st.guardar(self.r(), destino)
            self.assertEqual(st.leer_fichero_security_txt(destino), self.r())
            self.assertEqual([f.name for f in Path(d).iterdir()], ["security_txt.json"])

    def test_no_validos(self):
        bueno = json.loads(st.a_json(self.r()))
        malos = ["x", "[]", json.dumps({**bueno, "formato": "otro"}), json.dumps({**bueno, "resultado": "inventado"}),
                 json.dumps({**bueno, "dominio": 3}), json.dumps({**bueno, "campos": "x"}),
                 json.dumps({**bueno, "contactos": [3]}), json.dumps({**bueno, "codigo": 7}),
                 json.dumps({**bueno, "url": 3})]
        for m in malos:
            with self.assertRaises(ValueError, msg=m):
                leer_json(m)


def ev(dominio="", security_txt=None):
    r = evaluar_control(MATRIZ, "CRIBA-C08", Contexto(dominio_fabricante=dominio, security_txt=security_txt))
    return r.resultado.estado.value, r.resultado.regla, r


class C08Test(unittest.TestCase):
    def found(self, **kw):
        base = dict(dominio="acme.example", fecha="f", resultado="encontrado", url="https://acme.example/.well-known/security.txt",
                    codigo=200, campos=("contact",), contactos=("mailto:a@b.com",), expira=None)
        base.update(kw)
        return ResultadoSecurityTxt(**base)

    def test_sin_dominio_sin_evidencia(self):
        estado, regla, r = ev()
        self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
        self.assertIn("PRE-DOMINIO-CONOCIDO", r.resultado.precondiciones_fallidas)
        self.assertIn("no comprobado", r.evidencia["security_txt"])

    def test_dominio_conocido_sin_comprobar(self):
        _, _, r = ev(dominio="acme.example")
        self.assertIn("PRE-DOMINIO-RESPONDE", r.resultado.precondiciones_fallidas)

    def test_con_contacto_es_documental(self):
        estado, regla, r = ev("acme.example", self.found())
        self.assertEqual((estado, regla), ("requiere_evidencia_documental", "4"))
        self.assertTrue(r.evidencia["contacto_publicado"])
        self.assertEqual(r.evidencia["contactos"], ["mailto:a@b.com"])
        self.assertEqual(r.evidencia["url_consultada"], "https://acme.example/.well-known/security.txt")

    def test_sin_fichero_pero_dominio_responde_es_documental(self):
        # la ausencia de security.txt NO es incumplimiento
        estado, _, r = ev("acme.example", self.found(resultado="no_encontrado", url=None, codigo=404, campos=(), contactos=()))
        self.assertEqual(estado, "requiere_evidencia_documental")
        self.assertFalse(r.evidencia["contacto_publicado"])

    def test_dominio_no_responde_sin_evidencia(self):
        for res in ("error_conexion", "error_tls", "sin_respuesta", "dominio_invalido"):
            estado, _, r = ev("acme.example", self.found(resultado=res, url=None, codigo=None, campos=(), contactos=()))
            self.assertEqual(estado, "sin_evidencia_suficiente", res)
            self.assertIn("PRE-DOMINIO-RESPONDE", r.resultado.precondiciones_fallidas)

    def test_nunca_no_cumple(self):
        # ni siquiera sin fichero: la ausencia no concluye incumplimiento
        self.assertNotEqual(ev("acme.example", self.found(resultado="no_encontrado", contactos=(), campos=()))[0], "no_cumple")


class CliTest(unittest.TestCase):
    def setUp(self):
        fijar_idioma("es")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dis = Path(self.tmp.name) / "vm"

    def nuevo(self, *extra):
        with redirect_stdout(io.StringIO()):
            cli.main(["new-device", "vm", "--ip", "192.168.56.101", "--name", "VM", "--root", self.tmp.name, *extra])

    def test_new_device_guarda_el_dominio(self):
        self.nuevo("--domain", "acme.example")
        d = cli.cargar_dispositivo(self.dis)
        self.assertEqual(d.dominio, "acme.example")

    def test_comprobar_guarda_json_y_borra_el_anterior(self):
        self.nuevo("--domain", "acme.example")
        (self.dis / "security_txt.json").write_text("viejo", encoding="utf-8")
        d = cli.cargar_dispositivo(self.dis)
        falso = ResultadoSecurityTxt("acme.example", "f", "encontrado", "https://acme.example/.well-known/security.txt",
                                     200, ("contact",), ("mailto:a@b.com",), None)
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch.object(segtxt, "comprobar", return_value=falso):
            cli._comprobar_security_txt(d)
        self.assertTrue((self.dis / "security_txt.json").is_file())
        self.assertIn("acme.example: encontrado", buf.getvalue())
        self.assertIn("contacto publicado: sí", buf.getvalue())

    def test_sin_dominio_no_comprueba(self):
        self.nuevo()
        (self.dis / "security_txt.json").write_text("viejo", encoding="utf-8")
        d = cli.cargar_dispositivo(self.dis)
        with redirect_stdout(io.StringIO()), mock.patch.object(segtxt, "comprobar",
                                                               side_effect=AssertionError("no debía comprobar")):
            cli._comprobar_security_txt(d)
        self.assertFalse((self.dis / "security_txt.json").exists())


from criba import seguridad_txt as segtxt  # noqa: E402  (para los mock.patch de arriba)

if __name__ == "__main__":
    unittest.main()
