"""Prueba de credenciales por defecto (C03). Los XML de los scripts brute de Nmap son SINTÉTICOS; hay que
contrastarlos con un escaneo real. Ninguna prueba abre conexiones."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import aislar  # noqa: F401
from criba import __main__ as cli
from criba import credenciales as cred
from criba.credenciales import (
    CatalogoCredencialesInvalido, EscaneoCredenciales, MotorNmap, ResultadoServicio, _validar_catalogo, a_json,
    cargar_catalogo_credenciales, guardar, leer_fichero_credenciales, leer_json, servicios_credenciales_de,
)
from criba.escaneo import leer_xml_nmap
from criba.evaluadores import Contexto, evaluar_control
from criba.i18n import fijar_idioma
from criba.matriz import cargar_matriz
from test_evaluadores import xml

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = cargar_matriz(str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"))
CAT = cargar_catalogo_credenciales(RAIZ / "catalogos")


def script_brute(sid, cuentas=(), guesses=None, salida=""):
    filas = ""
    for u, p, estado in cuentas:
        filas += (f'<table><elem key="username">{u}</elem><elem key="password">{p}</elem>'
                  f'<elem key="state">{estado}</elem></table>')
    cuentas_xml = f'<table key="Accounts">{filas}</table>' if cuentas else ""
    stats = f'<table key="Statistics"><elem key="guesses">{guesses}</elem></table>' if guesses is not None else ""
    return f'<script id="{sid}" output="{salida}">{cuentas_xml}{stats}</script>'


def puerto(num, servicio, script="", estado="open"):
    return (f'<port protocol="tcp" portid="{num}"><state state="{estado}"/>'
            f'<service name="{servicio}" method="probed"/>{script}</port>')


def xml_brute(*puertos):
    return (f'<nmaprun scanner="nmap" args="nmap" start="1794550000" version="7.993">'
            f'<scaninfo type="connect" protocol="tcp" numservices="2" services="21,22"/>'
            f'<host><status state="up"/><ports>{"".join(puertos)}</ports></host>'
            f'<runstats><finished exit="success"/></runstats></nmaprun>')


def tcp(*puertos):
    return leer_xml_nmap(xml(puertos=list(puertos)))


SSH = (22, "open", "ssh", "OpenSSH")
FTP = (21, "open", "ftp", "vsftpd")
HTTP = (80, "open", "http", "nginx")


class CatalogoTest(unittest.TestCase):
    def test_catalogo_del_proyecto(self):
        self.assertIn(("admin", "admin"), CAT.pares)
        self.assertIn(("admin", ""), CAT.pares)  # cuenta sin contraseña
        self.assertEqual(len(set(CAT.pares)), len(CAT.pares))

    def test_sin_fichero_y_no_validos(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(cargar_catalogo_credenciales(d))
        base = {"nombre": "n", "version": "1", "fecha": "f", "estado": "e", "fuente": "x",
                "pares": [{"usuario": "a", "contrasena": "b"}]}
        self.assertEqual(_validar_catalogo(base, "x").pares, (("a", "b"),))
        for malo in ([], {**base, "fuente": ""}, {**base, "pares": "x"}, {**base, "pares": []},
                     {**base, "pares": [{"usuario": "a"}]}, {**base, "pares": [{"contrasena": "b"}]},
                     {**base, "pares": [{"usuario": "a/b", "contrasena": "c"}]},
                     {**base, "pares": [{"usuario": "a\nb", "contrasena": "c"}]},
                     {**base, "pares": [{"usuario": "a", "contrasena": 3}]},
                     {**base, "pares": [{"usuario": f"u{i}", "contrasena": "p"} for i in range(60)]}):
            with self.assertRaises(CatalogoCredencialesInvalido, msg=malo):
                _validar_catalogo(malo, "x")

    def test_pares_duplicados_se_colapsan(self):
        base = {"nombre": "n", "version": "1", "fecha": "f", "estado": "e", "fuente": "x",
                "pares": [{"usuario": "a", "contrasena": "b"}, {"usuario": "a", "contrasena": "b"}]}
        self.assertEqual(_validar_catalogo(base, "x").pares, (("a", "b"),))


class MotorNmapTest(unittest.TestCase):
    def ejecutor(self, xml_salida, guardar_en=None):
        def run(orden, shell=False, timeout=None):
            self.ordenes.append(orden)
            if xml_salida is not None:
                Path(orden[orden.index("-oX") + 1]).write_text(xml_salida, encoding="utf-8")
            return mock.Mock()
        self.ordenes = []
        return run

    def probar(self, servicios, xml_salida, pares=None):
        from criba.credenciales import CatalogoCredenciales
        cat = CatalogoCredenciales("t", "1", "f", "borrador", "x", tuple(pares or (("admin", "admin"), ("root", "root"))))
        motor = MotorNmap("nmap", ejecutor=self.ejecutor(xml_salida))
        return motor.probar("192.168.56.101", servicios, cat, pausa=3.0)

    def test_comando_limita_a_un_intento_por_par(self):
        self.probar([(22, "ssh"), (21, "ftp")], xml_brute())
        orden = self.ordenes[0]
        self.assertIn("ftp-brute,ssh-brute", orden)  # ordenados
        args = orden[orden.index("--script-args") + 1]
        self.assertIn("brute.mode=creds", args)
        self.assertIn("brute.threads=1", args)
        self.assertIn("brute.delay=3.0s", args)
        self.assertIn("brute.retries=0", args)
        self.assertEqual(orden[orden.index("-p") + 1], "21-22")
        self.assertEqual(orden[-1], "192.168.56.101")

    def test_par_aceptado(self):
        x = xml_brute(puerto(22, "ssh", script_brute("ssh-brute", [("admin", "admin", "Valid credentials")], guesses=2)))
        e = self.probar([(22, "ssh")], x)
        (s,) = e.servicios
        self.assertEqual((s.resultado, s.aceptados, s.acepta_defecto), ("respondio", (("admin", "admin"),), True))
        self.assertEqual((e.motor, e.pausa), ("nmap", 3.0))

    def test_cuenta_con_estado_no_valido_no_cuenta_como_aceptada(self):
        x = xml_brute(puerto(22, "ssh", script_brute(
            "ssh-brute", [("admin", "admin", "Incorrect credentials"), ("guest", "guest", "Account locked")], guesses=2)))
        s = self.probar([(22, "ssh")], x).servicios[0]
        self.assertEqual((s.aceptados, s.acepta_defecto), ((), False))

    def test_todos_rechazados(self):
        x = xml_brute(puerto(22, "ssh", script_brute("ssh-brute", guesses=2)))
        s = self.probar([(22, "ssh")], x).servicios[0]
        self.assertEqual((s.resultado, s.aceptados, s.acepta_defecto), ("respondio", (), False))

    def test_bloqueo_por_marca_o_por_intentos_incompletos(self):
        x = xml_brute(puerto(22, "ssh", script_brute("ssh-brute", salida="ERROR: Too many authentication failures")))
        self.assertTrue(self.probar([(22, "ssh")], x).servicios[0].bloqueo)
        # menos intentos de los enviados y ninguno válido: también se trata como bloqueo
        x = xml_brute(puerto(22, "ssh", script_brute("ssh-brute", guesses=1)))
        self.assertTrue(self.probar([(22, "ssh")], x, pares=(("a", "a"), ("b", "b"), ("c", "c"))).servicios[0].bloqueo)

    def test_cuenta_los_intentos_del_texto_cuando_no_hay_tabla_de_estadisticas(self):
        # Formato real de Nmap 7.993 (15/11/2026): el número de intentos va en el texto "Performed N guesses".
        sc = ('<script id="ssh-brute" output="&#10;  Accounts:&#10;    admin:admin - Valid credentials'
              '&#10;  Statistics: Performed 5 guesses in 8 seconds, average tps: 0.6">'
              '<table key="Accounts"><table><elem key="username">admin</elem><elem key="password">admin</elem>'
              '<elem key="state">Valid credentials</elem></table></table></script>')
        s = self.probar([(22, "ssh")], xml_brute(puerto(22, "ssh", sc))).servicios[0]
        self.assertEqual((s.resultado, s.pares_probados, s.acepta_defecto), ("respondio", 5, True))
        # todos rechazados con el contador en el texto: respondio (no bloqueo falso)
        sc2 = '<script id="ssh-brute" output="No valid accounts found. Performed 8 guesses in 20 seconds"></script>'
        s2 = self.probar([(22, "ssh")], xml_brute(puerto(22, "ssh", sc2)), pares=(("a", "a"),) * 8).servicios[0]
        self.assertEqual((s2.resultado, s2.pares_probados, s2.bloqueo), ("respondio", 8, False))

    def test_servicio_sin_script_o_ausente_es_error(self):
        x = xml_brute(puerto(22, "ssh"))  # sin script brute
        self.assertEqual(self.probar([(22, "ssh")], x).servicios[0].resultado, "error")
        self.assertEqual(self.probar([(22, "ssh")], xml_brute()).servicios[0].resultado, "error")  # puerto ausente

    def test_fallo_del_proceso_es_error(self):
        def run(orden, shell=False, timeout=None):
            raise OSError("nmap no está")
        from criba.credenciales import CatalogoCredenciales
        cat = CatalogoCredenciales("t", "1", "f", "b", "x", (("a", "a"),))
        e = MotorNmap("nmap", ejecutor=run).probar("1.2.3.4", [(22, "ssh")], cat, pausa=1.0)
        self.assertEqual(e.servicios[0].resultado, "error")

    def test_no_queda_fichero_temporal_de_credenciales(self):
        import glob
        antes = set(glob.glob("/tmp/**/pares.txt", recursive=True))
        self.probar([(22, "ssh")], xml_brute(puerto(22, "ssh", script_brute("ssh-brute", guesses=2))))
        self.assertEqual(set(glob.glob("/tmp/**/pares.txt", recursive=True)), antes)


class ResultadoServicioTest(unittest.TestCase):
    def test_acepta_defecto_exige_haber_respondido(self):
        # construido a mano con un estado incoherente: aceptados pero marcado como bloqueo -> no cuenta
        r = ResultadoServicio(22, "ssh", "bloqueo", 1, (("admin", "admin"),))
        self.assertFalse(r.acepta_defecto)
        self.assertTrue(ResultadoServicio(22, "ssh", "respondio", 1, (("admin", "admin"),)).acepta_defecto)


class SeleccionTest(unittest.TestCase):
    def test_servicios(self):
        e = tcp(SSH, FTP, HTTP, (23, "open", "telnet", None), (2222, "closed", "ssh", "OpenSSH"))
        self.assertEqual(servicios_credenciales_de(e), [(21, "ftp"), (22, "ssh")])  # telnet sin identificar fuera
        self.assertEqual(servicios_credenciales_de(None), [])
        # un puerto SSH que Nmap solo adivina (method="table") no se prueba
        sin_id = tcp((22, "open", "ssh", None, None, "table"), (21, "open", "ftp", "vsftpd"))
        self.assertEqual(servicios_credenciales_de(sin_id), [(21, "ftp")])


class FicheroTest(unittest.TestCase):
    def esc(self):
        return EscaneoCredenciales("192.168.56.101", "2026-11-15T09:00:00+00:00", "nmap", "pares_comunes@0.1 (borrador)", 3.0, (
            ResultadoServicio(22, "ssh", "respondio", 8, (("admin", "admin"),)),
            ResultadoServicio(21, "ftp", "bloqueo", 3, ())))

    def test_ida_y_vuelta(self):
        self.assertEqual(leer_json(a_json(self.esc())), self.esc())
        with tempfile.TemporaryDirectory() as d:
            destino = Path(d) / "credenciales.json"
            guardar(self.esc(), destino)
            self.assertEqual(leer_fichero_credenciales(destino), self.esc())
            self.assertEqual([f.name for f in Path(d).iterdir()], ["credenciales.json"])

    def test_no_validos(self):
        bueno = json.loads(a_json(self.esc()))

        def con(**cambios):
            d = json.loads(json.dumps(bueno))
            d["servicios"][0].update(cambios)
            return json.dumps(d)

        malos = ["x", "[]", json.dumps({**bueno, "formato": "otro"}), json.dumps({**bueno, "motor": 3}),
                 json.dumps({**bueno, "pausa_segundos": "x"}), json.dumps({**bueno, "servicios": {}}),
                 con(puerto=0), con(puerto="22"), con(resultado="otro"), con(pares_probados=-1),
                 con(aceptados=[{"usuario": "a"}]), con(aceptados="x"),
                 con(resultado="bloqueo")]  # bloqueo con aceptados: incoherente
        for m in malos:
            with self.assertRaises(ValueError, msg=m):
                leer_json(m)


def ev(tcp_=None, credenciales=None, cat=CAT):
    r = evaluar_control(MATRIZ, "CRIBA-C03", Contexto(tcp=tcp_, credenciales=credenciales, catalogo_credenciales=cat))
    return r.resultado.estado.value, r.resultado.regla, r


def resultado_esc(*servicios):
    return EscaneoCredenciales("192.168.1.20", "2026-11-15T09:00:00+00:00", "nmap", "pares_comunes@0.1 (borrador)", 3.0,
                               tuple(servicios))


class C03Test(unittest.TestCase):
    def test_nunca_cumple_por_ausencia(self):
        # sin SSH/FTP y con escaneo válido: sin_evidencia, NO cumple
        self.assertEqual(ev(tcp(HTTP))[:2], ("sin_evidencia_suficiente", "0"))

    def test_sin_escaneo_o_sin_prueba(self):
        self.assertEqual(ev()[0], "sin_evidencia_suficiente")
        estado, regla, r = ev(tcp(SSH))
        self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
        self.assertIn("no ejecutada", r.evidencia["nota"])
        self.assertIn("PRE-AUTH-RESPONDE", r.resultado.precondiciones_fallidas)

    def test_par_aceptado_no_cumple(self):
        esc = resultado_esc(ResultadoServicio(22, "ssh", "respondio", 8, (("admin", "admin"),)))
        estado, regla, r = ev(tcp(SSH), esc)
        self.assertEqual((estado, regla), ("no_cumple", "1"))
        s = r.evidencia["servicios"][0]
        self.assertEqual(s["pares_por_defecto_aceptados"], ["admin"])  # usuario sí, contraseña no
        self.assertNotIn("admin:admin", json.dumps(r.evidencia))  # la contraseña no sale en el informe
        self.assertEqual(r.evidencia["motor"], "nmap")

    def test_todos_rechazados_sin_evidencia(self):
        esc = resultado_esc(ResultadoServicio(22, "ssh", "respondio", 8, ()),
                            ResultadoServicio(21, "ftp", "respondio", 8, ()))
        estado, _, r = ev(tcp(SSH, FTP), esc)
        self.assertEqual(estado, "sin_evidencia_suficiente")  # rechazar no demuestra cumplimiento
        self.assertIn("no_demuestra", r.evidencia)

    def test_bloqueo_es_precondicion_fallida(self):
        esc = resultado_esc(ResultadoServicio(22, "ssh", "bloqueo", 2, ()))
        _, _, r = ev(tcp(SSH), esc)
        self.assertIn("PRE-AUTH-SIN-BLOQUEO", r.resultado.precondiciones_fallidas)
        self.assertTrue(r.evidencia["servicios"][0]["bloqueo_detectado"])

    def test_el_incumplimiento_gana_aunque_otro_servicio_bloquee(self):
        esc = resultado_esc(ResultadoServicio(22, "ssh", "respondio", 8, (("root", "root"),)),
                            ResultadoServicio(21, "ftp", "bloqueo", 1, ()))
        self.assertEqual(ev(tcp(SSH, FTP), esc)[:2], ("no_cumple", "1"))

    def test_servicio_sin_resultado_en_el_fichero(self):
        esc = resultado_esc(ResultadoServicio(22, "ssh", "respondio", 8, ()))  # falta el 21
        estado, regla, r = ev(tcp(SSH, FTP), esc)
        self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"))
        self.assertEqual(r.evidencia["servicios"][0]["estado"], "no probado")  # el 21, no probado


class CliTest(unittest.TestCase):
    def setUp(self):
        fijar_idioma("es")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dis = Path(self.tmp.name) / "vm"
        with redirect_stdout(io.StringIO()):
            cli.main(["new-device", "vm", "--ip", "192.168.56.101", "--name", "VM", "--root", self.tmp.name])

    def test_decidir_solo_con_opcion(self):
        self.assertFalse(cli._decidir_credenciales(mock.Mock(credentials=False, yes=True)))
        with mock.patch("builtins.input", return_value="n"), redirect_stdout(io.StringIO()):
            self.assertFalse(cli._decidir_credenciales(mock.Mock(credentials=True, yes=False)))
        with redirect_stdout(io.StringIO()):
            self.assertTrue(cli._decidir_credenciales(mock.Mock(credentials=True, yes=True)))

    def test_aviso_intrusivo(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli._decidir_credenciales(mock.Mock(credentials=True, yes=True))
        self.assertIn("INTRUSIVA", buf.getvalue())
        self.assertIn("autorización", buf.getvalue())

    def test_prueba_guarda_json_y_borra_el_anterior(self):
        (self.dis / "credenciales.json").write_text("viejo", encoding="utf-8")
        d = cli.cargar_dispositivo(self.dis)
        esc = tcp(SSH)
        falso = resultado_esc(ResultadoServicio(22, "ssh", "respondio", 8, (("admin", "admin"),)))
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch.object(cred.MotorNmap, "probar", return_value=falso):
            cli._probar_credenciales(mock.Mock(timeout=10, catalogs=None), "nmap", d, esc, usar=True)
        self.assertTrue((self.dis / "credenciales.json").is_file())
        self.assertIn("22/tcp (ssh)", buf.getvalue())
        self.assertIn("aceptados: 1", buf.getvalue())

    def test_sin_servicios_no_prueba(self):
        (self.dis / "credenciales.json").write_text("viejo", encoding="utf-8")
        d = cli.cargar_dispositivo(self.dis)
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli._probar_credenciales(mock.Mock(timeout=10, catalogs=None), "nmap", d, tcp(HTTP), usar=True)
        self.assertFalse((self.dis / "credenciales.json").exists())
        self.assertIn("No hay servicios", buf.getvalue())

    def test_no_usar_borra_el_json_y_no_prueba(self):
        (self.dis / "credenciales.json").write_text("viejo", encoding="utf-8")
        d = cli.cargar_dispositivo(self.dis)
        with redirect_stdout(io.StringIO()), mock.patch.object(cred.MotorNmap, "probar",
                                                               side_effect=AssertionError("no debía probar")):
            cli._probar_credenciales(mock.Mock(timeout=10, catalogs=None), "nmap", d, tcp(SSH), usar=False)
        self.assertFalse((self.dis / "credenciales.json").exists())


if __name__ == "__main__":
    unittest.main()
