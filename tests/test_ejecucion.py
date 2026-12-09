import io
import aislar  # noqa: F401  (aísla la configuración del usuario)
import os
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import criba.__main__ as cli
from criba.dispositivo import crear_dispositivo
from criba.ejecucion import NmapNoEncontrado, ejecutar_escaneo, localizar_nmap, ordenes

from test_evaluadores import xml  # XML de Nmap sintético
from test_ssh import MODERNOS, xml_ssh
from test_banners import xml_banners
from test_tls import xml_tls
from test_vulners import xml_vulners

RAIZ = Path(__file__).resolve().parents[1]
CATS = str(RAIZ / "catalogos")
MATRIZ = str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml")


def nmap_falso(contenidos=None, codigo=0, lanzadas=None):
    """Sustituye a subprocess.run: escribe el XML sintético donde la orden dice -oX."""
    contenidos = contenidos or {"tcp": xml(), "udp": xml("udp", "161,5683")}
    contenidos = {"ssh": xml_ssh(), "tls": xml_tls(), "vulners": xml_vulners(), **contenidos}

    def ejecutor(orden, shell=False, timeout=None):
        assert shell is False
        if lanzadas is not None:
            lanzadas.append(orden)
        salida = orden[orden.index("-oX") + 1]
        guion = orden[orden.index("--script") + 1] if "--script" in orden else ""
        proto = "udp" if "-sU" in orden else "tls" if "ssl" in guion else "banners" if "banner" in guion \
            else "vulners" if guion == "vulners" \
            else "ssh" if guion else "tcp"
        if proto == "banners" and "banners" not in contenidos:  # por defecto, banners sin nada sensible de esos puertos
            pedidos = orden[orden.index("-p") + 1]
            contenidos["banners"] = xml_banners({int(n): {"banner": "hola"} for n in pedidos.split(",")})
        if codigo == 0:
            Path(salida).write_text(contenidos[proto], encoding="utf-8")
        return subprocess.CompletedProcess(orden, codigo)

    return ejecutor


class LocalizarNmapTest(unittest.TestCase):
    def test_en_el_path(self):
        self.assertEqual(localizar_nmap(buscar=lambda _: "/usr/bin/nmap"), "/usr/bin/nmap")

    def test_ruta_de_windows_si_no_esta_en_el_path(self):
        r = localizar_nmap(buscar=lambda _: None, existe=lambda p: p.endswith(r"(x86)\Nmap\nmap.exe"))
        self.assertIn("Nmap", r)

    def test_no_encontrado_explica_que_instalar(self):
        with self.assertRaises(NmapNoEncontrado) as cm:
            localizar_nmap(buscar=lambda _: None, existe=lambda _: False)
        self.assertIn("nmap.org", str(cm.exception))

    def test_ruta_indicada_inexistente(self):
        with self.assertRaises(NmapNoEncontrado):
            localizar_nmap("/no/existe/nmap", existe=lambda _: False)


class EjecutarEscaneoTest(unittest.TestCase):
    def preparar(self, d, **kw):
        destino = Path(d) / "tcp.xml"
        orden = ["nmap", "-sT", "-oX", str(destino) + ".tmp", "10.0.0.2"]
        return orden, destino

    def test_guarda_solo_si_todo_va_bien(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, _, esc = ejecutar_escaneo(orden, destino, "tcp", ejecutor=nmap_falso())
            self.assertTrue(ok and destino.is_file() and esc.terminado)
            self.assertFalse(Path(str(destino) + ".tmp").exists())

    def test_error_de_nmap_no_deja_xml(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, msg, _ = ejecutar_escaneo(orden, destino, "tcp", ejecutor=nmap_falso(codigo=1))
            self.assertFalse(ok)
            self.assertFalse(destino.exists())

    def test_escaneo_incompleto_no_sustituye_al_bueno(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            destino.write_text("BUENO", encoding="utf-8")
            malo = nmap_falso({"tcp": xml(exit_="error")})
            ok, _, _ = ejecutar_escaneo(orden, destino, "tcp", ejecutor=malo)
            self.assertFalse(ok)
            self.assertEqual(destino.read_text(encoding="utf-8"), "BUENO")

    def test_xml_invalido(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, _, _ = ejecutar_escaneo(orden, destino, "tcp", ejecutor=nmap_falso({"tcp": "<roto"}))
            self.assertFalse(ok)
            self.assertFalse(destino.exists())

    def test_tiempo_maximo(self):
        def lento(orden, shell=False, timeout=None):
            raise subprocess.TimeoutExpired(orden, timeout)
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, msg, _ = ejecutar_escaneo(orden, destino, "tcp", ejecutor=lento, tiempo_maximo=5)
            self.assertFalse(ok)
            self.assertIn("tiempo", msg)

    def test_protocolo_distinto_se_rechaza(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, _, _ = ejecutar_escaneo(orden, destino, "udp", ejecutor=nmap_falso())
            self.assertFalse(ok)


class CliEscanearTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.raiz = Path(self.tmp.name)
        self.dis = crear_dispositivo(self.raiz / "dispositivos", "cam1", "192.168.1.20", "Cámara").ruta
        self.nmap = mock.patch.object(cli, "localizar_nmap", return_value="nmap")
        self.nmap.start()
        self.addCleanup(self.nmap.stop)

    def correr(self, args, ejecutor=None, respuesta="s", sondeo=None, sondeo_web=None):
        buf = io.StringIO()
        lanzadas: list = []
        ej = ejecutor or nmap_falso(lanzadas=lanzadas)
        orig = cli.ejecutar_escaneo

        def sin_red(*a, **k):  # las pruebas nunca abren conexiones reales
            raise AssertionError("sondeo MQTT inesperado")

        with mock.patch.object(cli, "ejecutar_escaneo", lambda *a, **k: orig(*a, ejecutor=ej, **k)), \
             mock.patch.object(cli.sondeo_mqtt, "sondear", sondeo or sin_red), \
             mock.patch.object(cli.sondeo_http, "sondear", sondeo_web or sin_red), \
             mock.patch("builtins.input", **({"side_effect": respuesta} if isinstance(respuesta, list)
                                             else {"return_value": respuesta})), redirect_stdout(buf):
            rc = cli.main(args + ["--catalogs", CATS, "--matrix", MATRIZ])
        return rc, buf.getvalue(), lanzadas

    def test_analizar_hace_todo(self):
        rc, salida, lanzadas = self.correr(["analyze", str(self.dis)])
        self.assertEqual(rc, 0)
        self.assertEqual(len(lanzadas), 2)
        for f in ("tcp.xml", "udp.xml", "informe.json", "informe.html"):
            self.assertTrue((self.dis / f).is_file(), f)
        self.assertIn("informe.html", salida)

    def test_sin_confirmacion_no_lanza_nada(self):
        rc, _, lanzadas = self.correr(["scan", str(self.dis)], respuesta="n")
        self.assertEqual((rc, lanzadas), (1, []))

    def test_si_omite_la_confirmacion(self):
        with mock.patch("builtins.input", side_effect=AssertionError("no debe preguntar")):
            buf = io.StringIO()
            lanzadas: list = []
            orig = cli.ejecutar_escaneo
            ej = nmap_falso(lanzadas=lanzadas)
            with mock.patch.object(cli, "ejecutar_escaneo", lambda *a, **k: orig(*a, ejecutor=ej, **k)), redirect_stdout(buf):
                rc = cli.main(["scan", str(self.dis), "--yes", "--catalogs", CATS])
        self.assertEqual((rc, len(lanzadas)), (0, 2))

    def test_solo_tcp(self):
        rc, _, lanzadas = self.correr(["scan", str(self.dis), "--yes", "--tcp-only"])
        self.assertEqual((rc, len(lanzadas)), (0, 1))
        self.assertIn("-sT", lanzadas[0])

    def test_tcp_sin_paquetes_crudos(self):
        # Probado en Windows con una VM en adaptador puente: sin --unprivileged Nmap daba el host por caído.
        _, _, lanzadas = self.correr(["scan", str(self.dis), "--yes", "--tcp-only"])
        self.assertIn("--unprivileged", lanzadas[0])
        self.assertNotIn("-sS", lanzadas[0])

    def test_host_caido_se_avisa(self):
        caido = {"tcp": xml(host="down"), "udp": xml("udp", "161,5683", host="down")}
        _, salida, _ = self.correr(["scan", str(self.dis), "--yes"], ejecutor=nmap_falso(contenidos=caido))
        self.assertEqual(salida.count("host caído"), 2)

    def test_host_vivo_no_avisa(self):
        _, salida, _ = self.correr(["scan", str(self.dis), "--yes"])
        self.assertNotIn("host caído", salida)

    def con_ssh(self, **kw):
        return {"tcp": xml(puertos=[(22, "open", "ssh", "OpenSSH")]), "udp": xml("udp", "161,5683"), **kw}

    def test_con_ssh_abierto_se_lanza_el_escaneo_ssh_y_c11_se_evalua(self):
        _, salida, lanzadas = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=None)
        self.assertEqual(len(lanzadas), 2)  # sin SSH en el TCP: solo TCP y UDP
        lanz: list = []
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(self.con_ssh(), lanzadas=lanz))
        self.assertEqual(rc, 0)
        self.assertEqual(len(lanz), 4)  # TCP, SSH, banners y UDP
        ssh = next(o for o in lanz if "ssh2-enum-algos,sshv1" in o)
        self.assertEqual(ssh[ssh.index("-p") + 1], "22")
        self.assertEqual(ssh[-1], "192.168.1.20")
        self.assertIn("ssh2-enum-algos,sshv1", ssh)
        self.assertTrue((self.dis / "ssh.xml").is_file())
        self.assertIn("SSH", salida)
        import json
        inf = json.loads((self.dis / "informe.json").read_text(encoding="utf-8"))
        c11 = next(c for c in inf["controles"] if c["control"] == "CRIBA-C11")
        self.assertEqual(c11["estado"], "cumple")
        self.assertIn("22/tcp", c11["evidencia"])

    def test_sin_ssh_no_se_lanza_y_se_borra_el_ssh_xml_antiguo(self):
        (self.dis / "ssh.xml").write_text("viejo", encoding="utf-8")
        rc, salida, lanzadas = self.correr(["scan", str(self.dis), "--yes"])
        self.assertEqual((rc, len(lanzadas)), (0, 2))
        self.assertFalse((self.dis / "ssh.xml").exists())
        self.assertIn("No se ha detectado SSH", salida)

    def test_puerto_con_nombre_ssh_sin_identificar_no_lanza_el_escaneo_ssh(self):
        # method="table": Nmap adivina el servicio por el número de puerto, no lo ha sondeado.
        tcp = xml(puertos=[(22, "open", "ssh", None, None, "table")])
        lanz: list = []
        rc, _, _ = self.correr(["scan", str(self.dis), "--yes"],
                               ejecutor=nmap_falso(self.con_ssh(tcp=tcp), lanzadas=lanz))
        self.assertEqual(rc, 0)
        self.assertFalse(any("ssh2-enum-algos,sshv1" in o for o in lanz))
        self.assertFalse((self.dis / "ssh.xml").exists())

    def con_mqtt(self, servicio="mqtt", tunel=None, metodo=None):
        return {"tcp": xml(puertos=[(1883, "open", servicio, "Mosquitto", tunel, metodo)]), "udp": xml("udp", "161,5683")}

    def sondeo_falso(self, llamadas, **kw):
        from criba.mqtt import SondeoMqtt, SondeoPuerto

        def sondear(ip, puertos, **_):
            llamadas.append((ip, dict(puertos)))
            return SondeoMqtt(ip, "2026-11-12T08:00:00+00:00",
                              tuple(SondeoPuerto(n, tls, **kw) for n, tls in sorted(puertos.items())))
        return sondear

    def c06(self):
        import json
        inf = json.loads((self.dis / "informe.json").read_text(encoding="utf-8"))
        return next(c for c in inf["controles"] if c["control"] == "CRIBA-C06")

    def test_con_mqtt_abierto_se_sondea_y_c06_no_cumple_si_acepta_anonimos(self):
        ll: list = []
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(self.con_mqtt()),
                                    sondeo=self.sondeo_falso(ll, resultado="connack", codigo_connack=0,
                                                             suscripcion="aceptada", codigo_suback=0))
        self.assertEqual(rc, 0)
        self.assertEqual(ll, [("192.168.1.20", {1883: False})])  # solo la IP registrada y el puerto del TCP
        self.assertTrue((self.dis / "mqtt.json").is_file())
        self.assertFalse((self.dis / "mqtt.json.tmp").exists())
        self.assertIn("1883/tcp: connack", salida)
        c = self.c06()
        self.assertEqual(c["estado"], "no_cumple")
        self.assertEqual(c["evidencia"]["1883/tcp"]["codigo_de_retorno_connack"], 0)

    def test_mqtt_que_rechaza_anonimos_cumple(self):
        rc, _, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(self.con_mqtt()),
                               sondeo=self.sondeo_falso([], resultado="connack", codigo_connack=5))
        self.assertEqual((rc, self.c06()["estado"]), (0, "cumple"))

    def test_mqtt_sobre_tls_se_sondea_con_tls(self):
        ll: list = []
        self.correr(["scan", str(self.dis), "--yes"], ejecutor=nmap_falso(self.con_mqtt(tunel="ssl")),
                    sondeo=self.sondeo_falso(ll, resultado="connack", codigo_connack=5))
        self.assertEqual(ll[0][1], {1883: True})

    def test_sin_mqtt_no_se_sondea_y_se_borra_el_mqtt_json_antiguo(self):
        (self.dis / "mqtt.json").write_text("viejo", encoding="utf-8")
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"])
        self.assertEqual(rc, 0)
        self.assertFalse((self.dis / "mqtt.json").exists())
        self.assertIn("No se ha detectado MQTT", salida)
        self.assertEqual(self.c06()["estado"], "cumple")  # ausencia con escaneo válido

    def test_nombre_real_de_mosquitto_se_sondea(self):
        ll: list = []
        self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(self.con_mqtt("mosquitto version 2.0.18")),
                    sondeo=self.sondeo_falso(ll, resultado="connack", codigo_connack=0, suscripcion="aceptada", codigo_suback=0))
        self.assertEqual(ll, [("192.168.1.20", {1883: False})])
        self.assertEqual(self.c06()["estado"], "no_cumple")

    def test_otro_servicio_en_otro_puerto_no_se_sondea(self):
        tcp = {"tcp": xml(puertos=[(2121, "open", "ftp", "vsftpd")]), "udp": xml("udp", "161,5683")}
        rc, _, _ = self.correr(["scan", str(self.dis), "--yes"], ejecutor=nmap_falso(tcp))  # sin_red fallaría
        self.assertEqual(rc, 0)
        self.assertFalse((self.dis / "mqtt.json").exists())

    def test_solo_udp_no_toca_el_mqtt_json(self):
        (self.dis / "mqtt.json").write_text("anterior", encoding="utf-8")
        rc, _, _ = self.correr(["scan", str(self.dis), "--yes", "--udp-only"])
        self.assertEqual(rc, 0)
        self.assertEqual((self.dis / "mqtt.json").read_text(encoding="utf-8"), "anterior")

    def test_fallo_del_tcp_no_sondea_mqtt(self):
        rc, _, _ = self.correr(["scan", str(self.dis), "--yes", "--tcp-only"], ejecutor=nmap_falso(self.con_mqtt(), codigo=1))
        self.assertEqual(rc, 1)

    def test_el_aviso_previo_menciona_mqtt_solo_si_hay_tcp(self):
        _, con, _ = self.correr(["scan", str(self.dis)], respuesta="n")
        _, sin, _ = self.correr(["scan", str(self.dis), "--udp-only"], respuesta="n")
        self.assertIn("MQTT", con)
        self.assertNotIn("MQTT", sin)

    def con_web(self, *puertos):
        puertos = puertos or ((80, "open", "http", "lighttpd"),)
        return {"tcp": xml(puertos=list(puertos)), "udp": xml("udp", "161,5683")}

    def web_falso(self, llamadas, codigo_admin=401):
        from criba.rutas import PuertoWeb, RutaSondeada, SondeoHttp

        def sondear(ip, puertos, catalogo, **_):
            llamadas.append((ip, dict(puertos), catalogo.rutas))
            return SondeoHttp(ip, "2026-11-12T08:00:00+00:00", f"{catalogo.nombre}@{catalogo.version}", tuple(
                PuertoWeb(n, tls, RutaSondeada("/criba-x", "respuesta", 404), tuple(
                    RutaSondeada(r, "respuesta", codigo_admin if r == "/admin" else 200 if r == "/" else 404)
                    for r in catalogo.rutas))
                for n, tls in sorted(puertos.items())))
        return sondear

    def c05(self):
        import json
        inf = json.loads((self.dis / "informe.json").read_text(encoding="utf-8"))
        return next(c for c in inf["controles"] if c["control"] == "CRIBA-C05")

    def test_con_interfaz_web_se_sondean_las_rutas_del_catalogo(self):
        ll: list = []
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"],
                                    ejecutor=nmap_falso(self.con_web((80, "open", "http", "x"), (443, "open", "http", "x", "ssl"))),
                                    sondeo_web=self.web_falso(ll))
        self.assertEqual(rc, 0)
        self.assertEqual(len(ll), 1)
        self.assertEqual(ll[0][:2], ("192.168.1.20", {80: False, 443: True}))  # solo la IP registrada y los puertos del TCP
        self.assertIn("/admin", ll[0][2])  # la lista de rutas del proyecto
        self.assertTrue((self.dis / "http.json").is_file())
        self.assertFalse((self.dis / "http.json.tmp").exists())
        self.assertIn("80/tcp: 15 rutas probadas; piden autenticación: 1; accesibles sin autenticar: 0", salida)
        self.assertEqual(self.c05()["estado"], "cumple")

    def test_ruta_de_administracion_accesible_no_cumple(self):
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(self.con_web()),
                                    sondeo_web=self.web_falso([], codigo_admin=200))
        self.assertEqual((rc, self.c05()["estado"]), (0, "no_cumple"))
        self.assertIn("accesibles sin autenticar: 1", salida)

    def test_sin_interfaz_web_no_se_sondea_y_se_borra_el_http_json_antiguo(self):
        (self.dis / "http.json").write_text("viejo", encoding="utf-8")
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"])
        self.assertEqual(rc, 0)
        self.assertFalse((self.dis / "http.json").exists())
        self.assertIn("No se ha detectado interfaz web", salida)
        self.assertEqual(self.c05()["estado"], "cumple")  # ausencia con escaneo válido

    def test_sin_lista_de_rutas_no_se_sondea(self):
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            cats = Path(tmp) / "catalogos"
            shutil.copytree(CATS, cats)
            (cats / "http" / "rutas_admin.yaml").unlink()
            buf = io.StringIO()
            orig = cli.ejecutar_escaneo
            ej = nmap_falso(self.con_web())

            def sin_red(*a, **k):
                raise AssertionError("sondeo inesperado")

            with mock.patch.object(cli, "ejecutar_escaneo", lambda *a, **k: orig(*a, ejecutor=ej, **k)), \
                 mock.patch.object(cli.sondeo_http, "sondear", sin_red), redirect_stdout(buf):
                rc = cli.main(["scan", str(self.dis), "--yes", "--tcp-only", "--catalogs", str(cats), "--matrix", MATRIZ])
        self.assertEqual(rc, 0)
        self.assertIn("Falta la lista de rutas", buf.getvalue())
        self.assertFalse((self.dis / "http.json").exists())

    def test_solo_udp_no_toca_el_http_json(self):
        (self.dis / "http.json").write_text("anterior", encoding="utf-8")
        rc, _, _ = self.correr(["scan", str(self.dis), "--yes", "--udp-only"])
        self.assertEqual(rc, 0)
        self.assertEqual((self.dis / "http.json").read_text(encoding="utf-8"), "anterior")

    def test_el_aviso_previo_menciona_las_rutas_solo_si_hay_tcp(self):
        _, con, _ = self.correr(["scan", str(self.dis)], respuesta="n")
        _, sin, _ = self.correr(["scan", str(self.dis), "--udp-only"], respuesta="n")
        self.assertIn("rutas de administración", con)
        self.assertNotIn("rutas de administración", sin)

    def c04(self):
        import json
        inf = json.loads((self.dis / "informe.json").read_text(encoding="utf-8"))
        return next(c for c in inf["controles"] if c["control"] == "CRIBA-C04")

    def test_con_web_tls_se_lanza_el_escaneo_tls_y_c04_se_evalua(self):
        lanz: list = []
        web = self.con_web((443, "open", "http", "nginx", "ssl"), (8443, "open", "https-alt", "x"), (80, "open", "http", "nginx"))
        web["tls"] = xml_tls(puertos=[(443, {"TLSv1.2": ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",)}),
                                      (8443, {"TLSv1.0": ("TLS_RSA_WITH_AES_128_CBC_SHA",)})])
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(web, lanzadas=lanz),
                                    sondeo_web=self.web_falso([]))
        self.assertEqual(rc, 0)
        tls = [o for o in lanz if "ssl-enum-ciphers" in o]
        self.assertEqual(len(tls), 1)
        self.assertEqual(tls[0][tls[0].index("-p") + 1], "443,8443")  # solo los puertos web con TLS
        self.assertEqual(tls[0][-1], "192.168.1.20")
        self.assertTrue((self.dis / "tls.xml").is_file())
        self.assertFalse((self.dis / "tls.xml.tmp").exists())
        c = self.c04()
        self.assertEqual(c["estado"], "no_cumple")
        self.assertEqual(c["evidencia"]["8443/tcp"]["versiones_obsoletas"], ["TLSv1.0"])

    def test_sin_web_tls_no_se_lanza_y_se_borra_el_tls_xml_antiguo(self):
        (self.dis / "tls.xml").write_text("viejo", encoding="utf-8")
        lanz: list = []
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(self.con_web(), lanzadas=lanz),
                                    sondeo_web=self.web_falso([]))
        self.assertEqual(rc, 0)
        self.assertFalse(any("ssl-enum-ciphers" in o for o in lanz))
        self.assertFalse((self.dis / "tls.xml").exists())
        self.assertIn("No se ha detectado interfaz web con TLS", salida)
        self.assertEqual(self.c04()["estado"], "no_cumple")  # el puerto 80 responde en claro

    def test_fallo_del_escaneo_tls_no_genera_informe(self):
        def ejecutor(orden, shell=False, timeout=None):
            if "ssl-enum-ciphers" in orden:
                return subprocess.CompletedProcess(orden, 1)
            return nmap_falso(self.con_web((443, "open", "http", "nginx", "ssl")))(orden, shell, timeout)

        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=ejecutor, sondeo_web=self.web_falso([]))
        self.assertEqual(rc, 1)
        self.assertIn("TLS", salida)
        self.assertFalse((self.dis / "tls.xml").exists())
        self.assertFalse((self.dis / "informe.json").exists())

    def test_solo_udp_no_toca_el_tls_xml(self):
        (self.dis / "tls.xml").write_text("anterior", encoding="utf-8")
        rc, _, _ = self.correr(["scan", str(self.dis), "--yes", "--udp-only"])
        self.assertEqual(rc, 0)
        self.assertEqual((self.dis / "tls.xml").read_text(encoding="utf-8"), "anterior")

    def test_commands_incluye_la_orden_tls(self):
        _, salida, _ = self.correr(["commands", str(self.dis)])
        self.assertIn("--script ssl-enum-ciphers", salida)
        self.assertIn("-p 443 ", salida)  # sin tcp.xml: puerto por defecto
        self.assertNotIn(".tmp", salida)

    def c09(self):
        import json
        inf = json.loads((self.dis / "informe.json").read_text(encoding="utf-8"))
        return next(c for c in inf["controles"] if c["control"] == "CRIBA-C09")

    def test_se_capturan_los_banners_de_los_puertos_abiertos(self):
        lanz: list = []
        tcp = xml(puertos=[(22, "open", "ssh", "OpenSSH"), (21, "open", "ftp", "vsftpd"), (23, "closed", "telnet", None)])
        cont = self.con_ssh(tcp=tcp, banners=xml_banners({21: {"banner": "220 hola"}, 22: {"banner": "SSH-2.0 password=x"}}))
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(cont, lanzadas=lanz))
        self.assertEqual(rc, 0)
        ban = [o for o in lanz if "banner,http-headers" in o]
        self.assertEqual(len(ban), 1)
        self.assertEqual(ban[0][ban[0].index("-p") + 1], "21-22")  # solo los abiertos
        self.assertEqual(ban[0][-1], "192.168.1.20")
        self.assertTrue((self.dis / "banners.xml").is_file())
        c = self.c09()
        self.assertEqual(c["estado"], "no_cumple")
        self.assertEqual(c["evidencia"]["patrones_encontrados"], [{"puerto": "22/tcp", "origen": "banner", "patron": "credencial"}])
        self.assertNotIn("password=x", (self.dis / "informe.json").read_text(encoding="utf-8"))
        self.assertNotIn("password=x", (self.dis / "informe.html").read_text(encoding="utf-8"))

    def test_sin_puertos_abiertos_no_se_capturan_banners_y_se_borra_el_fichero_antiguo(self):
        (self.dis / "banners.xml").write_text("viejo", encoding="utf-8")
        lanz: list = []
        rc, _, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(lanzadas=lanz))
        self.assertEqual(rc, 0)
        self.assertFalse(any("banner,http-headers" in o for o in lanz))
        self.assertFalse((self.dis / "banners.xml").exists())
        self.assertEqual(self.c09()["estado"], "sin_evidencia_suficiente")

    def test_fallo_de_la_captura_de_banners_no_genera_informe(self):
        def ejecutor(orden, shell=False, timeout=None):
            if "banner,http-headers" in orden:
                return subprocess.CompletedProcess(orden, 1)
            return nmap_falso(self.con_ssh())(orden, shell, timeout)

        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=ejecutor)
        self.assertEqual(rc, 1)
        self.assertIn("banners", salida)
        self.assertFalse((self.dis / "banners.xml").exists())
        self.assertFalse((self.dis / "informe.json").exists())

    def test_solo_udp_no_toca_el_banners_xml(self):
        (self.dis / "banners.xml").write_text("anterior", encoding="utf-8")
        rc, _, _ = self.correr(["scan", str(self.dis), "--yes", "--udp-only"])
        self.assertEqual(rc, 0)
        self.assertEqual((self.dis / "banners.xml").read_text(encoding="utf-8"), "anterior")

    def test_commands_incluye_la_orden_de_banners(self):
        _, salida, _ = self.correr(["commands", str(self.dis)])
        self.assertIn("--script banner,http-headers", salida)

    def con_versiones(self, **kw):
        """TCP con CPE y versión en SSH (como el de la VM) y MQTT sin versión."""
        from test_vulnerabilidades import MQTT, SSH
        tcp = ('<nmaprun scanner="nmap" args="nmap" start="1794550000" version="7.993">'
               '<scaninfo type="connect" protocol="tcp" numservices="65535" services="1-65535"/>'
               f'<host><status state="up"/><ports>{SSH}{MQTT}</ports></host>'
               '<runstats><finished exit="success"/></runstats></nmaprun>')
        return {"tcp": tcp, "udp": xml("udp", "161,5683"), **kw}

    def mqtt_rechaza(self):
        from criba.mqtt import SondeoMqtt, SondeoPuerto
        return lambda ip, puertos, **_: SondeoMqtt(ip, "2026-11-15T08:00:00+00:00", tuple(
            SondeoPuerto(n, tls, "connack", 5) for n, tls in sorted(puertos.items())))

    def vulners_lanzado(self, lanz):
        return [o for o in lanz if "vulners" in o]

    def test_con_yes_y_sin_opcion_no_se_pregunta_ni_se_hace(self):
        (self.dis / "vulners.xml").write_text("viejo", encoding="utf-8")
        lanz: list = []
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], respuesta=[],
                                    ejecutor=nmap_falso(self.con_versiones(), lanzadas=lanz), sondeo=self.mqtt_rechaza())
        self.assertEqual(rc, 0)
        self.assertEqual(self.vulners_lanzado(lanz), [])
        self.assertNotIn("vulners.com", salida)
        self.assertFalse((self.dis / "vulners.xml").exists())  # el de otra ejecución no se mezcla

    def test_con_opcion_y_yes_se_hace_avisando_de_lo_que_se_envia(self):
        lanz: list = []
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes", "--vulners"], respuesta=[],
                                    ejecutor=nmap_falso(self.con_versiones(), lanzadas=lanz), sondeo=self.mqtt_rechaza())
        self.assertEqual(rc, 0)
        (orden,) = self.vulners_lanzado(lanz)
        self.assertEqual(orden[orden.index("-p") + 1], "22")  # solo los servicios con versión
        self.assertEqual(orden[-1], "192.168.1.20")
        self.assertIn("vulners.com", salida)
        self.assertIn("fabricante, el producto y la versión", salida)
        self.assertTrue((self.dis / "vulners.xml").is_file())
        c07 = json.loads((self.dis / "informe.json").read_text(encoding="utf-8"))
        c07 = next(c for c in c07["controles"] if c["control"] == "CRIBA-C07")
        self.assertIn("comparacion_en_linea", c07["evidencia"])

    def test_sin_opcion_se_pregunta_y_se_respeta_la_respuesta(self):
        for respuestas, hecho in ((["s", "n"], False), (["s", ""], False), (["s", "s"], True)):
            lanz: list = []
            rc, salida, _ = self.correr(["analyze", str(self.dis)], respuesta=list(respuestas),
                                        ejecutor=nmap_falso(self.con_versiones(), lanzadas=lanz), sondeo=self.mqtt_rechaza())
            self.assertEqual(rc, 0, respuestas)
            self.assertEqual(bool(self.vulners_lanzado(lanz)), hecho, respuestas)
            self.assertIn("vulners.com", salida)

    def test_con_opcion_y_sin_yes_pide_su_propia_confirmacion(self):
        lanz: list = []
        self.correr(["analyze", str(self.dis), "--vulners"], respuesta=["s", "n"],
                    ejecutor=nmap_falso(self.con_versiones(), lanzadas=lanz), sondeo=self.mqtt_rechaza())
        self.assertEqual(self.vulners_lanzado(lanz), [])

    def test_si_vulners_falla_el_informe_se_genera_igual(self):
        def ejecutor(orden, shell=False, timeout=None):
            if "vulners" in orden:
                return subprocess.CompletedProcess(orden, 1)
            return nmap_falso(self.con_versiones())(orden, shell, timeout)

        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes", "--vulners"], respuesta=[], ejecutor=ejecutor,
                                    sondeo=self.mqtt_rechaza())
        self.assertEqual(rc, 0)
        self.assertIn("ha fallado", salida)
        self.assertFalse((self.dis / "vulners.xml").exists())
        self.assertTrue((self.dis / "informe.json").exists())

    def test_sin_servicios_con_version_no_se_hace(self):
        lanz: list = []
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes", "--vulners"], respuesta=[],
                                    ejecutor=nmap_falso(self.con_ssh(), lanzadas=lanz))
        self.assertEqual(rc, 0)
        self.assertEqual(self.vulners_lanzado(lanz), [])
        self.assertIn("No hay servicios con versión identificada", salida)

    def test_solo_udp_no_pregunta_ni_toca_el_vulners_xml(self):
        (self.dis / "vulners.xml").write_text("anterior", encoding="utf-8")
        rc, salida, _ = self.correr(["scan", str(self.dis), "--udp-only"], respuesta=["s"])
        self.assertEqual(rc, 0)
        self.assertNotIn("vulners.com", salida)
        self.assertEqual((self.dis / "vulners.xml").read_text(encoding="utf-8"), "anterior")

    def test_commands_incluye_la_orden_de_vulners_como_opcional(self):
        _, salida, _ = self.correr(["commands", str(self.dis)])
        self.assertIn("Opcional, en línea", salida)
        self.assertIn("--script vulners", salida)

    def test_solo_udp_no_toca_ni_lanza_ssh(self):
        (self.dis / "ssh.xml").write_text("anterior", encoding="utf-8")
        rc, _, lanzadas = self.correr(["scan", str(self.dis), "--yes", "--udp-only"])
        self.assertEqual((rc, len(lanzadas)), (0, 1))
        self.assertEqual((self.dis / "ssh.xml").read_text(encoding="utf-8"), "anterior")

    def test_fallo_del_escaneo_ssh_no_deja_xml_y_no_hay_informe(self):
        def ejecutor(orden, shell=False, timeout=None):
            if "--script" in orden:
                return subprocess.CompletedProcess(orden, 1)
            return nmap_falso(self.con_ssh())(orden, shell, timeout)
        (self.dis / "ssh.xml").write_text("viejo", encoding="utf-8")
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=ejecutor)
        self.assertEqual(rc, 1)
        self.assertFalse((self.dis / "ssh.xml").exists())
        self.assertFalse((self.dis / "informe.html").exists())
        self.assertIn("SSH", salida)

    def test_el_aviso_previo_menciona_ssh_solo_si_hay_tcp(self):
        _, salida, _ = self.correr(["scan", str(self.dis), "--yes"])
        self.assertIn("ssh2-enum-algos", salida)
        _, salida, _ = self.correr(["scan", str(self.dis), "--yes", "--udp-only"])
        self.assertNotIn("ssh2-enum-algos", salida)

    def test_commands_incluye_el_escaneo_ssh(self):
        _, salida, _ = self.correr(["commands", str(self.dis)])
        self.assertIn("ssh2-enum-algos,sshv1", salida)
        self.assertIn("22", salida)
        (self.dis / "tcp.xml").write_text(xml(puertos=[(2222, "open", "ssh", "OpenSSH")]), encoding="utf-8")
        _, salida, _ = self.correr(["commands", str(self.dis)])
        self.assertIn("2222", salida)

    def test_orden_con_ip_del_dispositivo_y_sin_shell(self):
        _, _, lanzadas = self.correr(["scan", str(self.dis), "--yes"])
        for o in lanzadas:
            self.assertEqual(o[-1], "192.168.1.20")
            self.assertIsInstance(o, list)

    def test_fallo_de_nmap_no_genera_informe(self):
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(codigo=1))
        self.assertEqual(rc, 1)
        self.assertFalse((self.dis / "informe.html").exists())
        self.assertIn("No se genera el informe", salida)

    def test_acepta_solo_el_id(self):
        cwd = os.getcwd()
        os.chdir(self.raiz)
        self.addCleanup(os.chdir, cwd)
        rc, _, lanzadas = self.correr(["scan", "cam1", "--yes", "--tcp-only"])
        self.assertEqual((rc, len(lanzadas)), (0, 1))

    def test_id_con_ruta_peligrosa(self):
        rc, salida, _ = self.correr(["scan", "../../etc", "--yes"])
        self.assertEqual(rc, 1)

    def test_nmap_no_instalado(self):
        self.nmap.stop()
        with mock.patch.object(cli, "localizar_nmap", side_effect=NmapNoEncontrado("No se encuentra Nmap. nmap.org")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["scan", str(self.dis), "--yes", "--catalogs", CATS])
        self.assertEqual(rc, 1)
        self.assertIn("Nmap", buf.getvalue())
        self.nmap.start()


class AyudaTest(unittest.TestCase):
    """El contenido de la ayuda en cada idioma se prueba en test_i18n.py; aquí, solo el comportamiento de la orden."""

    def test_help_y_sin_argumentos_muestran_lo_mismo(self):
        a, b = io.StringIO(), io.StringIO()
        with redirect_stdout(a):
            self.assertEqual(cli.main(["help"]), 0)
        with redirect_stdout(b):
            self.assertEqual(cli.main([]), 0)
        self.assertEqual(a.getvalue(), b.getvalue())
        self.assertIn("REQUISITOS", a.getvalue())

    def test_orden_desconocida_remite_a_la_ayuda(self):
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):  # el rechazo de argparse va a stderr
            rc = cli.main(["haceralgo"])
        self.assertNotEqual(rc, 0)
        self.assertIn("python -m criba help", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
