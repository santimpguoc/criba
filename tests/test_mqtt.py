"""Sondeo MQTT y control C06. El broker de las pruebas es SINTÉTICO (un servidor local mínimo en 127.0.0.1);
hay que contrastarlo con un broker real."""

import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from criba.escaneo import leer_xml_nmap
from criba.evaluadores import Contexto, evaluar_control
from criba.matriz import cargar_matriz
from criba.mqtt import (
    SondeoMqtt, SondeoPuerto, a_json, guardar, leer_fichero_mqtt, leer_json, paquete_connect, paquete_subscribe,
    puertos_mqtt_de, sondear, sondear_puerto,
)
from test_evaluadores import xml

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = cargar_matriz(str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"))
PUBLISH = b"\x30\x05\x00\x01t" + b"xy"  # mensaje retenido de 2 bytes en el tema "t"


class Broker:
    """Servidor local de un solo uso: lee el CONNECT, contesta `connack` y, tras el SUBSCRIBE, `suback`."""

    def __init__(self, connack=b"\x20\x02\x00\x00", suback=b"\x90\x03\x00\x01\x00"):
        self.connack, self.suback, self.recibido = connack, suback, b""
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.puerto = self.srv.getsockname()[1]
        self.hilo = threading.Thread(target=self._atender, daemon=True)
        self.hilo.start()

    def _atender(self):
        try:
            c, _ = self.srv.accept()
        except OSError:
            return
        with c:
            c.settimeout(3)
            try:
                self.recibido += c.recv(4096)
                if self.connack is None:
                    return
                if self.connack == "callar":
                    c.recv(4096)
                    return
                c.sendall(self.connack)
                if self.connack[-1:] != b"\x00" or len(self.connack) != 4:
                    return
                self.recibido += c.recv(4096)
                if self.suback == "callar":
                    c.recv(4096)
                    return
                if self.suback:
                    c.sendall(self.suback)
                    self.recibido += c.recv(4096)
            except OSError:
                pass

    def cerrar(self):
        self.srv.close()
        self.hilo.join(3)


def probar(**kw) -> tuple[SondeoPuerto, Broker]:
    b = Broker(**kw)
    try:
        return sondear_puerto("127.0.0.1", b.puerto, tiempo=1.0), b
    finally:
        b.cerrar()


class PaquetesTest(unittest.TestCase):
    def test_connect_es_anonimo_y_3_1_1(self):
        p = paquete_connect("criba-ab")
        self.assertEqual(p, b"\x10\x14\x00\x04MQTT\x04\x02\x00\x3c\x00\x08criba-ab")
        self.assertEqual(p[9] & 0xC4, 0)  # sin usuario, sin contraseña, sin testamento

    def test_subscribe(self):
        self.assertEqual(paquete_subscribe("#"), b"\x82\x06\x00\x01\x00\x01#\x00")


class SondeoTest(unittest.TestCase):
    def test_anonimo_aceptado(self):
        r, b = probar()
        self.assertEqual((r.resultado, r.codigo_connack, r.suscripcion, r.codigo_suback), ("connack", 0, "aceptada", 0))
        self.assertTrue(r.anonimo_aceptado and r.conexion_resuelta and not r.rechazo_explicito)
        self.assertTrue(b.recibido.startswith(b"\x10"))
        self.assertIn(b"\x82\x06\x00\x01\x00\x01#\x00", b.recibido)
        self.assertTrue(b.recibido.endswith(b"\xe0\x00"))  # se despide
        self.assertNotIn(b"\x30", b.recibido[:1])  # nunca publica

    def test_rechazo_explicito(self):
        for cod in (4, 5):
            r, b = probar(connack=bytes([0x20, 2, 0, cod]))
            self.assertEqual((r.resultado, r.codigo_connack, r.suscripcion), ("connack", cod, None))
            self.assertTrue(r.rechazo_explicito and r.conexion_resuelta and not r.anonimo_aceptado)
            self.assertNotIn(b"\x82", b.recibido)  # sin conexión aceptada no se intenta suscribir

    def test_rechazo_por_otro_motivo_no_resuelve(self):
        for cod in (1, 2, 3, 77):
            r, _ = probar(connack=bytes([0x20, 2, 0, cod]))
            self.assertEqual(r.codigo_connack, cod)
            self.assertFalse(r.conexion_resuelta or r.rechazo_explicito or r.anonimo_aceptado)

    def test_suscripcion_rechazada(self):
        r, _ = probar(suback=b"\x90\x03\x00\x01\x80")
        self.assertEqual((r.codigo_connack, r.suscripcion, r.codigo_suback), (0, "rechazada", 0x80))
        self.assertTrue(r.conexion_resuelta)
        self.assertFalse(r.anonimo_aceptado or r.rechazo_explicito)

    def test_mensajes_antes_del_suback_se_descartan(self):
        r, _ = probar(suback=PUBLISH * 3 + b"\x90\x03\x00\x01\x00")
        self.assertEqual(r.suscripcion, "aceptada")

    def test_sin_suback(self):
        self.assertEqual(probar(suback="callar")[0].suscripcion, "sin_respuesta")
        self.assertEqual(probar(suback=b"")[0].suscripcion, "conexion_cerrada")
        self.assertEqual(probar(suback=b"\x90\x03\x00\x01\x05")[0].suscripcion, "respuesta_invalida")
        self.assertEqual(probar(suback=b"\x90\x02\x00\x01")[0].suscripcion, "respuesta_invalida")
        self.assertEqual(probar(suback=b"\x30\xff\xff\xff\xff\x01")[0].suscripcion, "respuesta_invalida")

    def test_demasiados_mensajes_no_es_aceptada(self):
        r, _ = probar(suback=b"\xd0\x00" * 300 + b"\x90\x03\x00\x01\x00")
        self.assertEqual(r.suscripcion, "sin_respuesta")

    def test_sin_connack(self):
        self.assertEqual(probar(connack="callar")[0].resultado, "sin_respuesta")
        self.assertEqual(probar(connack=None)[0].resultado, "conexion_cerrada")
        self.assertEqual(probar(connack=b"HTTP/1.1 400\r\n")[0].resultado, "respuesta_invalida")
        self.assertEqual(probar(connack=b"\x20\x03\x00\x00\x00")[0].resultado, "respuesta_invalida")
        for r in (probar(connack="callar")[0], probar(connack=None)[0]):
            self.assertFalse(r.conexion_resuelta or r.anonimo_aceptado or r.rechazo_explicito)
            self.assertIsNone(r.codigo_connack)

    def test_puerto_cerrado(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        puerto = s.getsockname()[1]
        s.close()
        self.assertEqual(sondear_puerto("127.0.0.1", puerto, tiempo=1.0).resultado, "error_conexion")

    def test_tls_contra_servidor_sin_tls(self):
        b = Broker(connack=b"esto no es TLS\r\n\r\n")
        try:
            self.assertEqual(sondear_puerto("127.0.0.1", b.puerto, tls=True, tiempo=1.0).resultado, "error_tls")
        finally:
            b.cerrar()

    def test_sondear_recorre_los_puertos(self):
        vistos = []

        def conectar(ip, puerto, tiempo):
            vistos.append((ip, puerto))
            raise OSError("sin red")

        s = sondear("192.168.1.20", {8883: True, 1883: False}, conectar=conectar)
        self.assertEqual(vistos, [("192.168.1.20", 1883), ("192.168.1.20", 8883)])
        self.assertEqual([(p.numero, p.tls, p.resultado) for p in s.puertos],
                         [(1883, False, "error_conexion"), (8883, True, "error_conexion")])
        self.assertEqual(s.objetivo, "192.168.1.20")
        self.assertTrue(s.fecha.endswith("+00:00"))


def sondeo(*puertos: SondeoPuerto) -> SondeoMqtt:
    return SondeoMqtt("192.168.1.20", "2026-11-12T08:00:00+00:00", tuple(puertos))


ACEPTA = dict(resultado="connack", codigo_connack=0, suscripcion="aceptada", codigo_suback=0)
RECHAZA = dict(resultado="connack", codigo_connack=5)


class FicheroTest(unittest.TestCase):
    def test_ida_y_vuelta(self):
        s = sondeo(SondeoPuerto(1883, False, **ACEPTA), SondeoPuerto(8883, True, **RECHAZA),
                   SondeoPuerto(1884, False, "sin_respuesta"))
        self.assertEqual(leer_json(a_json(s)), s)
        with tempfile.TemporaryDirectory() as d:
            destino = Path(d) / "mqtt.json"
            guardar(s, destino)
            self.assertEqual(leer_fichero_mqtt(destino), s)
            self.assertEqual([f.name for f in Path(d).iterdir()], ["mqtt.json"])

    def test_no_guarda_mensajes(self):
        claves = set(json.loads(a_json(sondeo(SondeoPuerto(1883, False, **ACEPTA))))["puertos"][0])
        self.assertEqual(claves, {"puerto", "tls", "resultado", "codigo_connack", "suscripcion", "codigo_suback"})

    def test_ficheros_no_validos(self):
        bueno = json.loads(a_json(sondeo(SondeoPuerto(1883, False, **ACEPTA))))

        def con(**cambios):
            d = json.loads(json.dumps(bueno))
            d["puertos"][0].update(cambios)
            return json.dumps(d)

        malos = [
            "no es json", "[]", json.dumps({**bueno, "formato": "otro"}), json.dumps({**bueno, "puertos": "x"}),
            json.dumps({**bueno, "fecha": 3}), json.dumps({**bueno, "puertos": ["x"]}),
            con(puerto=0), con(puerto=70000), con(puerto="1883"), con(puerto=True), con(tls="no"),
            con(resultado="inventado"), con(codigo_connack=300), con(codigo_connack="0"), con(suscripcion="quizá"),
            con(codigo_suback=-1),
            con(codigo_connack=None),  # connack sin código
            con(suscripcion=None),  # conexión aceptada sin probar la suscripción
            con(codigo_connack=5),  # suscripción con la conexión rechazada
            con(resultado="sin_respuesta"),  # sin CONNACK no puede haber código
        ]
        for m in malos:
            with self.assertRaises(ValueError, msg=m):
                leer_json(m)


def tcp(*puertos):
    return leer_xml_nmap(xml(puertos=list(puertos)))


MQTT = (1883, "open", "mqtt", "Mosquitto")
MQTTS = (8883, "open", "secure-mqtt", "Mosquitto")


class PuertosMqttTest(unittest.TestCase):
    def test_seleccion(self):
        e = tcp(MQTT, MQTTS, (1884, "open", "mqtt", None, "ssl"), (1885, "open", "MQTT", None),
                (1886, "closed", "mqtt", None), (1887, "open", "mqtt", None, None, "table"), (80, "open", "http", "nginx"))
        self.assertEqual(puertos_mqtt_de(e), {1883: False, 8883: True, 1884: True, 1885: False})

    def test_nombre_real_de_mosquitto(self):
        # Nmap 7.993 contra mosquitto 2.0.18 (12/11/2026): el nombre no es "mqtt".
        e = tcp((1883, "open", "mosquitto version 2.0.18", None), (9001, "open", "Mosquitto version 1.6", None, "ssl"))
        self.assertEqual(puertos_mqtt_de(e), {1883: False, 9001: True})

    def test_puertos_habituales_sin_identificar_tambien_se_sondean(self):
        e = tcp((1883, "open", "mqtt", None, None, "table"), (8883, "open", "unknown", None),
                (1884, "open", "mqtt", None, None, "table"), (9999, "open", "unknown", None))
        self.assertEqual(puertos_mqtt_de(e), {1883: False, 8883: True})
        # identificado como otra cosa: no se sondea aunque sea el puerto habitual
        self.assertEqual(puertos_mqtt_de(tcp((1883, "open", "http", "nginx"))), {})
        self.assertEqual(puertos_mqtt_de(None), {})
        self.assertEqual(puertos_mqtt_de(leer_xml_nmap(xml("udp", "1883", puertos=[(1883, "open", "mqtt", "x")]))), {})


class C06Test(unittest.TestCase):
    def ev(self, tcp_=None, mqtt=None):
        r = evaluar_control(MATRIZ, "CRIBA-C06", Contexto(tcp=tcp_, mqtt=mqtt))
        return r.resultado.estado.value, r.resultado.regla, r

    def test_sin_mqtt_y_escaneo_valido_cumple_por_ausencia(self):
        self.assertEqual(self.ev(tcp((22, "open", "ssh", "OpenSSH")))[:2], ("cumple", "0"))
        # un mqtt.json sobrante no cambia nada
        self.assertEqual(self.ev(tcp(), sondeo(SondeoPuerto(1883, False, **ACEPTA)))[:2], ("cumple", "0"))

    def test_sin_escaneo(self):
        self.assertEqual(self.ev()[0], "sin_evidencia_suficiente")
        self.assertEqual(self.ev(None, sondeo(SondeoPuerto(1883, False, **RECHAZA)))[0], "sin_evidencia_suficiente")

    def test_escaneo_no_valido_sin_mqtt_no_cumple_por_ausencia(self):
        e = leer_xml_nmap(xml(pedidos="1-1000"))
        self.assertEqual(self.ev(e)[0], "sin_evidencia_suficiente")

    def test_anonimo_aceptado_no_cumple(self):
        estado, regla, r = self.ev(tcp(MQTT), sondeo(SondeoPuerto(1883, False, **ACEPTA)))
        self.assertEqual((estado, regla), ("no_cumple", "1"))
        ev = r.evidencia["1883/tcp"]
        self.assertEqual((ev["protocolo"], ev["codigo_de_retorno_connack"], ev["suscripcion_probada"]), ("mqtt", 0, "aceptada"))
        self.assertEqual(r.evidencia["fecha"], "2026-11-12T08:00:00+00:00")

    def test_rechazo_explicito_cumple(self):
        estado, regla, r = self.ev(tcp(MQTTS), sondeo(SondeoPuerto(8883, True, **RECHAZA)))
        self.assertEqual((estado, regla), ("cumple", "3"))
        self.assertEqual(r.evidencia["8883/tcp"]["protocolo"], "mqtt sobre TLS")
        self.assertEqual(r.evidencia["8883/tcp"]["suscripcion_probada"], "no probada")

    def test_conexion_aceptada_pero_suscripcion_rechazada_no_es_concluyente(self):
        for sus in ("rechazada", "sin_respuesta", "conexion_cerrada", "respuesta_invalida"):
            p = SondeoPuerto(1883, False, "connack", 0, sus, 0x80 if sus == "rechazada" else None)
            self.assertEqual(self.ev(tcp(MQTT), sondeo(p))[:2], ("sin_evidencia_suficiente", "4"), sus)

    def test_sin_respuesta_o_sin_sondeo_es_sin_evidencia(self):
        for res in ("sin_respuesta", "conexion_cerrada", "respuesta_invalida", "error_conexion", "error_tls"):
            estado, regla, r = self.ev(tcp(MQTT), sondeo(SondeoPuerto(1883, False, res)))
            self.assertEqual((estado, regla), ("sin_evidencia_suficiente", "2"), res)
            self.assertEqual(r.resultado.precondiciones_fallidas, ("PRE-MQTT-CONEXION-RESUELTA",))
        self.assertEqual(self.ev(tcp(MQTT))[:2], ("sin_evidencia_suficiente", "2"))
        self.assertEqual(self.ev(tcp(MQTT), sondeo())[2].evidencia["1883/tcp"], "sin datos del sondeo MQTT")

    def test_rechazo_por_otro_motivo_es_sin_evidencia(self):
        p = SondeoPuerto(1883, False, "connack", 3)
        self.assertEqual(self.ev(tcp(MQTT), sondeo(p))[:2], ("sin_evidencia_suficiente", "2"))

    def test_varios_puertos(self):
        dos = tcp(MQTT, MQTTS)
        rech, acep = SondeoPuerto(1883, False, **RECHAZA), SondeoPuerto(8883, True, **ACEPTA)
        # uno acepta anónimos: no cumple aunque el otro rechace
        self.assertEqual(self.ev(dos, sondeo(rech, acep))[0], "no_cumple")
        # falta sondear un puerto: no se puede dar por cumplido
        self.assertEqual(self.ev(dos, sondeo(rech))[0], "sin_evidencia_suficiente")
        # el incumplimiento gana aunque falte el otro puerto
        self.assertEqual(self.ev(dos, sondeo(acep))[0], "no_cumple")
        self.assertEqual(self.ev(dos, sondeo(rech, SondeoPuerto(8883, True, **RECHAZA)))[0], "cumple")
        # uno rechaza y el otro no contesta: la precondición falla para el conjunto
        mudo = SondeoPuerto(8883, True, "sin_respuesta")
        self.assertEqual(self.ev(dos, sondeo(rech, mudo))[:2], ("sin_evidencia_suficiente", "2"))
        # uno rechaza y el otro acepta la conexión pero no la suscripción: no hay evidencia positiva completa
        medio = SondeoPuerto(8883, True, "connack", 0, "rechazada", 0x80)
        self.assertEqual(self.ev(dos, sondeo(rech, medio))[0], "sin_evidencia_suficiente")

    def test_sondeo_de_un_puerto_que_el_tcp_no_ve_como_mqtt_no_cuenta(self):
        e = tcp((1883, "open", "http", "nginx"))
        self.assertEqual(self.ev(e, sondeo(SondeoPuerto(1883, False, **ACEPTA)))[0], "cumple")  # ausencia

    def test_puerto_habitual_sin_identificar(self):
        e = tcp((1883, "open", "mqtt", None, None, "table"))
        # el rechazo no basta: el escaneo no identificó todos los servicios
        self.assertEqual(self.ev(e, sondeo(SondeoPuerto(1883, False, **RECHAZA)))[0], "sin_evidencia_suficiente")
        # pero un acceso anónimo observado es un incumplimiento aunque falle la precondición
        self.assertEqual(self.ev(e, sondeo(SondeoPuerto(1883, False, **ACEPTA)))[:2], ("no_cumple", "1"))
        self.assertEqual(self.ev(e)[0], "sin_evidencia_suficiente")

    def test_mosquitto_con_su_nombre_real(self):
        e = tcp((1883, "open", "mosquitto version 2.0.18", None))
        self.assertEqual(self.ev(e, sondeo(SondeoPuerto(1883, False, **ACEPTA)))[0], "no_cumple")
        self.assertEqual(self.ev(e, sondeo(SondeoPuerto(1883, False, **RECHAZA)))[0], "cumple")
        self.assertEqual(self.ev(e)[0], "sin_evidencia_suficiente")  # ya no es "cumple por ausencia"


if __name__ == "__main__":
    unittest.main()
