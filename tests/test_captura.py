import struct
import unittest

from criba import captura as C
from criba.evaluadores import Contexto, evaluar_control
from criba.estados import Estado
from criba.matriz import cargar_matriz
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
M = cargar_matriz(RAIZ / "matriz" / "criba_matriz_v0.3.yaml")
DISP = "192.168.1.50"

CLIENT_HELLO = b"\x16\x03\x01\x00\x30\x01" + b"\x00" * 40
HTTP_GET = b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n"


# ------------------------------------------------------------------ generadores de paquetes y ficheros (sintéticos)

def _ip_bytes(ip):
    return bytes(int(x) for x in ip.split("."))


def eth(payload):
    return b"\x11\x22\x33\x44\x55\x66" + b"\xaa\xbb\xcc\xdd\xee\xff" + struct.pack(">H", 0x0800) + payload


def ipv4(proto, src, dst, l4):
    total = 20 + len(l4)
    cab = struct.pack(">BBHHHBBH", 0x45, 0, total, 0, 0, 64, proto, 0) + _ip_bytes(src) + _ip_bytes(dst)
    return cab + l4


def tcp(sport, dport, payload=b""):
    return struct.pack(">HHIIBBHHH", sport, dport, 0, 0, (5 << 4), 0x18, 0, 0, 0) + payload


def udp(sport, dport, payload=b""):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def eth_tcp(src, dst, sp, dp, pl=b""):
    return eth(ipv4(6, src, dst, tcp(sp, dp, pl)))


def eth_udp(src, dst, sp, dp, pl=b""):
    return eth(ipv4(17, src, dst, udp(sp, dp, pl)))


def dns_respuesta(nombre, ip, tipo=1):
    msg = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in nombre.split(".")) + b"\x00"
    msg += q + struct.pack(">HH", tipo, 1)
    rdata = _ip_bytes(ip) if tipo == 1 else bytes(16)
    msg += struct.pack(">HHHIH", 0xC00C, tipo, 1, 300, len(rdata)) + rdata
    return msg


def pcap(paquetes, orden="<", magic=0xA1B2C3D4, linktype=1, nano=False):
    cab = struct.pack(orden + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    cuerpo = b""
    for i, p in enumerate(paquetes):
        frac = (i * 100) if nano else (i * 100)
        cuerpo += struct.pack(orden + "IIII", 1000 + i, frac, len(p), len(p)) + p
    return cab + cuerpo


def pcapng(paquetes, orden="<", linktype=1):
    def bloque(btype, body):
        total = 12 + len(body)
        pad = (-len(body)) % 4
        return struct.pack(orden + "II", btype, total + pad) + body + b"\x00" * pad + struct.pack(orden + "I", total + pad)

    fin = struct.pack(orden + "HH", 0, 0)
    bom = 0x1A2B3C4D
    shb = bloque(0x0A0D0D0A, struct.pack(orden + "IHHq", bom, 1, 0, -1) + fin)
    idb = bloque(0x00000001, struct.pack(orden + "HHI", linktype, 0, 65535) + fin)
    out = shb + idb
    for i, p in enumerate(paquetes):
        body = struct.pack(orden + "IIIII", 0, 0, 1000 + i, len(p), len(p)) + p + b"\x00" * ((-len(p)) % 4)
        out += bloque(0x00000006, body)
    return out


PAQUETES = [
    eth_udp("192.168.1.1", DISP, 53, 50000, dns_respuesta("ota.fabricante.com", "93.184.216.34")),
    eth_tcp(DISP, "93.184.216.34", 40000, 443, CLIENT_HELLO),          # TLS al destino de actualización
    eth_tcp("93.184.216.34", DISP, 443, 40000, b"\x16\x03\x03\x00\x02ok"),  # respuesta entrante
    eth_tcp(DISP, "203.0.113.9", 40001, 80, HTTP_GET),                 # HTTP en claro a otro destino
    eth_tcp(DISP, "192.168.1.1", 40002, 1883, b"\x10\x10"),            # MQTT en claro (gateway, privado)
]


# ------------------------------------------------------------------ lector

class LectorTest(unittest.TestCase):
    def test_pcap_clasico_little_endian(self):
        cap = C.analizar(pcap(PAQUETES), DISP, "x.pcap")
        self.assertEqual(cap.paquetes_leidos, 5)
        self.assertEqual(cap.paquetes_del_dispositivo, 5)
        porclave = {(f.ip_destino, f.puerto_destino): f for f in cap.flujos}
        self.assertEqual(porclave[("93.184.216.34", 443)].cifrado, C.CIFRADO)
        self.assertEqual(porclave[("93.184.216.34", 443)].motivo, "handshake_tls")
        self.assertEqual(porclave[("93.184.216.34", 443)].nombre, "ota.fabricante.com")
        self.assertEqual(porclave[("203.0.113.9", 80)].cifrado, C.EN_CLARO)
        self.assertEqual(porclave[("203.0.113.9", 80)].motivo, "marcador_http")
        self.assertEqual(porclave[("192.168.1.1", 1883)].cifrado, C.EN_CLARO)

    def test_pcap_big_endian_y_nanosegundos(self):
        cap1 = C.analizar(pcap(PAQUETES, orden=">", magic=0xA1B2C3D4), DISP)
        cap2 = C.analizar(pcap(PAQUETES, orden=">", magic=0xA1B23C4D, nano=True), DISP)
        self.assertEqual(len(cap1.flujos), 4)
        self.assertEqual(len(cap2.flujos), 4)

    def test_pcapng(self):
        cap = C.analizar(pcapng(PAQUETES), DISP, "x.pcapng")
        self.assertEqual(cap.paquetes_del_dispositivo, 5)
        self.assertEqual({f.ip_destino for f in cap.flujos},
                         {"93.184.216.34", "203.0.113.9", "192.168.1.1"})

    def test_pcapng_big_endian(self):
        cap = C.analizar(pcapng(PAQUETES, orden=">"), DISP)
        self.assertEqual(cap.paquetes_del_dispositivo, 5)

    def test_direccion_orienta_el_destino(self):
        # El destino de un flujo es siempre el otro extremo, no el dispositivo, aunque el paquete sea entrante.
        cap = C.analizar(pcap([eth_tcp("8.8.8.8", DISP, 443, 40000, CLIENT_HELLO)]), DISP)
        self.assertEqual(len(cap.flujos), 1)
        self.assertEqual((cap.flujos[0].ip_destino, cap.flujos[0].puerto_destino), ("8.8.8.8", 443))
        self.assertEqual(cap.flujos[0].bytes_entrantes, len(CLIENT_HELLO))
        self.assertEqual(cap.flujos[0].bytes_salientes, 0)

    def test_trafico_ajeno_se_ignora(self):
        cap = C.analizar(pcap([eth_tcp("10.0.0.1", "10.0.0.2", 1, 2, b"x")]), DISP)
        self.assertEqual(cap.paquetes_del_dispositivo, 0)
        self.assertFalse(cap.flujos)

    def test_ipv6_y_udp(self):
        # IPv6/UDP al 443 => QUIC (cifrado por puerto).
        src = bytes.fromhex("fe800000000000000000000000000050")
        dst = bytes.fromhex("20010db8000000000000000000000001")
        l3 = struct.pack(">IHBB", (6 << 28), 8, 17, 64) + src + dst + udp(5000, 443, b"\x00\x01")
        trama = b"\x11" * 6 + b"\xaa" * 6 + struct.pack(">H", 0x86DD) + l3
        cap = C.analizar(pcap([trama]), str(__import__("ipaddress").ip_address(src)))
        self.assertEqual(len(cap.flujos), 1)
        self.assertEqual(cap.flujos[0].cifrado, C.CIFRADO)
        self.assertEqual(cap.flujos[0].motivo, "quic")

    def test_pcap_invalido(self):
        with self.assertRaises(C.CapturaInvalida):
            list(C.iter_paquetes(b"basura que no es pcap"))

    def test_round_trip_json(self):
        cap = C.analizar(pcapng(PAQUETES), DISP, "x.pcapng")
        self.assertEqual(C.leer_json(C.a_json(cap)).flujos, cap.flujos)

    def test_json_invalido(self):
        for malo in ('{"formato": "otro"}', "no-json", '{"formato": "criba-captura/1"}'):
            with self.assertRaises(ValueError):
                C.leer_json(malo)

    def test_tope_de_paquetes_no_rompe(self):
        cap = C.analizar(pcap([]), DISP)
        self.assertEqual(cap.flujos, ())


# ------------------------------------------------------------------ C13 y C18 con la matriz real

def _cap(flujos):
    return C.Captura(DISP, "2026-11-20T10:05:00+00:00", "captura.pcapng", 100, 40, tuple(flujos))


def _f(ip, pt, cif, motivo, nombre="", ambito="publico", proto="tcp"):
    return C.Flujo(proto, ip, pt, cif, motivo, ambito, 3, 100, 50,
                   "2026-11-20T10:00:00+00:00", "2026-11-20T10:01:00+00:00", nombre)


def _est(cid, ctx):
    return evaluar_control(M, cid, ctx).resultado.estado


class ControlC13Test(unittest.TestCase):
    DECL = {"CRIBA-C13": {"destinos_actualizacion": ["ota.fabricante.com"]}}

    def test_cumple_si_la_actualizacion_va_cifrada(self):
        c = Contexto(aportaciones=self.DECL,
                     captura=_cap([_f("93.184.216.34", 443, C.CIFRADO, "handshake_tls", "ota.fabricante.com"),
                                   _f("8.8.8.8", 443, C.CIFRADO, "handshake_tls", "dns.google")]))
        self.assertEqual(_est("CRIBA-C13", c), Estado.CUMPLE)

    def test_no_cumple_si_la_actualizacion_va_en_claro(self):
        c = Contexto(aportaciones=self.DECL,
                     captura=_cap([_f("93.184.216.34", 80, C.EN_CLARO, "marcador_http", "ota.fabricante.com")]))
        self.assertEqual(_est("CRIBA-C13", c), Estado.NO_CUMPLE)

    def test_sin_trafico_de_actualizacion_sin_evidencia(self):
        c = Contexto(aportaciones=self.DECL,
                     captura=_cap([_f("8.8.8.8", 443, C.CIFRADO, "handshake_tls", "dns.google")]))
        self.assertEqual(_est("CRIBA-C13", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_sin_captura_sin_evidencia(self):
        self.assertEqual(_est("CRIBA-C13", Contexto(aportaciones=self.DECL)), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_sin_mecanismo_declarado_es_documental(self):
        c = Contexto(aportaciones={"CRIBA-C13": {"sin_mecanismo_de_actualizacion": True}})
        self.assertEqual(_est("CRIBA-C13", c), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_un_flujo_indeterminado_no_basta_para_cumplir(self):
        c = Contexto(aportaciones=self.DECL,
                     captura=_cap([_f("93.184.216.34", 9999, C.INDETERMINADO, C.INDETERMINADO, "ota.fabricante.com")]))
        self.assertEqual(_est("CRIBA-C13", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_asociacion_por_dominio_del_fabricante(self):
        c = Contexto(dominio_fabricante="fabricante.com",
                     captura=_cap([_f("93.184.216.34", 443, C.CIFRADO, "handshake_tls", "ota.fabricante.com")]))
        self.assertEqual(_est("CRIBA-C13", c), Estado.CUMPLE)

    def test_asociacion_por_palabra_clave(self):
        c = Contexto(captura=_cap([_f("93.184.216.34", 80, C.EN_CLARO, "marcador_http", "firmware.ejemplo.net")]))
        self.assertEqual(_est("CRIBA-C13", c), Estado.NO_CUMPLE)

    def test_destinos_declarados_acotan_la_asociacion(self):
        # Con destinos declarados, un flujo en claro a otro destino no cuenta como actualización.
        c = Contexto(aportaciones=self.DECL,
                     captura=_cap([_f("203.0.113.9", 80, C.EN_CLARO, "marcador_http", "telemetria.ejemplo.net")]))
        self.assertEqual(_est("CRIBA-C13", c), Estado.SIN_EVIDENCIA_SUFICIENTE)


class ControlC18Test(unittest.TestCase):
    def test_con_trafico_emite_inventario_documental(self):
        c = Contexto(captura=_cap([_f("93.184.216.34", 443, C.CIFRADO, "handshake_tls", "a.com"),
                                   _f("8.8.8.8", 53, C.INDETERMINADO, C.INDETERMINADO, "", "privado", "udp")]))
        r = evaluar_control(M, "CRIBA-C18", c)
        self.assertEqual(r.resultado.estado, Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)
        self.assertEqual(len(r.evidencia["inventario_de_destinos"]), 2)
        self.assertEqual(r.evidencia["destinos_publicos"], 1)

    def test_sin_captura_sin_evidencia(self):
        self.assertEqual(_est("CRIBA-C18", Contexto()), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_captura_vacia_sin_evidencia(self):
        self.assertEqual(_est("CRIBA-C18", Contexto(captura=_cap([]))), Estado.SIN_EVIDENCIA_SUFICIENTE)


if __name__ == "__main__":
    unittest.main()
