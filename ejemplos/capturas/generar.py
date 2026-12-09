"""Genera las capturas de ejemplo de CRIBA (C13 y C18).

Estos ficheros son SINTÉTICOS: los construye este script byte a byte, no son tráfico real de ningún dispositivo.
Sirven como demostración y como regresión del lector de pcap y de los evaluadores C13/C18; NO sustituyen a una
captura real (un dispositivo de verdad tiene comportamientos que aquí no se reproducen). La validación "en real"
se hace capturando tráfico con Wireshark (por ejemplo, desde la máquina virtual, con tráfico diseñado a propósito).

Cada escenario produce:
  - un `.pcapng` con un comentario embebido que lo marca como generado (visible en Wireshark),
  - su `.captura.json` ya extraído (para poder usar `evaluate --capture` sin registrar un dispositivo).

Uso:  PYTHONPATH=src python ejemplos/capturas/generar.py
"""

from __future__ import annotations

import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ / "src"))

from criba import captura as C  # noqa: E402

AQUI = Path(__file__).resolve().parent
MARCA = "GENERADO sinteticamente por CRIBA (ejemplos/capturas/generar.py). No es trafico real de ningun dispositivo."

# Marca temporal base de las capturas de ejemplo (ilustrativa). Cada paquete va unos segundos despues del anterior.
BASE_TS = datetime(2026, 11, 17, 10, 0, 0, tzinfo=timezone.utc).timestamp()
PASO_SEGUNDOS = 3

MAC_DISP = b"\x02\x00\x00\x00\x00\x01"
MAC_GW = b"\x02\x00\x00\x00\x00\xfe"


# ------------------------------------------------------------------ construccion de paquetes

def _ip_bytes(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split("."))


def _eth(payload: bytes) -> bytes:
    return MAC_DISP + MAC_GW + struct.pack(">H", 0x0800) + payload


def _ipv4(proto: int, src: str, dst: str, l4: bytes) -> bytes:
    total = 20 + len(l4)
    cab = struct.pack(">BBHHHBBH", 0x45, 0, total, 0, 0, 64, proto, 0) + _ip_bytes(src) + _ip_bytes(dst)
    return _eth(cab + l4)


def tcp(src: str, dst: str, sport: int, dport: int, carga: bytes = b"") -> bytes:
    seg = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, (5 << 4), 0x18, 0, 0, 0) + carga
    return _ipv4(6, src, dst, seg)


def udp(src: str, dst: str, sport: int, dport: int, carga: bytes = b"") -> bytes:
    seg = struct.pack(">HHHH", sport, dport, 8 + len(carga), 0) + carga
    return _ipv4(17, src, dst, seg)


def dns_respuesta(src: str, dst: str, nombre: str, ip: str) -> bytes:
    msg = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    msg += b"".join(bytes([len(p)]) + p.encode() for p in nombre.split(".")) + b"\x00"
    msg += struct.pack(">HH", 1, 1)
    msg += struct.pack(">HHHIH", 0xC00C, 1, 1, 300, 4) + _ip_bytes(ip)
    return udp(src, dst, 53, 50000, msg)


CLIENT_HELLO = b"\x16\x03\x01\x00\x2e\x01\x00\x00\x2a\x03\x03" + b"\x00" * 32
HTTP_GET = b"GET /firmware/latest.bin HTTP/1.1\r\nHost: firmware.ejemplo-hub.example\r\n\r\n"
MQTT_CONNECT = b"\x10\x13\x00\x04MQTT\x04\x02\x00\x3c\x00\x07cliente"
NTP_REQ = b"\x1b" + b"\x00" * 47
QUIC_INIT = b"\xc3\x00\x00\x00\x01" + b"\x00" * 20  # cabecera larga QUIC (ilustrativa)


# ------------------------------------------------------------------ escritor pcapng con comentario

def escribir_pcapng(ruta: Path, paquetes: list[bytes], comentario: str) -> None:
    orden = "<"

    def bloque(btype: int, cuerpo: bytes) -> bytes:
        total = 12 + len(cuerpo)
        pad = (-len(cuerpo)) % 4
        return struct.pack(orden + "II", btype, total + pad) + cuerpo + b"\x00" * pad + struct.pack(orden + "I", total + pad)

    def opcion(codigo: int, valor: bytes) -> bytes:
        return struct.pack(orden + "HH", codigo, len(valor)) + valor + b"\x00" * ((-len(valor)) % 4)

    fin = struct.pack(orden + "HH", 0, 0)
    opts_shb = opcion(1, comentario.encode("utf-8")) + fin   # opt_comment = codigo 1
    shb = bloque(0x0A0D0D0A, struct.pack(orden + "IHHq", 0x1A2B3C4D, 1, 0, -1) + opts_shb)
    idb = bloque(0x00000001, struct.pack(orden + "HHI", 1, 0, 65535) + fin)  # linktype 1 = Ethernet
    cuerpo = shb + idb
    for i, p in enumerate(paquetes):
        unidades = int((BASE_TS + i * PASO_SEGUNDOS) * 1_000_000)   # resolucion por defecto de pcapng: microsegundos
        th, tl = (unidades >> 32) & 0xFFFFFFFF, unidades & 0xFFFFFFFF
        epb = struct.pack(orden + "IIIII", 0, th, tl, len(p), len(p)) + p + b"\x00" * ((-len(p)) % 4)
        cuerpo += bloque(0x00000006, epb)
    ruta.write_bytes(cuerpo)


# ------------------------------------------------------------------ escenarios

def escenario(nombre: str, ip_disp: str, paquetes: list[bytes]) -> None:
    pcapng = AQUI / f"{nombre}.pcapng"
    escribir_pcapng(pcapng, paquetes, MARCA)
    cap = C.leer_fichero_pcap(pcapng, ip_disp)
    C.guardar(cap, AQUI / f"{nombre}.captura.json")
    estados = ", ".join(f"{f.ip_destino}:{f.puerto_destino}={f.cifrado}" for f in cap.flujos)
    print(f"{pcapng.name}: {cap.paquetes_del_dispositivo} paq. del dispositivo, {len(cap.flujos)} destinos")
    print(f"    {estados}")


def main() -> None:
    # 1) Camara que comprueba actualizaciones por TLS -> C13 cumple; C18 inventario.
    cam = "192.168.8.50"
    escenario("01_camara_actualizacion_tls", cam, [
        dns_respuesta("192.168.8.1", cam, "ota.ejemplo-fabricante.example", "93.184.216.10"),
        tcp(cam, "1.1.1.1", 51000, 53, b"\x00" * 12),                     # DNS al resolutor
        tcp(cam, "93.184.216.10", 52000, 443, CLIENT_HELLO),             # actualizacion por TLS (host 'ota')
        tcp("93.184.216.10", cam, 443, 52000, b"\x16\x03\x03\x00\x02ok"),
        tcp(cam, "93.184.216.20", 52001, 443, CLIENT_HELLO),             # telemetria por TLS
        udp(cam, "162.159.200.1", 50123, 123, NTP_REQ),                  # NTP
    ])

    # 2) Hub de calefaccion que descarga la actualizacion por HTTP en claro -> C13 no_cumple; C18 inventario.
    hub = "192.168.8.60"
    escenario("02_hub_actualizacion_http", hub, [
        dns_respuesta("192.168.8.1", hub, "firmware.ejemplo-hub.example", "93.184.216.30"),
        tcp(hub, "93.184.216.30", 40000, 80, HTTP_GET),                  # descarga de firmware en claro (host 'firmware')
        tcp(hub, "93.184.216.40", 40001, 443, CLIENT_HELLO),            # nube por TLS
        udp(hub, "162.159.200.1", 40002, 123, NTP_REQ),
    ])

    # 3) Enchufe inteligente sin actualizacion observada -> C13 sin_evidencia; C18 inventario rico (cifrado/claro/indet.).
    ench = "192.168.8.70"
    escenario("03_enchufe_varios_destinos", ench, [
        dns_respuesta("192.168.8.1", ench, "api.ejemplo-nube.example", "93.184.216.50"),
        tcp(ench, "93.184.216.50", 33000, 8883, CLIENT_HELLO),          # MQTT sobre TLS (mqtts) a la nube
        tcp(ench, "192.168.8.1", 33001, 1883, MQTT_CONNECT),           # MQTT en claro al broker local (privado)
        udp(ench, "93.184.216.60", 33002, 443, QUIC_INIT),             # QUIC (cifrado por puerto)
        udp(ench, "162.159.200.1", 33003, 123, NTP_REQ),              # NTP (indeterminado)
    ])


if __name__ == "__main__":
    main()
