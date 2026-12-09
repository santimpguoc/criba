"""Lectura de una captura de tráfico (controles C13 y C18).

A diferencia de los escaneos y sondeos, CRIBA no genera esta captura: la aporta el operador. El operador
graba el tráfico con una herramienta externa (Wireshark, dumpcap, tcpdump) en el punto de la red donde el
tráfico del dispositivo es visible (por ejemplo, con el equipo de CRIBA haciendo de puerta de enlace de una
VM, o con un puerto espejo), y entrega un fichero `.pcap` o `.pcapng`. CRIBA solo lo LEE.

Qué extrae y qué NO:

- Extrae METADATOS, nunca contenido: por cada destino (la IP del otro extremo, no la del dispositivo) registra
  el puerto, el protocolo de transporte, si el canal va cifrado o en claro, el volumen (paquetes y bytes) y el
  periodo observado. De las consultas DNS registra los nombres consultados para poder etiquetar los destinos.
- No reconstruye flujos TCP, no guarda cargas útiles, no interpreta datos de aplicación más allá de reconocer el
  inicio de un handshake TLS o una primera línea HTTP (marcadores de los primeros bytes, para decidir cifrado o
  claro). Los datos de la captura son entradas no fiables: se leen por bytes, con límites, y solo se comparan.

Determinación del cifrado de un destino (en este orden):
  1. Si en el tráfico hacia el destino se observa el inicio de un handshake TLS, el canal es `cifrado`.
  2. Si se observa el comienzo de una petición o respuesta HTTP sin cifrar, es `en_claro`.
  3. En su defecto, por el puerto: puertos de cifrado conocidos (443, 8883, 853...) -> `cifrado`; puertos en
     claro conocidos (80, 23, 21, 1883...) -> `en_claro`.
  4. Si nada de lo anterior aplica, `indeterminado`.

Formatos admitidos: pcap clásico (magic a1b2c3d4 / d4c3b2a1, y las variantes de nanosegundos a1b23c4d / 4d3cb2a1)
y pcapng. Capas de enlace: Ethernet (con etiquetas VLAN), IP en crudo (DLT_RAW), Linux cooked v1 y v2, y
BSD/null-loopback. Dentro: IPv4, IPv6 (incluida una cadena corta de cabeceras de extensión), TCP y UDP.

SUPOSICIONES a verificar con capturas reales: que dumpcap/Wireshark de Santi graben en pcapng con capa Ethernet
o SLL; que el handshake TLS (ClientHello) quepa en el primer segmento con datos del flujo (lo habitual).
"""

from __future__ import annotations

import ipaddress
import json
import os
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

FORMATO = "criba-captura/1"

# Puertos de transporte -> va cifrado (True) o en claro (False). Solo se usan cuando no hay marcador en los bytes.
PUERTOS_CIFRADOS = frozenset({443, 8883, 853, 993, 995, 465, 990, 5061, 6514})
PUERTOS_EN_CLARO = frozenset({80, 8080, 8000, 23, 21, 25, 110, 143, 1883, 5683, 8086, 1880})

CIFRADO = "cifrado"
EN_CLARO = "en_claro"
INDETERMINADO = "indeterminado"
MOTIVOS = frozenset({"handshake_tls", "quic", "puerto_cifrado", "marcador_http", "puerto_en_claro", INDETERMINADO})

# Marcadores de texto al principio de la carga útil de una conexión sin cifrar (se comparan, no se guardan).
_MARCADORES_HTTP = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"HTTP/")

MAX_PAQUETES = 5_000_000  # tope de seguridad por fichero
MAX_NOMBRE_DNS = 253


# ------------------------------------------------------------------ modelo

@dataclass(frozen=True)
class Flujo:
    """Comunicación del dispositivo con un destino (el otro extremo), ya reducida a metadatos."""

    protocolo: str          # "tcp" | "udp"
    ip_destino: str
    puerto_destino: int
    cifrado: str            # CIFRADO | EN_CLARO | INDETERMINADO
    motivo: str             # uno de MOTIVOS
    ambito: str             # "privado" | "publico" (del destino)
    paquetes: int
    bytes_salientes: int    # dispositivo -> destino
    bytes_entrantes: int    # destino -> dispositivo
    primero: str            # ISO-8601 UTC del primer paquete
    ultimo: str             # ISO-8601 UTC del último
    nombre: str = ""        # nombre DNS del destino, si se pudo asociar

    @property
    def clave(self) -> tuple[str, str, int]:
        return (self.protocolo, self.ip_destino, self.puerto_destino)


@dataclass(frozen=True)
class Captura:
    objetivo: str           # IP del dispositivo (orienta la dirección de cada flujo)
    fecha: str              # cuándo se leyó la captura (no cuándo se grabó)
    fichero: str            # nombre del fichero leído
    paquetes_leidos: int
    paquetes_del_dispositivo: int
    flujos: tuple[Flujo, ...]

    @property
    def hay_trafico(self) -> bool:
        return bool(self.flujos)

    def destinos(self) -> tuple[Flujo, ...]:
        return self.flujos


def _ambito(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "privado"
    return "privado" if (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast) else "publico"


# ------------------------------------------------------------------ acumulador de flujos

class _Acumulador:
    """Reúne los paquetes en flujos por (protocolo, ip_destino, puerto_destino)."""

    def __init__(self, ip_dispositivo: str):
        self.ip = ip_dispositivo
        self.flujos: dict[tuple[str, str, int], dict[str, Any]] = {}
        self.nombres: dict[str, str] = {}   # ip -> nombre DNS
        self.del_dispositivo = 0

    def paquete(self, ts: float, proto: str, src: str, sport: int, dst: str, dport: int, carga: bytes) -> None:
        if src == self.ip:
            remoto, rport, saliente = dst, dport, True
        elif dst == self.ip:
            remoto, rport, saliente = src, sport, False
        else:
            return  # ni origen ni destino es el dispositivo: no es tráfico suyo
        self.del_dispositivo += 1
        clave = (proto, remoto, rport)
        f = self.flujos.get(clave)
        if f is None:
            f = self.flujos[clave] = {
                "paquetes": 0, "sal": 0, "ent": 0, "primero": ts, "ultimo": ts,
                "tls": False, "http": False,
            }
        f["paquetes"] += 1
        f["sal" if saliente else "ent"] += len(carga)
        f["primero"] = min(f["primero"], ts)
        f["ultimo"] = max(f["ultimo"], ts)
        if proto == "tcp" and saliente and carga:
            if _es_handshake_tls(carga):
                f["tls"] = True
            elif carga[:8].startswith(_MARCADORES_HTTP):
                f["http"] = True

    def nombre_dns(self, ip: str, nombre: str) -> None:
        # Se queda con el primer nombre visto para cada IP (estable y reproducible).
        self.nombres.setdefault(ip, nombre)

    def construir(self) -> list[Flujo]:
        salida: list[Flujo] = []
        for (proto, ip, puerto), f in self.flujos.items():
            cifrado, motivo = _clasificar(proto, puerto, f["tls"], f["http"])
            salida.append(Flujo(
                protocolo=proto, ip_destino=ip, puerto_destino=puerto,
                cifrado=cifrado, motivo=motivo, ambito=_ambito(ip),
                paquetes=f["paquetes"], bytes_salientes=f["sal"], bytes_entrantes=f["ent"],
                primero=_iso(f["primero"]), ultimo=_iso(f["ultimo"]),
                nombre=self.nombres.get(ip, ""),
            ))
        salida.sort(key=lambda x: (x.ambito != "publico", x.ip_destino, x.puerto_destino, x.protocolo))
        return salida


def _es_handshake_tls(carga: bytes) -> bool:
    """Inicio de un registro TLS de tipo handshake: 0x16, versión 0x03 0x01..0x04."""
    return len(carga) >= 3 and carga[0] == 0x16 and carga[1] == 0x03 and 1 <= carga[2] <= 4


def _clasificar(proto: str, puerto: int, tls: bool, http: bool) -> tuple[str, str]:
    if tls:
        return CIFRADO, "handshake_tls"
    if http:
        return EN_CLARO, "marcador_http"
    if proto == "udp" and puerto == 443:
        return CIFRADO, "quic"
    if puerto in PUERTOS_CIFRADOS:
        return CIFRADO, "puerto_cifrado"
    if puerto in PUERTOS_EN_CLARO:
        return EN_CLARO, "puerto_en_claro"
    return INDETERMINADO, INDETERMINADO


def _iso(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, timezone.utc).replace(microsecond=0).isoformat()
    except (OverflowError, OSError, ValueError):
        return "1970-01-01T00:00:00+00:00"


# ------------------------------------------------------------------ decodificación de capas

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPES_VLAN = (0x8100, 0x88A8)

# Capas de enlace (DLT/LINKTYPE) que se saben decodificar.
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_RAW_ALT = (12, 14)
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276


def _capa_a_ip(linktype: int, datos: bytes) -> bytes | None:
    """Quita la cabecera de enlace y devuelve el paquete IP, o None si no se sabe o no es IP."""
    if linktype == LINKTYPE_ETHERNET:
        return _ethernet_a_ip(datos)
    if linktype == LINKTYPE_RAW or linktype in LINKTYPE_RAW_ALT:
        return datos
    if linktype in (LINKTYPE_NULL, LINKTYPE_LOOP):
        if len(datos) < 4:
            return None
        # 4 bytes de familia de direcciones (orden del host); 2 = IPv4, 24/28/30 = IPv6.
        return datos[4:]
    if linktype == LINKTYPE_LINUX_SLL:
        if len(datos) < 16:
            return None
        proto = struct.unpack(">H", datos[14:16])[0]
        return _tras_ethertype(proto, datos[16:])
    if linktype == LINKTYPE_LINUX_SLL2:
        if len(datos) < 20:
            return None
        proto = struct.unpack(">H", datos[0:2])[0]
        return _tras_ethertype(proto, datos[20:])
    return None


def _ethernet_a_ip(datos: bytes) -> bytes | None:
    if len(datos) < 14:
        return None
    tipo = struct.unpack(">H", datos[12:14])[0]
    resto = datos[14:]
    while tipo in ETHERTYPES_VLAN:  # una o varias etiquetas 802.1Q
        if len(resto) < 4:
            return None
        tipo = struct.unpack(">H", resto[2:4])[0]
        resto = resto[4:]
    return _tras_ethertype(tipo, resto)


def _tras_ethertype(tipo: int, resto: bytes) -> bytes | None:
    return resto if tipo in (ETHERTYPE_IPV4, ETHERTYPE_IPV6) else None


@dataclass(frozen=True)
class _Datagrama:
    proto: str
    src: str
    dst: str
    sport: int
    dport: int
    carga: bytes


def _ip_a_datagrama(paquete: bytes) -> _Datagrama | None:
    if not paquete:
        return None
    version = paquete[0] >> 4
    if version == 4:
        return _ipv4(paquete)
    if version == 6:
        return _ipv6(paquete)
    return None


def _ipv4(p: bytes) -> _Datagrama | None:
    if len(p) < 20:
        return None
    ihl = (p[0] & 0x0F) * 4
    if ihl < 20 or len(p) < ihl:
        return None
    proto = p[9]
    src = ".".join(str(b) for b in p[12:16])
    dst = ".".join(str(b) for b in p[16:20])
    return _l4(proto, src, dst, p[ihl:])


_EXT_IPV6 = frozenset({0, 43, 44, 60})  # cabeceras de extensión que se saltan (hop-by-hop, routing, fragment, dest)


def _ipv6(p: bytes) -> _Datagrama | None:
    if len(p) < 40:
        return None
    siguiente = p[6]
    src = str(ipaddress.ip_address(p[8:24]))
    dst = str(ipaddress.ip_address(p[24:40]))
    resto = p[40:]
    for _ in range(8):  # límite de cabeceras de extensión encadenadas
        if siguiente in (6, 17):
            return _l4(siguiente, src, dst, resto)
        if siguiente in _EXT_IPV6 and len(resto) >= 2:
            if siguiente == 44:  # fragmento: cabecera de 8 bytes fija
                longitud = 8
            else:
                longitud = (resto[1] + 1) * 8
            if len(resto) < longitud:
                return None
            siguiente = resto[0]
            resto = resto[longitud:]
            continue
        return None
    return None


def _l4(proto: int, src: str, dst: str, seg: bytes) -> _Datagrama | None:
    if proto == 6:  # TCP
        if len(seg) < 20:
            return None
        sport, dport = struct.unpack(">HH", seg[0:4])
        off = ((seg[12] >> 4) & 0x0F) * 4
        if off < 20 or len(seg) < off:
            carga = b""
        else:
            carga = seg[off:]
        return _Datagrama("tcp", src, dst, sport, dport, carga)
    if proto == 17:  # UDP
        if len(seg) < 8:
            return None
        sport, dport = struct.unpack(">HH", seg[0:4])
        return _Datagrama("udp", src, dst, sport, dport, seg[8:])
    return None


# ------------------------------------------------------------------ DNS (solo nombres de las respuestas)

def _nombres_dns(d: _Datagrama) -> Iterator[tuple[str, str]]:
    """Pares (ip, nombre) de las respuestas A/AAAA de un datagrama DNS. Tolerante: ante cualquier duda, nada."""
    if d.proto != "udp" or (d.sport != 53 and d.dport != 53):
        return
    msg = d.carga
    if len(msg) < 12:
        return
    try:
        qd, an = struct.unpack(">HH", msg[4:8])
        if an == 0:
            return
        pos = 12
        for _ in range(min(qd, 50)):
            pos = _saltar_nombre(msg, pos)
            pos += 4  # QTYPE + QCLASS
        for _ in range(min(an, 200)):
            nombre, pos = _leer_nombre(msg, pos)
            if pos + 10 > len(msg):
                return
            tipo, _clase, _ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
            pos += 10
            if pos + rdlen > len(msg):
                return
            rdata = msg[pos:pos + rdlen]
            pos += rdlen
            if tipo == 1 and rdlen == 4:
                yield ".".join(str(b) for b in rdata), nombre
            elif tipo == 28 and rdlen == 16:
                yield str(ipaddress.ip_address(rdata)), nombre
    except (struct.error, ValueError, IndexError):
        return


def _saltar_nombre(msg: bytes, pos: int) -> int:
    while pos < len(msg):
        n = msg[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            return pos + 2
        pos += n + 1
    return pos


def _leer_nombre(msg: bytes, pos: int, saltos: int = 0) -> tuple[str, int]:
    etiquetas: list[str] = []
    fin = -1
    while pos < len(msg) and saltos < 10:
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(msg):
                break
            puntero = ((n & 0x3F) << 8) | msg[pos + 1]
            if fin < 0:
                fin = pos + 2
            nombre, _ = _leer_nombre(msg, puntero, saltos + 1)
            if nombre:
                etiquetas.append(nombre)
            return ".".join(etiquetas)[:MAX_NOMBRE_DNS], fin
        etiqueta = msg[pos + 1:pos + 1 + n]
        try:
            etiquetas.append(etiqueta.decode("ascii").lower())
        except UnicodeDecodeError:
            etiquetas.append(etiqueta.decode("idna", "ignore").lower() if etiqueta else "")
        pos += n + 1
    return ".".join(e for e in etiquetas if e)[:MAX_NOMBRE_DNS], (fin if fin >= 0 else pos)


# ------------------------------------------------------------------ lectura de ficheros pcap / pcapng

class CapturaInvalida(ValueError):
    pass


def _iter_pcap(datos: bytes) -> Iterator[tuple[float, int, bytes]]:
    """pcap clásico -> (timestamp, linktype, bytes del paquete)."""
    if len(datos) < 24:
        raise CapturaInvalida("pcap: cabecera global incompleta")
    magic = datos[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        orden, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        orden, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    else:
        raise CapturaInvalida("pcap: magic no reconocido")
    linktype = struct.unpack(orden + "I", datos[20:24])[0]
    pos, n = 24, 0
    while pos + 16 <= len(datos):
        ts_s, ts_f, caplen, _orig = struct.unpack(orden + "IIII", datos[pos:pos + 16])
        pos += 16
        if pos + caplen > len(datos):
            break
        ts = ts_s + ts_f / (1_000_000_000 if nano else 1_000_000)
        yield ts, linktype, datos[pos:pos + caplen]
        pos += caplen
        n += 1
        if n > MAX_PAQUETES:
            break


def _iter_pcapng(datos: bytes) -> Iterator[tuple[float, int, bytes]]:
    """pcapng -> (timestamp, linktype, bytes del paquete). Admite SHB, IDB, EPB y SPB."""
    if datos[:4] != b"\x0a\x0d\x0d\x0a":
        raise CapturaInvalida("pcapng: no empieza por un Section Header Block")
    orden = ">"
    if len(datos) >= 12:
        bom = datos[8:12]
        orden = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
    interfaces: list[tuple[int, int]] = []  # (linktype, tsresol en potencias de 10 negativas)
    pos, n = 0, 0
    while pos + 12 <= len(datos):
        tipo, longitud = struct.unpack(orden + "II", datos[pos:pos + 8])
        if longitud < 12 or pos + longitud > len(datos):
            break
        cuerpo = datos[pos + 8:pos + longitud - 4]
        if tipo == 0x0A0D0D0A and pos != 0:
            interfaces = []  # nueva sección
        elif tipo == 0x00000001:  # Interface Description Block
            if len(cuerpo) >= 4:
                lt = struct.unpack(orden + "H", cuerpo[0:2])[0]
                interfaces.append((lt, _tsresol(orden, cuerpo[8:])))
        elif tipo == 0x00000006:  # Enhanced Packet Block
            if len(cuerpo) >= 20:
                iid, th, tl, caplen = struct.unpack(orden + "IIII", cuerpo[0:16])
                paquete = cuerpo[20:20 + caplen]
                lt, resol = interfaces[iid] if iid < len(interfaces) else (LINKTYPE_ETHERNET, 6)
                yield _ts_pcapng(th, tl, resol), lt, paquete
                n += 1
        elif tipo == 0x00000003:  # Simple Packet Block (sin timestamp ni interfaz explícita)
            if len(cuerpo) >= 4 and interfaces:
                caplen = min(struct.unpack(orden + "I", cuerpo[0:4])[0], len(cuerpo) - 4)
                yield 0.0, interfaces[0][0], cuerpo[4:4 + caplen]
                n += 1
        pos += longitud
        if n > MAX_PAQUETES:
            break


def _tsresol(orden: str, opciones: bytes) -> int:
    """Resolución de marca temporal declarada por el interfaz (opción if_tsresol, código 9). Por defecto 1e-6."""
    pos = 0
    while pos + 4 <= len(opciones):
        codigo, longitud = struct.unpack(orden + "HH", opciones[pos:pos + 4])
        if codigo == 0:
            break
        valor = opciones[pos + 4:pos + 4 + longitud]
        if codigo == 9 and longitud >= 1:
            b = valor[0]
            return b & 0x7F if not (b & 0x80) else 6  # base 2 (poco habitual): se usa el valor por defecto
        pos += 4 + longitud + (-longitud % 4)
    return 6


def _ts_pcapng(th: int, tl: int, resol: int) -> float:
    unidades = (th << 32) | tl
    return unidades / (10 ** resol)


def iter_paquetes(datos: bytes) -> Iterator[tuple[float, int, bytes]]:
    if datos[:4] == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(datos)
    else:
        yield from _iter_pcap(datos)


# ------------------------------------------------------------------ API principal

def analizar(datos: bytes, ip_dispositivo: str, fichero: str = "") -> Captura:
    """Lee los bytes de un pcap/pcapng y devuelve la Captura (metadatos de los flujos del dispositivo)."""
    acc = _Acumulador(ip_dispositivo)
    leidos = 0
    for ts, linktype, paquete in iter_paquetes(datos):
        leidos += 1
        ip = _capa_a_ip(linktype, paquete)
        if ip is None:
            continue
        d = _ip_a_datagrama(ip)
        if d is None:
            continue
        for destino_ip, nombre in _nombres_dns(d):
            if nombre:
                acc.nombre_dns(destino_ip, nombre)
        acc.paquete(ts, d.proto, d.src, d.sport, d.dst, d.dport, d.carga)
    fecha = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    return Captura(ip_dispositivo, fecha, fichero, leidos, acc.del_dispositivo, tuple(acc.construir()))


def leer_fichero_pcap(ruta: str | Path, ip_dispositivo: str) -> Captura:
    ruta = Path(ruta)
    return analizar(ruta.read_bytes(), ip_dispositivo, ruta.name)


# ------------------------------------------------------------------ fichero captura.json

def a_json(c: Captura) -> str:
    return json.dumps({
        "formato": FORMATO,
        "objetivo": c.objetivo,
        "fecha": c.fecha,
        "fichero": c.fichero,
        "paquetes_leidos": c.paquetes_leidos,
        "paquetes_del_dispositivo": c.paquetes_del_dispositivo,
        "flujos": [{
            "protocolo": f.protocolo, "ip_destino": f.ip_destino, "puerto_destino": f.puerto_destino,
            "nombre": f.nombre, "cifrado": f.cifrado, "motivo": f.motivo, "ambito": f.ambito,
            "paquetes": f.paquetes, "bytes_salientes": f.bytes_salientes, "bytes_entrantes": f.bytes_entrantes,
            "primero": f.primero, "ultimo": f.ultimo,
        } for f in c.flujos],
    }, ensure_ascii=False, indent=2)


def _entero(v: Any, minimo: int, maximo: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimo <= v <= maximo


def leer_json(texto: str) -> Captura:
    """Interpreta un captura.json. Lanza ValueError si no es válido."""
    try:
        raw = json.loads(texto)
    except json.JSONDecodeError as e:
        raise ValueError(f"captura.json no válido: {e}") from e
    if not isinstance(raw, dict) or raw.get("formato") != FORMATO:
        raise ValueError(f"captura.json no válido: se esperaba el formato {FORMATO}")
    for campo in ("objetivo", "fecha", "fichero"):
        if not isinstance(raw.get(campo), str):
            raise ValueError(f"captura.json no válido: falta '{campo}'")
    if not isinstance(raw.get("flujos"), list):
        raise ValueError("captura.json no válido: 'flujos' debe ser una lista")
    flujos: list[Flujo] = []
    for f in raw["flujos"]:
        ok = (
            isinstance(f, dict) and f.get("protocolo") in ("tcp", "udp")
            and isinstance(f.get("ip_destino"), str) and _entero(f.get("puerto_destino"), 0, 65535)
            and f.get("cifrado") in (CIFRADO, EN_CLARO, INDETERMINADO) and f.get("motivo") in MOTIVOS
            and f.get("ambito") in ("privado", "publico")
            and _entero(f.get("paquetes"), 0, 2**63) and _entero(f.get("bytes_salientes"), 0, 2**63)
            and _entero(f.get("bytes_entrantes"), 0, 2**63)
            and isinstance(f.get("primero"), str) and isinstance(f.get("ultimo"), str)
            and isinstance(f.get("nombre", ""), str)
        )
        if not ok:
            raise ValueError("captura.json no válido: flujo mal formado")
        flujos.append(Flujo(
            f["protocolo"], f["ip_destino"], f["puerto_destino"], f["cifrado"], f["motivo"], f["ambito"],
            f["paquetes"], f["bytes_salientes"], f["bytes_entrantes"], f["primero"], f["ultimo"], f.get("nombre", ""),
        ))
    leidos = raw.get("paquetes_leidos", 0)
    propios = raw.get("paquetes_del_dispositivo", 0)
    return Captura(raw["objetivo"], raw["fecha"], raw["fichero"],
                   leidos if _entero(leidos, 0, 2**63) else 0,
                   propios if _entero(propios, 0, 2**63) else 0, tuple(flujos))


def leer_fichero_captura(ruta: str | Path) -> Captura:
    return leer_json(Path(ruta).read_text(encoding="utf-8"))


def guardar(c: Captura, destino: Path) -> None:
    """Escribe en un temporal y renombra, para no dejar nunca un fichero a medias."""
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.write_text(a_json(c), encoding="utf-8")
    os.replace(tmp, destino)
