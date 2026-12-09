"""Sondeo MQTT (control C06): conexión anónima y suscripción de prueba a un broker.

A diferencia de los escaneos, este sondeo lo hace CRIBA directamente (biblioteca estándar, sin Nmap), porque el
control necesita el código de retorno exacto del broker. Garantías:

- Solo contra la IP del dispositivo registrado y los puertos donde el escaneo TCP identificó MQTT.
- Un único intento por puerto: CONNECT sin usuario ni contraseña; si se acepta, SUBSCRIBE a `#` y DISCONNECT.
- No se publica nada. Los mensajes que el broker envíe se descartan sin leerlos ni guardarlos.
- Las respuestas del broker son entradas no fiables: se leen por bytes, con límites de tamaño, paquetes y tiempo.

Protocolo usado: MQTT 3.1.1 (nivel 4). Códigos de CONNACK: 0 aceptada; 4 (usuario o contraseña incorrectos) y
5 (no autorizado) son el rechazo explícito de la conexión anónima; 1, 2 y 3 son rechazos por otros motivos y no
dicen nada sobre el acceso anónimo. SUBACK: 0, 1 o 2 suscripción aceptada; 0x80 rechazada.

SUPOSICIONES a verificar con un broker real: nombres de servicio de Nmap para MQTT sobre TLS (`secure-mqtt` o
túnel ssl) y que el broker responda SUBACK 0x80 cuando sus listas de control de acceso deniegan la suscripción.
"""

from __future__ import annotations

import fnmatch
import json
import os
import secrets
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .escaneo import Escaneo

FORMATO = "criba-mqtt/1"
# Nombres de servicio (patrones) con los que Nmap -sV informa de un broker MQTT. COMPROBADO el 12/11/2026 con
# Nmap 7.993 contra mosquitto 2.0.18: name="mosquitto version 2.0.18" method="probed" (no "mqtt").
SERVICIOS_MQTT = ("mqtt", "secure-mqtt", "mosquitto*")
SERVICIOS_MQTT_TLS = ("secure-mqtt",)
PUERTOS_HABITUALES = {1883: False, 8883: True}  # puerto -> va sobre TLS
TEMA_PRUEBA = "#"
TIEMPO_POR_PUERTO = 10.0  # segundos, para todo el intercambio con un puerto
MAX_PAQUETES = 200  # paquetes que se descartan esperando el SUBACK
MAX_BYTES = 4 * 1024 * 1024  # bytes que se descartan esperando el SUBACK

CONNACK_ACEPTADA = 0
CONNACK_RECHAZO_ANONIMO = frozenset({4, 5})
RESULTADOS = frozenset({"connack", "sin_respuesta", "conexion_cerrada", "respuesta_invalida", "error_conexion", "error_tls"})
SUSCRIPCIONES = frozenset({"aceptada", "rechazada", "sin_respuesta", "conexion_cerrada", "respuesta_invalida"})


# ---------------------------------------------------------------- paquetes

def _longitud(n: int) -> bytes:
    """Longitud restante de MQTT (entero de longitud variable)."""
    out = bytearray()
    while True:
        b, n = n % 128, n // 128
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _texto(s: str) -> bytes:
    b = s.encode("utf-8")
    return len(b).to_bytes(2, "big") + b


def paquete_connect(id_cliente: str) -> bytes:
    """CONNECT 3.1.1 con sesión limpia, sin usuario, contraseña ni testamento."""
    cuerpo = _texto("MQTT") + bytes([4, 0x02]) + (60).to_bytes(2, "big") + _texto(id_cliente)
    return b"\x10" + _longitud(len(cuerpo)) + cuerpo


def paquete_subscribe(tema: str, id_paquete: int = 1) -> bytes:
    cuerpo = id_paquete.to_bytes(2, "big") + _texto(tema) + b"\x00"
    return b"\x82" + _longitud(len(cuerpo)) + cuerpo


PAQUETE_DISCONNECT = b"\xe0\x00"


# ---------------------------------------------------------------- resultado

@dataclass(frozen=True)
class SondeoPuerto:
    numero: int
    tls: bool
    resultado: str  # uno de RESULTADOS
    codigo_connack: int | None = None
    suscripcion: str | None = None  # uno de SUSCRIPCIONES; None si no se llegó a probar
    codigo_suback: int | None = None

    @property
    def rechazo_explicito(self) -> bool:
        """El broker rechazó la conexión anónima por falta de credenciales o de autorización."""
        return self.resultado == "connack" and self.codigo_connack in CONNACK_RECHAZO_ANONIMO

    @property
    def conexion_aceptada(self) -> bool:
        return self.resultado == "connack" and self.codigo_connack == CONNACK_ACEPTADA

    @property
    def anonimo_aceptado(self) -> bool:
        """Conexión y suscripción anónimas aceptadas: el incumplimiento que define la matriz."""
        return self.conexion_aceptada and self.suscripcion == "aceptada"

    @property
    def conexion_resuelta(self) -> bool:
        """Precondición de la matriz: la conexión se estableció o fue rechazada de forma explícita."""
        return self.conexion_aceptada or self.rechazo_explicito


@dataclass(frozen=True)
class SondeoMqtt:
    objetivo: str
    fecha: str
    puertos: tuple[SondeoPuerto, ...]

    def puerto(self, numero: int) -> SondeoPuerto | None:
        return next((p for p in self.puertos if p.numero == numero), None)


def puertos_mqtt_de(esc: Escaneo | None) -> dict[int, bool]:
    """Puertos TCP abiertos que hay que sondear -> si van sobre TLS. Son los que Nmap identificó (con sondeo) como
    MQTT y, además, los puertos habituales de MQTT que Nmap no supo identificar: el sondeo es quien confirma si
    hay un broker (un CONNACK solo lo envía un broker MQTT)."""
    res: dict[int, bool] = {}
    for p in (esc.abiertos if esc is not None else ()):
        if p.protocolo != "tcp":
            continue
        serv = (p.servicio or "").lower()
        if p.identificado and _es(serv, SERVICIOS_MQTT):
            res[p.numero] = _es(serv, SERVICIOS_MQTT_TLS) or (p.tunel or "").lower() == "ssl"
        elif not p.identificado and p.numero in PUERTOS_HABITUALES:
            res[p.numero] = PUERTOS_HABITUALES[p.numero] or (p.tunel or "").lower() == "ssl"
    return res


def _es(servicio: str, patrones: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(servicio, patron) for patron in patrones)


# ---------------------------------------------------------------- sondeo

class _Cerrada(Exception):
    pass


class _Invalida(Exception):
    pass


def _leer(sock, n: int, limite: float) -> bytes:
    datos = bytearray()
    while len(datos) < n:
        resto = limite - time.monotonic()
        if resto <= 0:
            raise socket.timeout()
        sock.settimeout(resto)
        trozo = sock.recv(min(65536, n - len(datos)))
        if not trozo:
            raise _Cerrada()
        datos += trozo
    return bytes(datos)


def _cabecera(sock, limite: float) -> tuple[int, int]:
    """Lee la cabecera fija: (primer byte, longitud restante)."""
    primero = _leer(sock, 1, limite)[0]
    valor, factor = 0, 1
    for _ in range(4):
        b = _leer(sock, 1, limite)[0]
        valor += (b & 0x7F) * factor
        if not b & 0x80:
            return primero, valor
        factor *= 128
    raise _Invalida()


def _descartar(sock, n: int, limite: float) -> None:
    while n > 0:
        n -= len(_leer(sock, min(65536, n), limite))


def _conectar_tcp(ip: str, puerto: int, tiempo: float):
    return socket.create_connection((ip, puerto), timeout=tiempo)


def _envolver_tls(sock, ip: str):
    # Se evalúa el acceso anónimo, no el certificado (eso es de C04): no se valida el certificado del broker.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock)


def sondear_puerto(ip: str, puerto: int, tls: bool = False, *, tiempo: float = TIEMPO_POR_PUERTO,
                   conectar: Callable[..., Any] = _conectar_tcp) -> SondeoPuerto:
    """Un intento de conexión anónima y, si se acepta, una suscripción de prueba. Nunca lanza por fallos de red."""
    limite = time.monotonic() + tiempo

    def res(resultado: str, **kw) -> SondeoPuerto:
        return SondeoPuerto(puerto, tls, resultado, **kw)

    try:
        sock = conectar(ip, puerto, tiempo)
    except OSError:
        return res("error_conexion")
    try:
        if tls:
            try:
                sock.settimeout(max(0.1, limite - time.monotonic()))
                sock = _envolver_tls(sock, ip)
            except (ssl.SSLError, OSError):
                return res("error_tls")
        try:
            sock.sendall(paquete_connect("criba-" + secrets.token_hex(4)))
            primero, largo = _cabecera(sock, limite)
            if primero != 0x20 or largo != 2:
                return res("respuesta_invalida")
            codigo = _leer(sock, 2, limite)[1]
        except socket.timeout:
            return res("sin_respuesta")
        except (_Cerrada, OSError):
            return res("conexion_cerrada")
        except _Invalida:
            return res("respuesta_invalida")
        if codigo != CONNACK_ACEPTADA:
            return res("connack", codigo_connack=codigo)

        def sus(estado: str, cod: int | None = None) -> SondeoPuerto:
            return res("connack", codigo_connack=codigo, suscripcion=estado, codigo_suback=cod)

        try:
            sock.sendall(paquete_subscribe(TEMA_PRUEBA))
            descartado = 0
            for _ in range(MAX_PAQUETES):
                primero, largo = _cabecera(sock, limite)
                if primero == 0x90:
                    if largo != 3:
                        return sus("respuesta_invalida")
                    cod = _leer(sock, 3, limite)[2]
                    if cod in (0, 1, 2):
                        return sus("aceptada", cod)
                    return sus("rechazada" if cod == 0x80 else "respuesta_invalida", cod)
                descartado += largo
                if descartado > MAX_BYTES:
                    break
                _descartar(sock, largo, limite)  # mensajes u otros paquetes: se descartan sin mirarlos
            return sus("sin_respuesta")
        except socket.timeout:
            return sus("sin_respuesta")
        except (_Cerrada, OSError):
            return sus("conexion_cerrada")
        except _Invalida:
            return sus("respuesta_invalida")
        finally:
            try:
                sock.sendall(PAQUETE_DISCONNECT)
            except OSError:
                pass
    finally:
        try:
            sock.close()
        except OSError:
            pass


def sondear(ip: str, puertos: Mapping[int, bool], *, tiempo: float = TIEMPO_POR_PUERTO,
            conectar: Callable[..., Any] = _conectar_tcp) -> SondeoMqtt:
    """Sondea cada puerto (número -> va sobre TLS)."""
    fecha = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    return SondeoMqtt(ip, fecha, tuple(
        sondear_puerto(ip, n, puertos[n], tiempo=tiempo, conectar=conectar) for n in sorted(puertos)
    ))


# ---------------------------------------------------------------- fichero mqtt.json

def a_json(s: SondeoMqtt) -> str:
    return json.dumps({
        "formato": FORMATO, "objetivo": s.objetivo, "fecha": s.fecha, "tema_de_prueba": TEMA_PRUEBA,
        "puertos": [{
            "puerto": p.numero, "tls": p.tls, "resultado": p.resultado, "codigo_connack": p.codigo_connack,
            "suscripcion": p.suscripcion, "codigo_suback": p.codigo_suback,
        } for p in s.puertos],
    }, ensure_ascii=False, indent=2)


def _entero(v: Any, minimo: int, maximo: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimo <= v <= maximo


def leer_json(texto: str) -> SondeoMqtt:
    """Interpreta un mqtt.json. Lanza ValueError si no es válido."""
    try:
        raw = json.loads(texto)
    except json.JSONDecodeError as e:
        raise ValueError(f"mqtt.json no válido: {e}") from e
    if not isinstance(raw, dict) or raw.get("formato") != FORMATO:
        raise ValueError(f"mqtt.json no válido: se esperaba el formato {FORMATO}")
    if not isinstance(raw.get("objetivo"), str) or not isinstance(raw.get("fecha"), str) or not isinstance(raw.get("puertos"), list):
        raise ValueError("mqtt.json no válido: faltan 'objetivo', 'fecha' o 'puertos'")
    puertos: list[SondeoPuerto] = []
    for p in raw["puertos"]:
        ok = (
            isinstance(p, dict) and _entero(p.get("puerto"), 1, 65535) and isinstance(p.get("tls"), bool)
            and p.get("resultado") in RESULTADOS
            and (p.get("codigo_connack") is None or _entero(p.get("codigo_connack"), 0, 255))
            and (p.get("suscripcion") is None or p.get("suscripcion") in SUSCRIPCIONES)
            and (p.get("codigo_suback") is None or _entero(p.get("codigo_suback"), 0, 255))
        )
        # Coherencia: sin CONNACK no hay código, y la suscripción solo se prueba con la conexión aceptada.
        if ok and p["resultado"] == "connack":
            ok = p.get("codigo_connack") is not None and (p.get("suscripcion") is None) == (p["codigo_connack"] != 0)
        elif ok:
            ok = p.get("codigo_connack") is None and p.get("suscripcion") is None
        if not ok:
            raise ValueError("mqtt.json no válido: puerto mal formado")
        puertos.append(SondeoPuerto(p["puerto"], p["tls"], p["resultado"], p.get("codigo_connack"),
                                    p.get("suscripcion"), p.get("codigo_suback")))
    return SondeoMqtt(raw["objetivo"], raw["fecha"], tuple(puertos))


def leer_fichero_mqtt(ruta: str | Path) -> SondeoMqtt:
    return leer_json(Path(ruta).read_text(encoding="utf-8"))


def guardar(s: SondeoMqtt, destino: Path) -> None:
    """Escribe en un temporal y renombra, para no dejar nunca un fichero a medias."""
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.write_text(a_json(s), encoding="utf-8")
    os.replace(tmp, destino)
