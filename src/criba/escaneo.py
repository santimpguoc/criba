"""Lectura de la salida XML de Nmap y condiciones de validez del escaneo.

Este módulo no ejecuta Nmap: lee ficheros `-oX` y construye los comandos recomendados.
Los datos de un dispositivo (nombres de servicio, banners) son entradas no fiables:
solo se comparan, nunca se interpretan como instrucciones.

Interpretación de la matriz que conviene revisar con el director:
  - Un puerto en estado `filtered`, `open|filtered` o `closed|filtered` no es concluyente. Si hay alguno,
    el escaneo no se da por completo (la matriz cita "puertos filtrados" como caso inconcluso de C01).
  - Un servicio `unknown` o `tcpwrapped` cuenta como no identificado, y también el que Nmap solo asigna por tabla
    de puertos (`method="table"`): el nombre sale del número de puerto y no de una respuesta del servicio.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone

SERVICIOS_NO_IDENTIFICADOS = frozenset({"", "unknown", "tcpwrapped"})
ESTADOS_NO_CONCLUYENTES = frozenset({"filtered", "open|filtered", "closed|filtered"})
RANGO_TCP_COMPLETO = frozenset(range(1, 65536))


@dataclass(frozen=True)
class Puerto:
    protocolo: str
    numero: int
    estado: str
    servicio: str | None = None
    producto: str | None = None
    version: str | None = None
    tunel: str | None = None
    metodo: str | None = None
    cpes: tuple[str, ...] = ()  # CPE 2.2 que Nmap asigna al servicio (cpe:/a:fabricante:producto:versión)
    extra: str | None = None  # atributo extrainfo de Nmap (p. ej. "Ubuntu"); dato no fiable, solo se compara

    @property
    def abierto(self) -> bool:
        return self.estado == "open"

    @property
    def identificado(self) -> bool:
        """Identificado de verdad: con nombre y confirmado por sondeo. method="table" es solo una suposición por el
        número de puerto (Nmap no ha confirmado el servicio), así que no cuenta como identificación."""
        if (self.servicio or "").lower() in SERVICIOS_NO_IDENTIFICADOS:
            return False
        return (self.metodo or "").lower() != "table"


@dataclass(frozen=True)
class Escaneo:
    protocolo: str
    host_arriba: bool
    puertos: tuple[Puerto, ...]
    pedidos: frozenset[int]
    no_concluyentes: int
    terminado: bool
    version_nmap: str
    fecha: str
    argumentos: str

    @property
    def rango_completo(self) -> bool:
        return self.protocolo == "tcp" and self.pedidos == RANGO_TCP_COMPLETO

    @property
    def abiertos(self) -> tuple[Puerto, ...]:
        return tuple(p for p in self.puertos if p.abierto)


def expandir_puertos(texto: str) -> frozenset[int]:
    """'1-3,22' -> {1, 2, 3, 22}."""
    puertos: set[int] = set()
    for trozo in texto.split(","):
        trozo = trozo.strip()
        if not trozo:
            continue
        if "-" in trozo:
            a, b = trozo.split("-", 1)
            puertos.update(range(int(a), int(b) + 1))
        else:
            puertos.add(int(trozo))
    return frozenset(puertos)


def resumir_puertos(puertos: frozenset[int]) -> str:
    """{1, 2, 3, 22} -> '1-3,22'."""
    if not puertos:
        return ""
    ordenados = sorted(puertos)
    trozos: list[str] = []
    ini = prev = ordenados[0]
    for n in ordenados[1:] + [None]:  # type: ignore[list-item]
        if n is not None and n == prev + 1:
            prev = n
            continue
        trozos.append(str(ini) if ini == prev else f"{ini}-{prev}")
        if n is not None:
            ini = prev = n
    return ",".join(trozos)


def leer_xml_nmap(texto: str) -> Escaneo:
    """Interpreta la salida XML (-oX) de un escaneo de un único host. Lanza ValueError si no es válida."""
    try:
        raiz = ET.fromstring(texto)
    except ET.ParseError as e:
        raise ValueError(f"XML de Nmap no válido: {e}") from e
    if raiz.tag != "nmaprun":
        raise ValueError("No es una salida XML de Nmap (falta nmaprun)")
    info = raiz.find("scaninfo")
    if info is None or info.get("protocol") not in ("tcp", "udp"):
        raise ValueError("Falta scaninfo con protocolo tcp o udp")
    protocolo = info.get("protocol", "")
    try:
        pedidos = expandir_puertos(info.get("services", ""))
    except ValueError as e:
        raise ValueError(f"Lista de puertos de scaninfo no válida: {e}") from e

    hosts = raiz.findall("host")
    if len(hosts) > 1:
        raise ValueError("La salida contiene más de un host; CRIBA evalúa un único dispositivo")

    host_arriba = False
    puertos: list[Puerto] = []
    no_concluyentes = 0
    if hosts:
        h = hosts[0]
        st = h.find("status")
        host_arriba = st is not None and st.get("state") == "up"
        pe = h.find("ports")
        if pe is not None:
            for ex in pe.findall("extraports"):
                if ex.get("state") in ESTADOS_NO_CONCLUYENTES:
                    no_concluyentes += int(ex.get("count", "0"))
            for p in pe.findall("port"):
                est = p.find("state")
                estado = est.get("state", "") if est is not None else ""
                if estado in ESTADOS_NO_CONCLUYENTES:
                    no_concluyentes += 1
                sv = p.find("service")
                puertos.append(
                    Puerto(
                        protocolo=p.get("protocol", protocolo),
                        numero=int(p.get("portid", "0")),
                        estado=estado,
                        servicio=sv.get("name") if sv is not None else None,
                        producto=sv.get("product") if sv is not None else None,
                        version=sv.get("version") if sv is not None else None,
                        tunel=sv.get("tunnel") if sv is not None else None,
                        metodo=sv.get("method") if sv is not None else None,
                        cpes=tuple((c.text or "").strip() for c in sv.findall("cpe") if (c.text or "").strip())[:10]
                        if sv is not None else (),
                        extra=sv.get("extrainfo") if sv is not None else None,
                    )
                )

    fin = raiz.find("runstats/finished")
    terminado = fin is not None and fin.get("exit") == "success"
    try:
        fecha = datetime.fromtimestamp(int(raiz.get("start", "0")), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        fecha = ""
    return Escaneo(
        protocolo=protocolo,
        host_arriba=host_arriba,
        puertos=tuple(puertos),
        pedidos=pedidos,
        no_concluyentes=no_concluyentes,
        terminado=terminado,
        version_nmap=raiz.get("version", ""),
        fecha=fecha,
        argumentos=raiz.get("args", ""),
    )


def leer_fichero_nmap(ruta: str) -> Escaneo:
    with open(ruta, encoding="utf-8") as f:
        return leer_xml_nmap(f.read())


# ---------------------------------------------------------------- precondiciones de escaneo

def precondiciones_tcp(tcp: Escaneo | None) -> dict[str, bool]:
    """Grupo PRE-ESCANEO de la matriz."""
    if tcp is None or tcp.protocolo != "tcp":
        return {"PRE-ESCANEO-HOST": False, "PRE-ESCANEO-TCP-COMPLETO": False, "PRE-ESCANEO-SERVICIOS-IDENTIFICADOS": False}
    return {
        "PRE-ESCANEO-HOST": tcp.host_arriba,
        "PRE-ESCANEO-TCP-COMPLETO": tcp.rango_completo and tcp.terminado and tcp.no_concluyentes == 0,
        "PRE-ESCANEO-SERVICIOS-IDENTIFICADOS": all(p.identificado for p in tcp.abiertos),
    }


def precondiciones_udp(udp: Escaneo | None, puertos_lista: frozenset[int]) -> dict[str, bool]:
    """Grupo PRE-UDP de la matriz. `puertos_lista` es la lista de puertos UDP que define el catálogo."""
    if udp is None or udp.protocolo != "udp" or not puertos_lista:
        return {"PRE-UDP-COMPLETO": False, "PRE-UDP-SERVICIOS-IDENTIFICADOS": False}
    return {
        # Si el host no respondió en el escaneo UDP no se miró ningún puerto: no hay evidencia de ausencia.
        "PRE-UDP-COMPLETO": udp.host_arriba and puertos_lista <= udp.pedidos and udp.terminado and udp.no_concluyentes == 0,
        "PRE-UDP-SERVICIOS-IDENTIFICADOS": all(p.identificado for p in udp.abiertos),
    }


# ---------------------------------------------------------------- comandos recomendados

def comando_tcp(objetivo: str, salida_xml: str, *, sin_privilegios: bool = True, rapido: bool = False) -> list[str]:
    """Escaneo TCP completo con detección de versiones. `-sT` no necesita privilegios; `-sS` sí (y Npcap en Windows).

    `rapido` (opción --fast): para dispositivos que FILTRAN (descartan) puertos, un escaneo normal espera el timeout en
    cada uno de los 65535 y tarda muchísimo. Con -T4 y un ritmo mínimo forzado (--min-rate), Nmap no se frena ante el
    filtrado y acota el escaneo a unos minutos, cubriendo igual todos los puertos. En una LAN es seguro; sobre enlaces
    lentos o con pérdidas podría perder algún puerto, por eso es opcional y no el comportamiento por defecto."""
    # --unprivileged: con -sT no hacen falta paquetes crudos; en Windows el descubrimiento de host con Npcap puede
    # no ver dispositivos en adaptador puente (probado con una VM de VirtualBox) y el host sale como caído.
    base = ["nmap", "-sT", "--unprivileged"] if sin_privilegios else ["nmap", "-sS"]
    # En modo rápido, además de -T4 y el ritmo mínimo: -Pn (el dispositivo está registrado, se sabe que existe; evita
    # que un host que filtra el descubrimiento salga como caído) y --max-retries 2 (menos reintentos por puerto sin
    # respuesta). Contra un equipo que FILTRA, el connect scan (-sT) sigue limitado por el timeout de sockets del SO;
    # el SYN scan (-sS, que elige sin_privilegios=False y requiere administrador) es el que de verdad lo acelera.
    temporizacion = ["-Pn", "-T4", "--min-rate", "1000", "--max-retries", "2"] if rapido else ["-T3"]
    # --stats-every: Nmap imprime el progreso (porcentaje y tiempo restante estimado) cada 15 s, para que un escaneo
    # largo de todos los puertos no parezca colgado. No cambia el resultado ni el XML.
    return base + ["-sV", "-p-"] + temporizacion + ["--stats-every", "15s", "-oX", salida_xml, objetivo]


def comando_udp(objetivo: str, puertos: frozenset[int], salida_xml: str) -> list[str]:
    """Escaneo UDP de la lista de puertos. Requiere privilegios (y Npcap en Windows)."""
    return ["nmap", "-sU", "-sV", "-p", resumir_puertos(puertos), "-T3", "--stats-every", "15s", "-oX", salida_xml, objetivo]
