"""Captura de banners (control C09): lectura de la salida XML de los scripts de Nmap `banner` y `http-headers`, y
catálogo de patrones sensibles.

Los banners son entradas no fiables: solo se buscan en ellos los patrones del catálogo, con límite de tamaño. En el
informe se anota qué patrón aparece y dónde, nunca el texto encontrado (puede ser un secreto).

Formato leído (comprobado el 14/11/2026 con Nmap 7.993 contra vsftpd, OpenSSH y nginx): el texto va en `output`:
  <port protocol="tcp" portid="22"><state state="open"/>
    <script id="banner" output="SSH-2.0-OpenSSH_9.6p1"/>
  <port protocol="tcp" portid="80"><state state="open"/>
    <script id="http-headers" output="&#xa;  Server: nginx&#xa;  ..."/>
Un servicio que no envía nada al conectar y no es HTTP no tiene ninguno de los dos.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import yaml

from .escaneo import expandir_puertos, resumir_puertos

PROTOCOLO = "banners"
SCRIPTS = ("banner", "http-headers")
MAX_TEXTO = 64 * 1024  # caracteres de cada banner que se examinan


class CatalogoPatronesInvalido(ValueError):
    pass


@dataclass(frozen=True)
class PuertoBanner:
    numero: int
    estado: str
    textos: Mapping[str, str]  # script -> texto capturado

    @property
    def abierto(self) -> bool:
        return self.estado == "open"


@dataclass(frozen=True)
class EscaneoBanners:
    host_arriba: bool
    terminado: bool
    puertos: tuple[PuertoBanner, ...]
    pedidos: frozenset[int]
    version_nmap: str
    fecha: str
    argumentos: str

    @property
    def protocolo(self) -> str:
        return PROTOCOLO

    def puerto(self, numero: int) -> PuertoBanner | None:
        return next((p for p in self.puertos if p.numero == numero and p.abierto), None)


def leer_xml_banners(texto: str) -> EscaneoBanners:
    """Interpreta la salida XML (-oX) de un escaneo de banners de un único host. Lanza ValueError si no es válida."""
    try:
        raiz = ET.fromstring(texto)
    except ET.ParseError as e:
        raise ValueError(f"XML de Nmap no válido: {e}") from e
    if raiz.tag != "nmaprun":
        raise ValueError("No es una salida XML de Nmap (falta nmaprun)")
    info = raiz.find("scaninfo")
    if info is None or info.get("protocol") != "tcp":
        raise ValueError("Falta scaninfo con protocolo tcp")
    try:
        pedidos = expandir_puertos(info.get("services", ""))
    except ValueError as e:
        raise ValueError(f"Lista de puertos de scaninfo no válida: {e}") from e
    hosts = raiz.findall("host")
    if len(hosts) > 1:
        raise ValueError("La salida contiene más de un host; CRIBA evalúa un único dispositivo")

    host_arriba = False
    puertos: list[PuertoBanner] = []
    if hosts:
        h = hosts[0]
        st = h.find("status")
        host_arriba = st is not None and st.get("state") == "up"
        pe = h.find("ports")
        for p in (pe.findall("port") if pe is not None else []):
            est = p.find("state")
            textos: dict[str, str] = {}
            for sc in p.findall("script"):
                if sc.get("id") in SCRIPTS and (sc.get("output") or "").strip():
                    textos[sc.get("id")] = sc.get("output")[:MAX_TEXTO]
            puertos.append(PuertoBanner(
                numero=int(p.get("portid", "0")),
                estado=est.get("state", "") if est is not None else "",
                textos=textos,
            ))

    fin = raiz.find("runstats/finished")
    try:
        fecha = datetime.fromtimestamp(int(raiz.get("start", "0")), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        fecha = ""
    return EscaneoBanners(
        host_arriba=host_arriba,
        terminado=fin is not None and fin.get("exit") == "success",
        puertos=tuple(puertos),
        pedidos=pedidos,
        version_nmap=raiz.get("version", ""),
        fecha=fecha,
        argumentos=raiz.get("args", ""),
    )


def leer_fichero_banners(ruta: str | Path) -> EscaneoBanners:
    return leer_xml_banners(Path(ruta).read_text(encoding="utf-8"))


def comando_banners(objetivo: str, puertos: frozenset[int], salida_xml: str) -> list[str]:
    """Captura lo que cada servicio abierto envía al conectar (`banner`) y las cabeceras de respuesta de los
    servicios web (`http-headers`, una petición HEAD o GET). Conexión normal, igual que el escaneo TCP."""
    return ["nmap", "-sT", "--unprivileged", "-p", resumir_puertos(puertos), "--script", ",".join(SCRIPTS),
            "-T3", "-oX", salida_xml, objetivo]


# ---------------------------------------------------------------- catálogo de patrones

@dataclass(frozen=True)
class CatalogoPatrones:
    nombre: str
    version: str
    fecha: str
    estado: str
    fuente: str
    patrones: tuple[tuple[str, re.Pattern[str]], ...]  # (id, expresión)

    def encontrados(self, texto: str) -> list[str]:
        """Identificadores de los patrones que aparecen en el texto (solo los identificadores, nunca el texto)."""
        t = texto[:MAX_TEXTO]
        return [pid for pid, rx in self.patrones if rx.search(t)]


def _validar_patrones(raw: Any, ruta: str) -> CatalogoPatrones:
    if not isinstance(raw, dict):
        raise CatalogoPatronesInvalido(f"{ruta}: no es un mapa YAML")
    for campo in ("nombre", "version", "fecha", "estado", "fuente", "patrones"):
        if not raw.get(campo):
            raise CatalogoPatronesInvalido(f"{ruta}: falta '{campo}'")
    if not isinstance(raw["patrones"], list):
        raise CatalogoPatronesInvalido(f"{ruta}: 'patrones' debe ser una lista")
    res: list[tuple[str, re.Pattern[str]]] = []
    for i, p in enumerate(raw["patrones"]):
        if not isinstance(p, dict) or not isinstance(p.get("id"), str) or not p["id"].strip() \
                or not isinstance(p.get("regex"), str) or not p["regex"]:
            raise CatalogoPatronesInvalido(f"{ruta}: patrones[{i}] necesita 'id' y 'regex'")
        if p["id"] in (x for x, _ in res):
            raise CatalogoPatronesInvalido(f"{ruta}: patrón repetido '{p['id']}'")
        try:
            rx = re.compile(p["regex"], re.IGNORECASE)
        except re.error as e:
            raise CatalogoPatronesInvalido(f"{ruta}: patrones[{i}] tiene una expresión no válida: {e}") from e
        if rx.search(""):
            raise CatalogoPatronesInvalido(f"{ruta}: patrones[{i}] coincide con el texto vacío")
        res.append((p["id"], rx))
    return CatalogoPatrones(str(raw["nombre"]), str(raw["version"]), str(raw["fecha"]), str(raw["estado"]),
                            str(raw["fuente"]), tuple(res))


def cargar_catalogo_patrones(directorio_catalogos: str | Path) -> CatalogoPatrones | None:
    """Lee `<directorio>/banners/patrones_sensibles.yaml`. Devuelve None si el fichero no existe."""
    ruta = Path(directorio_catalogos) / "banners" / "patrones_sensibles.yaml"
    if not ruta.is_file():
        return None
    try:
        return _validar_patrones(yaml.safe_load(ruta.read_text(encoding="utf-8")), str(ruta))
    except yaml.YAMLError as e:
        raise CatalogoPatronesInvalido(f"{ruta}: YAML no válido: {e}") from e
