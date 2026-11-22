"""Escaneo TLS (control C04): lectura de la salida XML del script de Nmap `ssl-enum-ciphers` y catálogo de versiones
y cifrados obsoletos.

Los datos del servidor (nombres de versiones y de cifrados) son entradas no fiables: solo se comparan con el catálogo.

Formato leído (comprobado el 13/11/2026 con Nmap 7.993 contra nginx 1.24, TLS 1.2 y 1.3):
  <port protocol="tcp" portid="443"><state state="open"/>
    <script id="ssl-enum-ciphers" output="...">
      <table key="TLSv1.2"><table key="ciphers"><table><elem key="name">TLS_...</elem>...</table>...</table>...</table>
      <elem key="least strength">A</elem>
    </script>
Un puerto sin TLS, o donde la negociación falla, no tiene ese script en la salida.
"""

from __future__ import annotations

import fnmatch
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import yaml

from .escaneo import expandir_puertos, resumir_puertos

PROTOCOLO = "tls"
PREFIJOS_VERSION = ("SSLv", "TLSv")


class CatalogoTlsInvalido(ValueError):
    pass


@dataclass(frozen=True)
class PuertoTls:
    numero: int
    estado: str
    versiones: Mapping[str, tuple[str, ...]]  # versión aceptada -> conjuntos de cifrado aceptados

    @property
    def abierto(self) -> bool:
        return self.estado == "open"

    @property
    def negociado(self) -> bool:
        """La negociación TLS se completó al menos una vez: hay alguna versión con algún cifrado."""
        return any(self.versiones.values())


@dataclass(frozen=True)
class EscaneoTls:
    host_arriba: bool
    terminado: bool
    puertos: tuple[PuertoTls, ...]
    pedidos: frozenset[int]
    version_nmap: str
    fecha: str
    argumentos: str

    @property
    def protocolo(self) -> str:
        return PROTOCOLO

    def puerto(self, numero: int) -> PuertoTls | None:
        return next((p for p in self.puertos if p.numero == numero and p.abierto), None)


def leer_xml_tls(texto: str) -> EscaneoTls:
    """Interpreta la salida XML (-oX) de un escaneo TLS de un único host. Lanza ValueError si no es válida."""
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
    puertos: list[PuertoTls] = []
    if hosts:
        h = hosts[0]
        st = h.find("status")
        host_arriba = st is not None and st.get("state") == "up"
        pe = h.find("ports")
        for p in (pe.findall("port") if pe is not None else []):
            est = p.find("state")
            versiones: dict[str, tuple[str, ...]] = {}
            for sc in p.findall("script"):
                if sc.get("id") != "ssl-enum-ciphers":
                    continue
                for tabla in sc.findall("table"):
                    clave = (tabla.get("key") or "").strip()
                    if not clave.startswith(PREFIJOS_VERSION):
                        continue
                    cifrados: list[str] = []
                    for grupo in tabla.findall("table"):
                        if grupo.get("key") != "ciphers":
                            continue
                        for c in grupo.findall("table"):
                            for e in c.findall("elem"):
                                if e.get("key") == "name" and e.text and e.text.strip():
                                    cifrados.append(e.text.strip())
                    versiones[clave] = tuple(cifrados)
            puertos.append(PuertoTls(
                numero=int(p.get("portid", "0")),
                estado=est.get("state", "") if est is not None else "",
                versiones=versiones,
            ))

    fin = raiz.find("runstats/finished")
    try:
        fecha = datetime.fromtimestamp(int(raiz.get("start", "0")), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        fecha = ""
    return EscaneoTls(
        host_arriba=host_arriba,
        terminado=fin is not None and fin.get("exit") == "success",
        puertos=tuple(puertos),
        pedidos=pedidos,
        version_nmap=raiz.get("version", ""),
        fecha=fecha,
        argumentos=raiz.get("args", ""),
    )


def leer_fichero_tls(ruta: str | Path) -> EscaneoTls:
    return leer_xml_tls(Path(ruta).read_text(encoding="utf-8"))


def comando_tls(objetivo: str, puertos: frozenset[int], salida_xml: str) -> list[str]:
    """Enumera las versiones de TLS y los conjuntos de cifrado que acepta el servidor (solo negociaciones TLS; no
    envía peticiones a la aplicación). Conexión normal (`-sT --unprivileged`), igual que el escaneo TCP."""
    return ["nmap", "-sT", "--unprivileged", "-p", resumir_puertos(puertos), "--script", "ssl-enum-ciphers",
            "-T3", "--stats-every", "15s", "-oX", salida_xml, objetivo]


# ---------------------------------------------------------------- catálogo

@dataclass(frozen=True)
class CatalogoTls:
    nombre: str
    version: str
    fecha: str
    estado: str
    fuente: str
    versiones_vigentes: frozenset[str]
    versiones_obsoletas: frozenset[str]
    cifrados_debiles: tuple[str, ...]  # patrones en mayúsculas

    def cifrado_debil(self, nombre: str) -> bool:
        n = nombre.strip().upper()
        return any(fnmatch.fnmatchcase(n, patron) for patron in self.cifrados_debiles)


def _lista_texto(v: Any) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(x, str) and x.strip() for x in v)


def _validar_tls(raw: Any, ruta: str) -> CatalogoTls:
    if not isinstance(raw, dict):
        raise CatalogoTlsInvalido(f"{ruta}: no es un mapa YAML")
    for campo in ("nombre", "version", "fecha", "estado", "fuente"):
        if not raw.get(campo):
            raise CatalogoTlsInvalido(f"{ruta}: falta '{campo}'")
    for campo in ("versiones_vigentes", "versiones_obsoletas", "cifrados_debiles"):
        if not _lista_texto(raw.get(campo)):
            raise CatalogoTlsInvalido(f"{ruta}: '{campo}' debe ser una lista de textos no vacía")
    vig, obs = frozenset(raw["versiones_vigentes"]), frozenset(raw["versiones_obsoletas"])
    if vig & obs:
        raise CatalogoTlsInvalido(f"{ruta}: una versión no puede ser vigente y obsoleta a la vez")
    if not all(v.startswith(PREFIJOS_VERSION) for v in vig | obs):
        raise CatalogoTlsInvalido(f"{ruta}: las versiones deben empezar por SSLv o TLSv, como las informa Nmap")
    if not all(p == p.upper() for p in raw["cifrados_debiles"]):
        raise CatalogoTlsInvalido(f"{ruta}: 'cifrados_debiles' debe ir en mayúsculas")
    return CatalogoTls(str(raw["nombre"]), str(raw["version"]), str(raw["fecha"]), str(raw["estado"]),
                       str(raw["fuente"]), vig, obs, tuple(raw["cifrados_debiles"]))


def cargar_catalogo_tls(directorio_catalogos: str | Path) -> CatalogoTls | None:
    """Lee `<directorio>/tls/tls_obsoleto.yaml`. Devuelve None si el fichero no existe."""
    ruta = Path(directorio_catalogos) / "tls" / "tls_obsoleto.yaml"
    if not ruta.is_file():
        return None
    try:
        return _validar_tls(yaml.safe_load(ruta.read_text(encoding="utf-8")), str(ruta))
    except yaml.YAMLError as e:
        raise CatalogoTlsInvalido(f"{ruta}: YAML no válido: {e}") from e
