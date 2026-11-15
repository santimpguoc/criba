"""Comparación opcional en línea para C07: script `vulners` de Nmap.

El script envía a vulners.com el CPE (fabricante, producto y versión) de cada servicio identificado y recibe la lista
de vulnerabilidades conocidas. Por eso solo se lanza con la opción --vulners o si el usuario lo acepta al preguntarle,
y nunca decide el estado de C07: el estado lo decide la copia local de la NVD y esto se anota como comparación.

Formato leído (comprobado el 15/11/2026 con Nmap 7.993 contra la VM de pruebas):
  <script id="vulners" output="...">
    <table key="cpe:/a:openbsd:openssh:9.6p1">
      <table><elem key="id">CVE-2024-6387</elem><elem key="cvss">8.1</elem><elem key="type">cve</elem>
             <elem key="is_exploit">false</elem></table>
      ...
Un puerto sin salida del script no tiene datos (sin respuesta de vulners.com o sin coincidencias: no se distinguen).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .escaneo import Escaneo, expandir_puertos, resumir_puertos
from .nvd import RE_CVE
from .vulnerabilidades import cpe_con_version, servicios_de

PROTOCOLO = "vulners"
MAX_ENTRADAS = 5000  # por puerto


@dataclass(frozen=True)
class PuertoVulners:
    numero: int
    estado: str
    cves: frozenset[str]
    exploits: int  # referencias a exploits públicos (entradas marcadas is_exploit)
    con_datos: bool  # el script dejó salida para este puerto

    @property
    def abierto(self) -> bool:
        return self.estado == "open"


@dataclass(frozen=True)
class EscaneoVulners:
    host_arriba: bool
    terminado: bool
    puertos: tuple[PuertoVulners, ...]
    pedidos: frozenset[int]
    version_nmap: str
    fecha: str
    argumentos: str

    @property
    def protocolo(self) -> str:
        return PROTOCOLO

    def puerto(self, numero: int) -> PuertoVulners | None:
        return next((p for p in self.puertos if p.numero == numero and p.abierto), None)


def leer_xml_vulners(texto: str) -> EscaneoVulners:
    """Interpreta la salida XML (-oX) del escaneo con el script vulners. Lanza ValueError si no es válida."""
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
    puertos: list[PuertoVulners] = []
    if hosts:
        st = hosts[0].find("status")
        host_arriba = st is not None and st.get("state") == "up"
        pe = hosts[0].find("ports")
        for p in (pe.findall("port") if pe is not None else []):
            est = p.find("state")
            cves: set[str] = set()
            exploits = 0
            con_datos = False
            for sc in p.findall("script"):
                if sc.get("id") != "vulners":
                    continue
                con_datos = True
                n = 0
                for por_cpe in sc.findall("table"):
                    for entrada in por_cpe.findall("table"):
                        n += 1
                        if n > MAX_ENTRADAS:
                            break
                        campos = {e.get("key"): (e.text or "").strip() for e in entrada.findall("elem")}
                        if campos.get("is_exploit", "").lower() == "true":
                            exploits += 1
                        if RE_CVE.match(campos.get("id", "").upper()):
                            cves.add(campos["id"].upper())
            puertos.append(PuertoVulners(int(p.get("portid", "0")), est.get("state", "") if est is not None else "",
                                         frozenset(cves), exploits, con_datos))
    fin = raiz.find("runstats/finished")
    try:
        fecha = datetime.fromtimestamp(int(raiz.get("start", "0")), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        fecha = ""
    return EscaneoVulners(host_arriba, fin is not None and fin.get("exit") == "success", tuple(puertos), pedidos,
                          raiz.get("version", ""), fecha, raiz.get("args", ""))


def leer_fichero_vulners(ruta: str | Path) -> EscaneoVulners:
    return leer_xml_vulners(Path(ruta).read_text(encoding="utf-8"))


def puertos_vulners_de(esc: Escaneo | None) -> frozenset[int]:
    """Puertos con un servicio identificado y versión (CPE): los únicos sobre los que vulners puede decir algo."""
    return frozenset(p.numero for p in servicios_de(esc) if cpe_con_version(p) is not None)


def comando_vulners(objetivo: str, puertos: frozenset[int], salida_xml: str) -> list[str]:
    """Detección de versiones (necesaria para el script) y consulta a vulners.com de cada CPE identificado."""
    return ["nmap", "-sT", "--unprivileged", "-sV", "-p", resumir_puertos(puertos), "--script", "vulners",
            "-T3", "-oX", salida_xml, objetivo]
