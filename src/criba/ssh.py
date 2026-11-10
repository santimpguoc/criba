"""Escaneo SSH (control C11): lectura de la salida XML de los scripts de Nmap `ssh2-enum-algos` y `sshv1`, y catálogo
de algoritmos obsoletos.

Los datos del servidor (nombres de algoritmos) son entradas no fiables: solo se comparan con el catálogo.

Formato leído (comprobado el 10/11/2026 con Nmap 7.993 contra OpenSSH 9.6; el resto es suposición a verificar):
  <port protocol="tcp" portid="22"><state state="open"/>
    <script id="ssh2-enum-algos" output="..."><table key="kex_algorithms"><elem>...</elem>...</table>...</script>
    <script id="sshv1" output="..."/>   # solo si el servidor admite SSH 1 (SUPOSICIÓN: no verificado)
SUPOSICIÓN: que `sshv1` no produzca salida cuando SSH 1 no está soportado, y que informe "Server supports SSHv1"
cuando lo está.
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

CATEGORIAS = ("kex_algorithms", "server_host_key_algorithms", "encryption_algorithms", "mac_algorithms")
PROTOCOLO = "ssh"


class CatalogoSshInvalido(ValueError):
    pass


@dataclass(frozen=True)
class PuertoSsh:
    numero: int
    estado: str
    algoritmos: Mapping[str, tuple[str, ...]]  # categoría -> algoritmos que ofrece el servidor
    sshv1: bool  # el script sshv1 informó de que admite SSH 1

    @property
    def abierto(self) -> bool:
        return self.estado == "open"

    @property
    def enumeracion_completa(self) -> bool:
        """Se completó el intercambio de claves: el servidor ofreció algoritmos de las cuatro categorías principales."""
        return all(self.algoritmos.get(c) for c in CATEGORIAS)


@dataclass(frozen=True)
class EscaneoSsh:
    host_arriba: bool
    terminado: bool
    puertos: tuple[PuertoSsh, ...]
    pedidos: frozenset[int]
    version_nmap: str
    fecha: str
    argumentos: str

    @property
    def protocolo(self) -> str:
        return PROTOCOLO

    def puerto(self, numero: int) -> PuertoSsh | None:
        return next((p for p in self.puertos if p.numero == numero and p.abierto), None)


def leer_xml_ssh(texto: str) -> EscaneoSsh:
    """Interpreta la salida XML (-oX) de un escaneo SSH de un único host. Lanza ValueError si no es válida."""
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
    puertos: list[PuertoSsh] = []
    if hosts:
        h = hosts[0]
        st = h.find("status")
        host_arriba = st is not None and st.get("state") == "up"
        pe = h.find("ports")
        for p in (pe.findall("port") if pe is not None else []):
            est = p.find("state")
            algoritmos: dict[str, tuple[str, ...]] = {}
            sshv1 = False
            for sc in p.findall("script"):
                if sc.get("id") == "ssh2-enum-algos":
                    for tabla in sc.findall("table"):
                        clave = tabla.get("key", "")
                        if clave in CATEGORIAS:
                            algoritmos[clave] = tuple(e.text.strip() for e in tabla.findall("elem") if e.text and e.text.strip())
                elif sc.get("id") == "sshv1":
                    sshv1 = "supports sshv1" in (sc.get("output") or "").lower()
            puertos.append(PuertoSsh(
                numero=int(p.get("portid", "0")),
                estado=est.get("state", "") if est is not None else "",
                algoritmos=algoritmos,
                sshv1=sshv1,
            ))

    fin = raiz.find("runstats/finished")
    try:
        fecha = datetime.fromtimestamp(int(raiz.get("start", "0")), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        fecha = ""
    return EscaneoSsh(
        host_arriba=host_arriba,
        terminado=fin is not None and fin.get("exit") == "success",
        puertos=tuple(puertos),
        pedidos=pedidos,
        version_nmap=raiz.get("version", ""),
        fecha=fecha,
        argumentos=raiz.get("args", ""),
    )


def leer_fichero_ssh(ruta: str | Path) -> EscaneoSsh:
    return leer_xml_ssh(Path(ruta).read_text(encoding="utf-8"))


def comando_ssh(objetivo: str, puertos: frozenset[int], salida_xml: str) -> list[str]:
    """Lista los algoritmos que ofrece el servidor SSH (solo lee la negociación inicial) y si admite SSH 1.
    Conexión normal (`-sT --unprivileged`), igual que el escaneo TCP."""
    return ["nmap", "-sT", "--unprivileged", "-p", resumir_puertos(puertos), "--script", "ssh2-enum-algos,sshv1",
            "-T3", "-oX", salida_xml, objetivo]


# ---------------------------------------------------------------- catálogo de algoritmos obsoletos

@dataclass(frozen=True)
class CatalogoSsh:
    nombre: str
    version: str
    fecha: str
    estado: str
    fuente: str
    algoritmos: Mapping[str, tuple[str, ...]]  # categoría -> patrones (minúsculas)

    def es_obsoleto(self, categoria: str, nombre: str) -> bool:
        n = nombre.strip().lower()
        return any(fnmatch.fnmatchcase(n, patron) for patron in self.algoritmos.get(categoria, ()))


def _validar_ssh(raw: Any, ruta: str) -> CatalogoSsh:
    if not isinstance(raw, dict):
        raise CatalogoSshInvalido(f"{ruta}: no es un mapa YAML")
    for campo in ("nombre", "version", "fecha", "estado", "fuente", "algoritmos"):
        if not raw.get(campo):
            raise CatalogoSshInvalido(f"{ruta}: falta '{campo}'")
    algos = raw["algoritmos"]
    if not isinstance(algos, dict):
        raise CatalogoSshInvalido(f"{ruta}: 'algoritmos' debe ser un mapa de categorías")
    res: dict[str, tuple[str, ...]] = {}
    for cat, patrones in algos.items():
        if cat not in CATEGORIAS:
            raise CatalogoSshInvalido(f"{ruta}: categoría desconocida '{cat}' (válidas: {', '.join(CATEGORIAS)})")
        if not isinstance(patrones, list) or not all(isinstance(p, str) and p.strip() and p == p.lower() for p in patrones):
            raise CatalogoSshInvalido(f"{ruta}: '{cat}' debe ser una lista de patrones de texto en minúsculas")
        res[cat] = tuple(patrones)
    return CatalogoSsh(str(raw["nombre"]), str(raw["version"]), str(raw["fecha"]), str(raw["estado"]),
                       str(raw["fuente"]), res)


def cargar_catalogo_ssh(directorio_catalogos: str | Path) -> CatalogoSsh | None:
    """Lee `<directorio>/ssh/algoritmos_obsoletos.yaml`. Devuelve None si el fichero no existe."""
    ruta = Path(directorio_catalogos) / "ssh" / "algoritmos_obsoletos.yaml"
    if not ruta.is_file():
        return None
    try:
        return _validar_ssh(yaml.safe_load(ruta.read_text(encoding="utf-8")), str(ruta))
    except yaml.YAMLError as e:
        raise CatalogoSshInvalido(f"{ruta}: YAML no válido: {e}") from e
