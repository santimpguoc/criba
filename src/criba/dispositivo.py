"""Carpeta de un dispositivo bajo prueba: `dispositivos/<id>/`.

  dispositivo.yaml   id, nombre, ip, tipo, notas
  tcp.xml, udp.xml   salidas de Nmap (-oX), si existen
  aportaciones.yaml  lo aportado por el fabricante o anotado por el operador (ver documental.py)
  informe.json/html  generados por `python -m criba informe`

Solo se aceptan IP privadas: CRIBA se usa contra dispositivos propios en redes de pruebas.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .escaneo import leer_fichero_nmap
from .i18n import t
from .evaluadores import Contexto

RE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")



class DispositivoInvalido(ValueError):
    pass


@dataclass(frozen=True)
class Dispositivo:
    id: str
    nombre: str
    ip: str
    tipo: str
    notas: str
    ruta: Path

    @property
    def ruta_tcp(self) -> Path:
        return self.ruta / "tcp.xml"

    @property
    def ruta_udp(self) -> Path:
        return self.ruta / "udp.xml"


def validar_ip_privada(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError as e:
        raise DispositivoInvalido(t("dev.bad_ip", ip=ip)) from e
    if not a.is_private or a.is_unspecified or a.is_multicast:
        raise DispositivoInvalido(t("dev.not_private", ip=a))
    return str(a)


def crear_dispositivo(raiz: str | Path, id_: str, ip: str, nombre: str, tipo: str = "", notas: str = "") -> Dispositivo:
    if not RE_ID.match(id_):
        raise DispositivoInvalido(t("dev.bad_id"))
    ip = validar_ip_privada(ip)
    ruta = Path(raiz) / id_
    if ruta.exists():
        raise DispositivoInvalido(t("dev.exists", ruta=ruta))
    ruta.mkdir(parents=True)
    meta = {"id": id_, "nombre": nombre, "ip": ip, "tipo": tipo, "notas": notas}
    (ruta / "dispositivo.yaml").write_text(yaml.safe_dump(meta, allow_unicode=True, sort_keys=False), encoding="utf-8")
    (ruta / "aportaciones.yaml").write_text(t("dev.template"), encoding="utf-8")
    return Dispositivo(id_, nombre, ip, tipo, notas, ruta)


def cargar_dispositivo(ruta: str | Path) -> Dispositivo:
    ruta = Path(ruta)
    f = ruta / "dispositivo.yaml"
    if not f.is_file():
        raise DispositivoInvalido(t("dev.missing", ruta=f))
    try:
        raw = yaml.safe_load(f.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise DispositivoInvalido(t("dev.yaml_invalid", ruta=f, msg=e)) from e
    if not isinstance(raw, dict) or not RE_ID.match(str(raw.get("id", ""))):
        raise DispositivoInvalido(t("dev.no_id", ruta=f))
    return Dispositivo(
        id=str(raw["id"]),
        nombre=str(raw.get("nombre", "")),
        ip=validar_ip_privada(str(raw.get("ip", ""))),
        tipo=str(raw.get("tipo", "")),
        notas=str(raw.get("notas", "")),
        ruta=ruta,
    )


def cargar_aportaciones(ruta: str | Path) -> dict[str, Any]:
    f = Path(ruta) / "aportaciones.yaml"
    if not f.is_file():
        return {}
    try:
        raw = yaml.safe_load(f.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise DispositivoInvalido(t("dev.yaml_invalid", ruta=f, msg=e)) from e
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise DispositivoInvalido(t("dev.must_be_map", ruta=f))
    return raw


def contexto_de(dispositivo: Dispositivo, catalogos) -> Contexto:
    return Contexto(
        tcp=leer_fichero_nmap(str(dispositivo.ruta_tcp)) if dispositivo.ruta_tcp.is_file() else None,
        udp=leer_fichero_nmap(str(dispositivo.ruta_udp)) if dispositivo.ruta_udp.is_file() else None,
        catalogos=catalogos,
        aportaciones=cargar_aportaciones(dispositivo.ruta),
    )
