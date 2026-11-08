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
from .evaluadores import Contexto

RE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")

PLANTILLA_APORTACIONES = """\
# Lo aportado por el fabricante o anotado por el operador. Lo que falte cuenta como no aportado.
# Solo el valor booleano `true` (sin comillas) cuenta como afirmativo. CRIBA nunca convierte esto en "cumple".
#
# CRIBA-C14:
#   aportado: true
#   referencia: "URL de la ficha o nombre del documento"
#   periodo_declarado: "5 años desde la compra"
# CRIBA-C15:
#   acceso: true
#   actualizaciones_automaticas_por_defecto: true
# CRIBA-C16:
#   instrucciones_disponibles: true
#   restablecimiento_completado: true
#   datos_accesibles_tras_restablecer: false
# CRIBA-C17:
#   aportado: true
#   referencia: "..."
# (igual para CRIBA-C19, C20, C21 y C22)
{}
"""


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
        raise DispositivoInvalido(f"IP no válida: {ip!r}") from e
    if not a.is_private or a.is_unspecified or a.is_multicast:
        raise DispositivoInvalido(f"{a} no es una IP privada; CRIBA solo se usa en redes de pruebas propias")
    return str(a)


def crear_dispositivo(raiz: str | Path, id_: str, ip: str, nombre: str, tipo: str = "", notas: str = "") -> Dispositivo:
    if not RE_ID.match(id_):
        raise DispositivoInvalido("El id debe tener 1-40 caracteres: minúsculas, números, '-' o '_' (sin espacios)")
    ip = validar_ip_privada(ip)
    ruta = Path(raiz) / id_
    if ruta.exists():
        raise DispositivoInvalido(f"Ya existe {ruta}")
    ruta.mkdir(parents=True)
    meta = {"id": id_, "nombre": nombre, "ip": ip, "tipo": tipo, "notas": notas}
    (ruta / "dispositivo.yaml").write_text(yaml.safe_dump(meta, allow_unicode=True, sort_keys=False), encoding="utf-8")
    (ruta / "aportaciones.yaml").write_text(PLANTILLA_APORTACIONES, encoding="utf-8")
    return Dispositivo(id_, nombre, ip, tipo, notas, ruta)


def cargar_dispositivo(ruta: str | Path) -> Dispositivo:
    ruta = Path(ruta)
    f = ruta / "dispositivo.yaml"
    if not f.is_file():
        raise DispositivoInvalido(f"Falta {f}")
    raw = yaml.safe_load(f.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not RE_ID.match(str(raw.get("id", ""))):
        raise DispositivoInvalido(f"{f}: falta un 'id' válido")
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
    raw = yaml.safe_load(f.read_text(encoding="utf-8"))
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise DispositivoInvalido(f"{f}: debe ser un mapa YAML")
    return raw


def contexto_de(dispositivo: Dispositivo, catalogos) -> Contexto:
    return Contexto(
        tcp=leer_fichero_nmap(str(dispositivo.ruta_tcp)) if dispositivo.ruta_tcp.is_file() else None,
        udp=leer_fichero_nmap(str(dispositivo.ruta_udp)) if dispositivo.ruta_udp.is_file() else None,
        catalogos=catalogos,
        aportaciones=cargar_aportaciones(dispositivo.ruta),
    )
