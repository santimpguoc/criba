"""Catálogos versionados que usan algunos controles (servicios heredados, protocolos sin cifrar, depuración).

Cada resultado debe registrar con qué versión del catálogo se obtuvo (ver `evidencia_registrada` en la matriz).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


class CatalogoInvalido(ValueError):
    pass


@dataclass(frozen=True)
class Catalogo:
    nombre: str
    version: str
    fecha: str
    estado: str
    fuente: str
    entradas: tuple[dict[str, Any], ...]
    puertos_udp: frozenset[int]


def _validar(raw: Any, ruta: str) -> Catalogo:
    if not isinstance(raw, dict):
        raise CatalogoInvalido(f"{ruta}: no es un mapa YAML")
    for campo in ("nombre", "version", "fecha", "estado", "fuente", "entradas"):
        if not raw.get(campo):
            raise CatalogoInvalido(f"{ruta}: falta '{campo}'")
    entradas = raw["entradas"]
    if not isinstance(entradas, list):
        raise CatalogoInvalido(f"{ruta}: 'entradas' debe ser una lista")
    for i, e in enumerate(entradas):
        if not isinstance(e, dict) or not isinstance(e.get("servicio"), str) or e["servicio"] != e["servicio"].lower():
            raise CatalogoInvalido(f"{ruta}: entradas[{i}] necesita 'servicio' en minúsculas")
        if e.get("protocolo") not in ("tcp", "udp"):
            raise CatalogoInvalido(f"{ruta}: entradas[{i}] necesita 'protocolo' tcp o udp")
    puertos = raw.get("puertos_udp", [])
    if not isinstance(puertos, list) or not all(isinstance(p, int) and 0 < p < 65536 for p in puertos):
        raise CatalogoInvalido(f"{ruta}: 'puertos_udp' debe ser una lista de puertos")
    return Catalogo(
        nombre=str(raw["nombre"]),
        version=str(raw["version"]),
        fecha=str(raw["fecha"]),
        estado=str(raw["estado"]),
        fuente=str(raw["fuente"]),
        entradas=tuple(entradas),
        puertos_udp=frozenset(puertos),
    )


def cargar_catalogo(ruta: str | Path) -> Catalogo:
    with open(ruta, encoding="utf-8") as f:
        return _validar(yaml.safe_load(f), str(ruta))


def cargar_catalogos(directorio: str | Path) -> dict[str, Catalogo]:
    """Carga todos los *.yaml de un directorio, indexados por el campo `nombre`."""
    catalogos: dict[str, Catalogo] = {}
    for ruta in sorted(Path(directorio).glob("*.yaml")):
        c = cargar_catalogo(ruta)
        if c.nombre in catalogos:
            raise CatalogoInvalido(f"{ruta}: catálogo duplicado '{c.nombre}'")
        catalogos[c.nombre] = c
    return catalogos
