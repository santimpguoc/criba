"""Configuración general de CRIBA, guardada en un fichero YAML del usuario.

Ubicación (se muestra con `python -m criba config path`):
  1. la variable de entorno CRIBA_CONFIG, si existe;
  2. Windows: %APPDATA%\\CRIBA\\config.yaml;  otros sistemas: $XDG_CONFIG_HOME/criba/config.yaml o ~/.config/criba/config.yaml.

Para añadir un ajuste nuevo basta una entrada en CLAVES (con su valor por defecto y los valores permitidos).
Prioridad del idioma: variable CRIBA_LANG > fichero de configuración > valor por defecto.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .i18n import IDIOMA_POR_DEFECTO, IDIOMAS


class ConfigInvalida(ValueError):
    pass


@dataclass(frozen=True)
class Clave:
    defecto: Any
    valores: tuple[Any, ...]


CLAVES: dict[str, Clave] = {
    "language": Clave(defecto=IDIOMA_POR_DEFECTO, valores=IDIOMAS),
}


def ruta_config() -> Path:
    env = os.environ.get("CRIBA_CONFIG")
    if env:
        return Path(env)
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
        return base / "CRIBA" / "config.yaml"
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "criba" / "config.yaml"


def _leer_fichero() -> dict[str, Any]:
    ruta = ruta_config()
    if not ruta.is_file():
        return {}
    try:
        raw = yaml.safe_load(ruta.read_text(encoding="utf-8"))
    except (yaml.YAMLError, OSError) as e:
        raise ConfigInvalida(f"{ruta}: {e}") from e
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigInvalida(f"{ruta}: debe ser un mapa YAML")
    return raw


def cargar() -> dict[str, Any]:
    """Configuración efectiva: defectos, fichero y variables de entorno. Los valores no válidos se ignoran."""
    efectiva = {k: c.defecto for k, c in CLAVES.items()}
    for k, v in _leer_fichero().items():
        if k in CLAVES and v in CLAVES[k].valores:
            efectiva[k] = v
    lang = os.environ.get("CRIBA_LANG")
    if lang in CLAVES["language"].valores:
        efectiva["language"] = lang
    return efectiva


def validar(clave: str, valor: Any) -> None:
    if clave not in CLAVES:
        raise KeyError(clave)
    if valor not in CLAVES[clave].valores:
        raise ValueError(valor)


def establecer(clave: str, valor: str) -> Path:
    validar(clave, valor)
    ruta = ruta_config()
    actual = _leer_fichero()
    actual[clave] = valor
    ruta.parent.mkdir(parents=True, exist_ok=True)
    tmp = ruta.with_name(ruta.name + ".tmp")
    tmp.write_text(yaml.safe_dump(actual, allow_unicode=True, sort_keys=True), encoding="utf-8")
    os.replace(tmp, ruta)
    return ruta
