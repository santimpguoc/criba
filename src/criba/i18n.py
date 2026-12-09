"""Textos de CRIBA en varios idiomas.

Los textos viven en `textos.yaml` (clave -> idioma -> texto). `t(clave, **params)` devuelve el texto en el idioma
actual; si falta la traducción usa el castellano, y si falta la clave devuelve la propia clave (visible, no rompe).
El idioma actual se fija una vez al arrancar (ver `config.py`). La lógica de decisión (motor) no depende del idioma:
devuelve claves de texto y quien presenta el resultado las traduce.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

IDIOMAS = ("es", "en")
IDIOMA_POR_DEFECTO = "es"
RUTA_TEXTOS = Path(__file__).with_name("textos.yaml")

_textos: dict[str, dict[str, str]] | None = None
_idioma = IDIOMA_POR_DEFECTO


def textos() -> dict[str, dict[str, str]]:
    global _textos
    if _textos is None:
        with open(RUTA_TEXTOS, encoding="utf-8") as f:
            _textos = yaml.safe_load(f)
    return _textos


def fijar_idioma(codigo: str) -> None:
    global _idioma
    if codigo not in IDIOMAS:
        raise ValueError(f"Idioma no disponible: {codigo!r}. Disponibles: {', '.join(IDIOMAS)}")
    _idioma = codigo


def idioma_actual() -> str:
    return _idioma


def t(clave_texto: str, /, **params: Any) -> str:
    """Texto en el idioma actual. El nombre del primer parámetro no puede chocar con los marcadores ({clave}...)."""
    entrada = textos().get(clave_texto)
    if entrada is None:
        return clave_texto
    texto = entrada.get(_idioma) or entrada.get(IDIOMA_POR_DEFECTO) or clave_texto
    return texto.format(**params) if params else texto
