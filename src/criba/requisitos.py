"""Resumen de los requisitos del CRA a los que remite la matriz (`matriz/requisitos_cra.yaml`).

Son datos de presentación para el informe: el motor no los usa. El fichero es opcional; sin él, el informe muestra
solo los códigos de los requisitos.
"""

from __future__ import annotations

from pathlib import Path

import yaml


def cargar_requisitos(ruta: str | Path) -> dict[str, str]:
    """id de requisito -> resumen. Fichero ausente = {}. Lanza ValueError si el fichero no es un mapa de textos."""
    ruta = Path(ruta)
    if not ruta.is_file():
        return {}
    try:
        raw = yaml.safe_load(ruta.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ValueError(f"{ruta}: YAML no válido: {e}") from e
    if raw is None:
        return {}
    if not isinstance(raw, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in raw.items()):
        raise ValueError(f"{ruta}: debe ser un mapa de id de requisito a texto")
    return {k: v.strip() for k, v in raw.items()}
