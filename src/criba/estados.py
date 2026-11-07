"""Estados de resultado de un control (indicaciones del director, 07/10/2026)."""

from enum import Enum


class Estado(str, Enum):
    CUMPLE = "cumple"
    NO_CUMPLE = "no_cumple"
    SIN_EVIDENCIA_SUFICIENTE = "sin_evidencia_suficiente"
    NO_VERIFICABLE = "no_verificable"
    REQUIERE_EVIDENCIA_DOCUMENTAL = "requiere_evidencia_documental"


ESTADOS_VALIDOS = frozenset(e.value for e in Estado)
