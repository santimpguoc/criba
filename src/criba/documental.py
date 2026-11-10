"""Evaluadores de los controles documentales (C14, C17, C19 a C22) y manuales (C15, C16), y lectura de la lista declarada de C02.

Estos controles no se pueden comprobar desde la red. El operador anota lo que ha aportado el fabricante o lo que ha
observado en el dispositivo en el fichero `aportaciones.yaml` del dispositivo. CRIBA registra esa aportación como
evidencia aportada; nunca la convierte en "cumple" (el motor no lo permite: `puede_demostrar_cumplimiento: false`).

Formato de `aportaciones.yaml` (todas las claves son opcionales; lo que falta cuenta como no aportado):

  CRIBA-C14:
    aportado: true            # solo `true` (booleano) cuenta
    referencia: "https://..." # URL o nombre del documento; obligatoria
    periodo_declarado: "5 años desde la compra"   # obligatoria en C14
    observaciones: "..."
  CRIBA-C16:
    instrucciones_disponibles: true
    restablecimiento_completado: true
    datos_accesibles_tras_restablecer: false
  CRIBA-C15:
    acceso: true
    actualizaciones_automaticas_por_defecto: true   # observaciones libres, se registran tal cual
  CRIBA-C02:                  # lista de servicios que el fabricante declara necesarios (entrada de C02)
    aportado: true
    referencia: "manual del fabricante, p. 12"      # fuente de la lista; obligatoria
    servicios_declarados:                           # puertos TCP declarados; `servicio` es solo informativo
      - {puerto: 22, servicio: ssh}
      - {puerto: 443}
"""

from __future__ import annotations

from typing import Any, Mapping

from .motor import Senales

# Control documental -> (precondición de la matriz, campos obligatorios además de `aportado: true`)
DOCUMENTALES: dict[str, tuple[str, tuple[str, ...]]] = {
    "CRIBA-C14": ("PRE-DOC-FABRICANTE", ("referencia", "periodo_declarado")),
    "CRIBA-C17": ("PRE-DOC-O-INTERFAZ", ("referencia",)),
    "CRIBA-C19": ("PRE-SBOM-APORTADA", ("referencia",)),
    "CRIBA-C20": ("PRE-POLITICA-ACTUALIZACIONES", ("referencia",)),
    "CRIBA-C21": ("PRE-EVIDENCIA-PRUEBAS", ("referencia",)),
    "CRIBA-C22": ("PRE-AVISOS-SEGURIDAD", ("referencia",)),
}

CAMPOS_REGISTRADOS = (
    "aportado", "referencia", "periodo_declarado", "observaciones", "acceso",
    "actualizaciones_automaticas_por_defecto", "aviso_antes_de_actualizar", "aplazamiento_posible",
    "desactivacion_posible", "instrucciones_disponibles", "restablecimiento_completado",
    "datos_accesibles_tras_restablecer",
)


def _texto(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _registrar(entrada: Mapping[str, Any]) -> dict[str, Any]:
    return {k: entrada[k] for k in CAMPOS_REGISTRADOS if k in entrada}


def _entrada(aportaciones: Mapping[str, Any], control_id: str) -> Mapping[str, Any]:
    e = aportaciones.get(control_id)
    return e if isinstance(e, Mapping) else {}


def senales_documental(control_id: str, aportaciones: Mapping[str, Any]) -> tuple[Senales, dict[str, Any]]:
    pre_id, obligatorios = DOCUMENTALES[control_id]
    e = _entrada(aportaciones, control_id)
    ok = e.get("aportado") is True and all(_texto(e.get(c)) for c in obligatorios)
    evidencia: dict[str, Any] = {"evidencia_aportada": _registrar(e)} if e else {"evidencia_aportada": "ninguna"}
    return Senales(precondiciones={pre_id: ok}), evidencia


def declaracion_servicios(aportaciones: Mapping[str, Any]) -> tuple[frozenset[int] | None, str, str]:
    """Lista de puertos TCP declarados para C02. Devuelve (puertos | None, fuente, problema).

    None significa "no aportada o no utilizable": sin `aportado: true`, sin `referencia` o con una lista mal formada
    (en este último caso `problema` explica por qué). Una lista vacía, bien formada, es válida: nada es necesario."""
    e = _entrada(aportaciones, "CRIBA-C02")
    if not e:
        return None, "", ""
    fuente = e.get("referencia") if _texto(e.get("referencia")) else ""
    if e.get("aportado") is not True or not fuente:
        return None, str(fuente), ""
    lista = e.get("servicios_declarados")
    if not isinstance(lista, list):
        return None, fuente, "servicios_declarados"
    puertos: set[int] = set()
    for item in lista:
        n = item.get("puerto") if isinstance(item, Mapping) else None
        if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= 65535:
            return None, fuente, "servicios_declarados"
        puertos.add(n)
    return frozenset(puertos), fuente, ""


def senales_c15(aportaciones: Mapping[str, Any]) -> tuple[Senales, dict[str, Any]]:
    e = _entrada(aportaciones, "CRIBA-C15")
    ok = e.get("acceso") is True
    evidencia: dict[str, Any] = {"evidencia_aportada": _registrar(e)} if e else {"evidencia_aportada": "ninguna"}
    return Senales(precondiciones={"PRE-ACCESO-INTERFAZ-O-DOC": ok}), evidencia


def senales_c16(aportaciones: Mapping[str, Any]) -> tuple[Senales, dict[str, Any]]:
    """Interpretación a revisar con el director: la matriz tiene una sola precondición (operador con dispositivo e
    instrucciones) y el caso "el restablecimiento no se pudo completar o no es interpretable" debe dar
    sin_evidencia_suficiente. Para obtenerlo, esa precondición se da por cumplida solo si hay instrucciones, el
    restablecimiento se completó y el resultado se anotó (true o false)."""
    e = _entrada(aportaciones, "CRIBA-C16")
    completado = e.get("restablecimiento_completado") is True
    accesibles = e.get("datos_accesibles_tras_restablecer")
    interpretable = isinstance(accesibles, bool)
    ok = e.get("instrucciones_disponibles") is True and completado and interpretable
    incumplimiento = completado and accesibles is True
    evidencia: dict[str, Any] = {"evidencia_aportada": _registrar(e)} if e else {"evidencia_aportada": "ninguna"}
    return Senales(precondiciones={"PRE-OPERADOR-DISPOSITIVO-INSTRUCCIONES": ok}, incumplimiento=incumplimiento), evidencia
