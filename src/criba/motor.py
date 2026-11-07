"""Motor de evaluación: aplica la regla de decisión común de la matriz a un control.

Es una función pura: la misma entrada produce siempre la misma salida y no toca la red.
Las comprobaciones (escaneo, TLS, MQTT...) devuelven observaciones; un evaluador por control
las reduce a `Senales`. Este módulo solo decide el estado a partir de las señales.

Regla común (ver cabecera de la matriz):
  E  Si el control declara una regla de entrada y se cumple, el resultado es el que declara.
  0  Servicio ausente con las precondiciones comunes superadas: si_servicio_ausente.
  1  Evidencia de incumplimiento: no_cumple, aunque alguna precondición falle.
  2  Alguna precondición de validez falla: sin_evidencia_suficiente.
  3  Evidencia positiva y el control puede demostrar cumplimiento: cumple.
  4  Resto: requiere_evidencia_documental (controles no automáticos que no pueden demostrar
     cumplimiento y declaran ese estado) o sin_evidencia_suficiente.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from .estados import Estado
from .matriz import Control, Matriz


@dataclass(frozen=True)
class Senales:
    """Lo que el control ha observado, ya reducido a valores que el motor entiende.

    precondiciones: id de precondición -> cumplida. Una precondición que falta se trata como no cumplida.
    servicio_presente: True/False si el servicio objeto del control existe; None si no aplica o se desconoce.
    incumplimiento: hay evidencia de incumplimiento.
    evidencia_positiva: se dan las condiciones de evidencia positiva que define el control.
    entradas: entradas del operador o del fabricante (None o ausente = no aportada).
    """

    precondiciones: Mapping[str, bool] = field(default_factory=dict)
    servicio_presente: bool | None = None
    incumplimiento: bool = False
    evidencia_positiva: bool = False
    entradas: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Resultado:
    control_id: str
    estado: Estado
    regla: str
    motivo: str
    precondiciones_fallidas: tuple[str, ...] = ()


def evaluar(matriz: Matriz, control_id: str, senales: Senales) -> Resultado:
    control = matriz.controles[control_id]

    desconocidas = set(senales.precondiciones) - matriz.todas_las_precondiciones
    if desconocidas:
        raise ValueError(f"Precondiciones desconocidas en las señales: {sorted(desconocidas)}")

    requeridas = matriz.ids_precondiciones_de(control)
    fallidas = tuple(i for i in requeridas if not senales.precondiciones.get(i, False))
    comunes = matriz.ids_comunes_de(control)
    comunes_ok = bool(comunes) and all(senales.precondiciones.get(i, False) for i in comunes)

    def res(estado: Estado | str, regla: str, motivo: str) -> Resultado:
        return Resultado(control.id, Estado(estado), regla, motivo, fallidas)

    # E: reglas de entrada del operador o del fabricante
    r = control.si_entrada_ausente
    if r and senales.entradas.get(r.entrada) is None:
        return res(r.resultado, "E", f"No se aporta la entrada '{r.entrada}'")
    r = control.si_entrada_declarada
    if r and senales.entradas.get(r.entrada):
        return res(r.resultado, "E", f"Se declara la entrada '{r.entrada}'")

    # 0: servicio ausente con escaneo válido
    if senales.servicio_presente is False and comunes_ok:
        if control.si_servicio_ausente is not None:
            return res(control.si_servicio_ausente, "0", "Servicio ausente con el escaneo válido")
        if control.puede_demostrar_cumplimiento:
            return res(Estado.CUMPLE, "0", "Servicio ausente con el escaneo válido (valor por defecto)")
        return res(Estado.SIN_EVIDENCIA_SUFICIENTE, "0", "Servicio ausente, pero el control no puede demostrar cumplimiento")

    # 1: evidencia de incumplimiento
    if senales.incumplimiento:
        return res(Estado.NO_CUMPLE, "1", "Hay evidencia de incumplimiento")

    # 2: precondiciones de validez
    if fallidas:
        return res(Estado.SIN_EVIDENCIA_SUFICIENTE, "2", "Falla alguna precondición de validez")

    # 3: evidencia positiva
    if senales.evidencia_positiva and control.puede_demostrar_cumplimiento:
        return res(Estado.CUMPLE, "3", "Evidencia positiva con la prueba válida")

    # 4: resto de casos
    if _termina_en_documental(control):
        return res(Estado.REQUIERE_EVIDENCIA_DOCUMENTAL, "4", "Resultado habitual del control: evidencia aportada, no cumplimiento")
    if senales.evidencia_positiva:
        return res(Estado.SIN_EVIDENCIA_SUFICIENTE, "4", "El control no puede demostrar cumplimiento desde la red")
    return res(Estado.SIN_EVIDENCIA_SUFICIENTE, "4", "Sin evidencia de incumplimiento ni evidencia positiva")


def _termina_en_documental(control: Control) -> bool:
    return (
        not control.puede_demostrar_cumplimiento
        and not control.es_automatico
        and Estado.REQUIERE_EVIDENCIA_DOCUMENTAL.value in control.resultados
    )
