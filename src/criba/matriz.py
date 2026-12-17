"""Carga y validación de la matriz de controles (esquema 0.3).

La validación recoge todos los errores en una sola pasada y se ejecuta antes de tocar la red.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .estados import ESTADOS_VALIDOS

ESQUEMA_SOPORTADO = "0.3"

TIPOS_VERIFICACION = frozenset(
    {
        "automatica",
        "automatica_parcial",
        "observacion_pasiva",
        "comprobacion_externa",
        "manual",
        "documental",
    }
)
TIPOS_AUTOMATICOS = frozenset({"automatica", "automatica_parcial"})
INTERFACES = frozenset({"ip", "ninguna"})
NIVELES_PRIORIDAD = frozenset({"alta", "media", "baja"})
CASOS_VALIDACION = ("conforme", "no_conforme", "inconcluso")
CAMPOS_OBLIGATORIOS = (
    "id",
    "titulo",
    "requisitos_cra",
    "etsi",
    "isvs",
    "interfaz",
    "tipo_verificacion",
    "puede_demostrar_cumplimiento",
    "prioridad_brecha",
    "comprobacion",
    "precondiciones",
    "evidencia_registrada",
    "resultados",
    "no_demuestra",
    "casos_validacion",
)

_RE_CONTROL = re.compile(r"^CRIBA-C\d{2}$")
_RE_PRE = re.compile(r"^PRE-[A-Z0-9]+(-[A-Z0-9]+)*$")
_RE_CHK = re.compile(r"^CHK-[A-Z0-9]+(-[A-Z0-9]+)*$")


class MatrizInvalida(Exception):
    """La matriz no cumple el esquema. `errores` lista todos los problemas encontrados."""

    def __init__(self, errores: list[str]):
        self.errores = list(errores)
        super().__init__(f"Matriz no válida ({len(self.errores)} errores): " + "; ".join(self.errores[:5]))


@dataclass(frozen=True)
class ReglaEntrada:
    entrada: str
    resultado: str


@dataclass(frozen=True)
class Control:
    id: str
    titulo: str
    tipo_verificacion: str
    interfaz: str
    puede_demostrar_cumplimiento: bool
    grupos_comunes: tuple[str, ...]
    precondiciones: tuple[str, ...]
    comprobacion: tuple[str, ...]
    evidencia_registrada: tuple[str, ...]
    resultados: frozenset[str]
    si_servicio_ausente: str | None
    si_entrada_ausente: ReglaEntrada | None
    si_entrada_declarada: ReglaEntrada | None
    prioridad: str = ""
    requisitos_cra: tuple[str, ...] = ()
    etsi: tuple[str, ...] = ()
    isvs: tuple[str, ...] = ()
    no_demuestra: str = ""

    @property
    def es_automatico(self) -> bool:
        return self.tipo_verificacion in TIPOS_AUTOMATICOS


@dataclass(frozen=True)
class NoVerificable:
    """Aspecto del anexo I que CRIBA no puede comprobar con su alcance (red IP, sin firmware, no intrusivo).

    No es un control: no recibe estado. El informe lo lista aparte, con su motivo.
    """
    ref: str
    aspecto: str
    motivo: str


@dataclass(frozen=True)
class Matriz:
    version: str
    controles: dict[str, Control]
    comunes: dict[str, tuple[str, ...]]
    comprobaciones: frozenset[str]
    no_verificables: tuple[NoVerificable, ...] = ()

    def ids_comunes_de(self, control: Control) -> tuple[str, ...]:
        return tuple(i for g in control.grupos_comunes for i in self.comunes[g])

    def ids_precondiciones_de(self, control: Control) -> tuple[str, ...]:
        return self.ids_comunes_de(control) + control.precondiciones

    @property
    def todas_las_precondiciones(self) -> frozenset[str]:
        ids = {i for ids in self.comunes.values() for i in ids}
        for c in self.controles.values():
            ids.update(c.precondiciones)
        return frozenset(ids)


def _validar_precondiciones(items: Any, ctx: str, errores: list[str]) -> list[str]:
    ids: list[str] = []
    if not isinstance(items, list):
        errores.append(f"{ctx}: debe ser una lista")
        return ids
    for i, p in enumerate(items):
        if not isinstance(p, dict):
            errores.append(f"{ctx}[{i}]: debe ser un objeto con id y descripcion (el texto libre es el formato v0.2)")
            continue
        pid = p.get("id")
        if not isinstance(pid, str) or not _RE_PRE.match(pid):
            errores.append(f"{ctx}[{i}]: id de precondición ausente o con formato incorrecto ({pid!r})")
            continue
        if not p.get("descripcion"):
            errores.append(f"{ctx}[{i}] ({pid}): falta descripcion")
        ids.append(pid)
    return ids


def _validar_regla_entrada(regla: Any, campo: str, ctx: str, resultados: set[str], errores: list[str]) -> None:
    if not isinstance(regla, dict) or set(regla) != {"entrada", "resultado"}:
        errores.append(f"{ctx}: {campo} debe ser {{entrada, resultado}}")
        return
    if not isinstance(regla["entrada"], str) or not regla["entrada"]:
        errores.append(f"{ctx}: {campo}.entrada debe ser un texto no vacío")
    if regla["resultado"] not in ESTADOS_VALIDOS:
        errores.append(f"{ctx}: {campo}.resultado {regla['resultado']!r} no es un estado válido")
    elif regla["resultado"] not in resultados:
        errores.append(f"{ctx}: {campo}.resultado {regla['resultado']!r} no figura en 'resultados' del control")


def validar(raw: Any) -> list[str]:
    """Devuelve la lista de errores de la matriz (vacía si es válida)."""
    errores: list[str] = []
    if not isinstance(raw, dict):
        return ["La matriz no es un mapa YAML"]

    version = str(raw.get("esquema_version", ""))
    if not version.startswith(ESQUEMA_SOPORTADO):
        errores.append(f"esquema_version {version!r} no soportada (se espera {ESQUEMA_SOPORTADO}.x)")

    # Catálogo de comprobaciones
    chk_ids: set[str] = set()
    comps = raw.get("comprobaciones")
    if not isinstance(comps, dict) or not comps:
        errores.append("falta el bloque 'comprobaciones'")
    else:
        for k, v in comps.items():
            if not _RE_CHK.match(str(k)):
                errores.append(f"comprobaciones: id {k!r} con formato incorrecto")
            if not isinstance(v, dict) or not all(f in v for f in ("descripcion", "modulo", "entrada")):
                errores.append(f"comprobaciones.{k}: requiere descripcion, modulo y entrada")
            chk_ids.add(str(k))

    # Precondiciones comunes
    grupos: dict[str, list[str]] = {}
    todos_pre: list[str] = []
    comunes = raw.get("precondiciones_comunes")
    if not isinstance(comunes, dict) or not comunes:
        errores.append("falta el bloque 'precondiciones_comunes'")
    else:
        for g, items in comunes.items():
            if not _RE_PRE.match(str(g)):
                errores.append(f"precondiciones_comunes: grupo {g!r} con formato incorrecto")
            ids = _validar_precondiciones(items, f"precondiciones_comunes.{g}", errores)
            grupos[str(g)] = ids
            todos_pre.extend(ids)

    # Controles
    controles = raw.get("controles")
    ids_control: set[str] = set()
    if not isinstance(controles, list) or not controles:
        errores.append("falta la lista 'controles'")
        controles = []
    for n, c in enumerate(controles):
        if not isinstance(c, dict):
            errores.append(f"controles[{n}]: debe ser un mapa")
            continue
        cid = str(c.get("id", f"controles[{n}]"))
        if not _RE_CONTROL.match(cid):
            errores.append(f"{cid}: id de control con formato incorrecto")
        if cid in ids_control:
            errores.append(f"{cid}: id de control duplicado")
        ids_control.add(cid)
        for campo in CAMPOS_OBLIGATORIOS:
            if campo not in c:
                errores.append(f"{cid}: falta el campo '{campo}'")

        if c.get("tipo_verificacion") not in TIPOS_VERIFICACION:
            errores.append(f"{cid}: tipo_verificacion {c.get('tipo_verificacion')!r} no válido")
        if c.get("interfaz") not in INTERFACES:
            errores.append(f"{cid}: interfaz {c.get('interfaz')!r} no válida")
        if not isinstance(c.get("puede_demostrar_cumplimiento"), bool):
            errores.append(f"{cid}: puede_demostrar_cumplimiento debe ser verdadero o falso")

        pb = c.get("prioridad_brecha")
        if not isinstance(pb, dict) or set(pb) != {"nivel", "criterio"} or pb.get("nivel") not in NIVELES_PRIORIDAD:
            errores.append(f"{cid}: prioridad_brecha debe ser {{nivel: alta|media|baja, criterio}}")

        comp = c.get("comprobacion")
        if not isinstance(comp, list) or not comp:
            errores.append(f"{cid}: comprobacion debe ser una lista no vacía")
        else:
            for k in comp:
                if k not in chk_ids:
                    errores.append(f"{cid}: comprobación {k!r} no está en el catálogo")

        for g in c.get("precondiciones_comunes", []) or []:
            if g not in grupos:
                errores.append(f"{cid}: grupo de precondiciones comunes {g!r} no definido")
        todos_pre.extend(_validar_precondiciones(c.get("precondiciones"), f"{cid}.precondiciones", errores))

        res = c.get("resultados")
        res_claves: set[str] = set()
        if not isinstance(res, dict) or not res:
            errores.append(f"{cid}: resultados debe ser un mapa no vacío")
        else:
            for k in res:
                if k not in ESTADOS_VALIDOS:
                    errores.append(f"{cid}: resultados.{k} no es un estado válido")
            res_claves = set(res)

        if "si_servicio_ausente" in c and c["si_servicio_ausente"] not in ESTADOS_VALIDOS:
            errores.append(f"{cid}: si_servicio_ausente {c['si_servicio_ausente']!r} no es un estado válido")
        for campo in ("si_entrada_ausente", "si_entrada_declarada"):
            if campo in c:
                _validar_regla_entrada(c[campo], campo, cid, res_claves, errores)

        casos = c.get("casos_validacion")
        if not isinstance(casos, dict) or any(not casos.get(k) for k in CASOS_VALIDACION):
            errores.append(f"{cid}: casos_validacion requiere {', '.join(CASOS_VALIDACION)}")

    # Aspectos no verificables (opcional): lista de {ref, aspecto, motivo}, todos textos no vacíos
    nv = raw.get("requisitos_no_verificables")
    if nv is not None:
        if not isinstance(nv, list):
            errores.append("requisitos_no_verificables debe ser una lista")
        else:
            for n, item in enumerate(nv):
                if not isinstance(item, dict) or any(
                    not isinstance(item.get(k), str) or not item.get(k, "").strip() for k in ("ref", "aspecto", "motivo")
                ):
                    errores.append(f"requisitos_no_verificables[{n}]: requiere ref, aspecto y motivo")

    # Ids de precondición únicos en toda la matriz
    vistos: set[str] = set()
    for pid in todos_pre:
        if pid in vistos:
            errores.append(f"id de precondición duplicado: {pid}")
        vistos.add(pid)

    return errores


def construir(raw: dict[str, Any]) -> Matriz:
    """Construye la Matriz a partir de un mapa ya validado."""
    comunes = {g: tuple(p["id"] for p in items) for g, items in raw["precondiciones_comunes"].items()}
    controles: dict[str, Control] = {}
    for c in raw["controles"]:

        def regla(campo: str) -> ReglaEntrada | None:
            r = c.get(campo)
            return ReglaEntrada(r["entrada"], r["resultado"]) if r else None

        controles[c["id"]] = Control(
            id=c["id"],
            titulo=c["titulo"],
            tipo_verificacion=c["tipo_verificacion"],
            interfaz=c["interfaz"],
            puede_demostrar_cumplimiento=c["puede_demostrar_cumplimiento"],
            grupos_comunes=tuple(c.get("precondiciones_comunes", []) or []),
            precondiciones=tuple(p["id"] for p in c["precondiciones"]),
            comprobacion=tuple(c["comprobacion"]),
            evidencia_registrada=tuple(c["evidencia_registrada"]),
            resultados=frozenset(c["resultados"]),
            si_servicio_ausente=c.get("si_servicio_ausente"),
            si_entrada_ausente=regla("si_entrada_ausente"),
            si_entrada_declarada=regla("si_entrada_declarada"),
            prioridad=str((c.get("prioridad_brecha") or {}).get("nivel", "")),
            requisitos_cra=tuple(str(x) for x in (c.get("requisitos_cra") or [])),
            etsi=tuple(str(x) for x in (c.get("etsi") or [])),
            isvs=tuple(str(x) for x in (c.get("isvs") or [])),
            no_demuestra=str(c.get("no_demuestra") or "").strip(),
        )
    return Matriz(
        version=str(raw["esquema_version"]),
        controles=controles,
        comunes=comunes,
        comprobaciones=frozenset(raw["comprobaciones"]),
        no_verificables=tuple(
            NoVerificable(str(n["ref"]).strip(), str(n["aspecto"]).strip(), str(n["motivo"]).strip())
            for n in (raw.get("requisitos_no_verificables") or [])
        ),
    )


def cargar_matriz(ruta: str | Path) -> Matriz:
    """Lee y valida un fichero de matriz. Lanza MatrizInvalida si no cumple el esquema."""
    with open(ruta, encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    errores = validar(raw)
    if errores:
        raise MatrizInvalida(errores)
    return construir(raw)
