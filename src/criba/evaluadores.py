"""Evaluadores por control: reducen las observaciones (escaneos, catálogos) a `Senales` para el motor.

Un evaluador no decide el estado: solo dice qué se ha observado. La decisión es del motor.
Implementados en esta versión: C01, C10 y C12 (escaneo Nmap y catálogo) y C02 (escaneo y lista declarada).

Coincidencia con el catálogo: se compara el nombre de servicio que informa Nmap (en minúsculas) y el protocolo
de transporte. Los datos del dispositivo son entradas no fiables y solo se comparan, nunca se interpretan.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .catalogos import Catalogo
from .documental import DOCUMENTALES, declaracion_servicios, senales_c15, senales_c16, senales_documental
from .escaneo import Escaneo, Puerto, precondiciones_tcp, precondiciones_udp
from .matriz import Matriz
from .motor import Resultado, Senales, evaluar


@dataclass(frozen=True)
class Contexto:
    """Todo lo que los evaluadores pueden consultar. Cualquier campo puede faltar."""

    tcp: Escaneo | None = None
    udp: Escaneo | None = None
    catalogos: Mapping[str, Catalogo] = field(default_factory=dict)
    aportaciones: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ResultadoConEvidencia:
    resultado: Resultado
    evidencia: Mapping[str, Any]


def _coincide(p: Puerto, entrada: Mapping[str, Any]) -> bool:
    if not p.abierto or not p.identificado:
        return False
    if p.protocolo != entrada["protocolo"] or (p.servicio or "").lower() != entrada["servicio"]:
        return False
    if entrada.get("solo_sin_tls") and (p.tunel or "").lower() == "ssl":
        return False
    texto = f"{p.producto or ''} {p.version or ''}".lower()
    if any(x.lower() in texto for x in entrada.get("excluir_si_producto_contiene", [])):
        return False
    return True


def _abiertos(ctx: Contexto) -> list[Puerto]:
    return [p for e in (ctx.tcp, ctx.udp) if e is not None for p in e.abiertos]


def _coincidencias(ctx: Contexto, cat: Catalogo) -> list[Puerto]:
    return [p for p in _abiertos(ctx) if any(_coincide(p, e) for e in cat.entradas)]


def _evidencia_escaneo(ctx: Contexto, cat: Catalogo | None, clave_catalogo: str | None, coinc: list[Puerto]) -> dict[str, Any]:
    ev: dict[str, Any] = {}
    for nombre, e in (("tcp", ctx.tcp), ("udp", ctx.udp)):
        if e is not None:
            ev[nombre] = {
                "puertos_analizados": len(e.pedidos),
                "rango_completo": e.rango_completo,
                "puertos_no_concluyentes": e.no_concluyentes,
                "terminado": e.terminado,
                "servicios_abiertos": [f"{p.numero}/{p.protocolo}:{p.servicio or '?'}" for p in e.abiertos],
                "version_motor_escaneo": e.version_nmap,
                "fecha": e.fecha,
            }
    if cat is not None and clave_catalogo:
        ev[clave_catalogo] = f"{cat.nombre}@{cat.version} ({cat.estado})"
    ev["coincidencias"] = [f"{p.numero}/{p.protocolo}:{p.servicio}" for p in coinc]
    return ev


def _evaluar_con_catalogo(
    ctx: Contexto,
    *,
    nombre_catalogo: str,
    id_precondicion_catalogo: str | None,
    clave_version: str | None,
    usa_udp: bool,
) -> tuple[Senales, dict[str, Any]]:
    cat = ctx.catalogos.get(nombre_catalogo)
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    if usa_udp:
        pre.update(precondiciones_udp(ctx.udp, cat.puertos_udp if cat else frozenset()))
    if id_precondicion_catalogo:
        pre[id_precondicion_catalogo] = cat is not None
    if cat is None:
        # Sin catálogo no se puede afirmar que el servicio esté ausente (la regla 0 ignora las precondiciones propias).
        return Senales(precondiciones=pre, servicio_presente=None), {"catalogo": f"{nombre_catalogo}: no disponible"}
    coinc = _coincidencias(ctx, cat)
    senales = Senales(
        precondiciones=pre,
        servicio_presente=bool(coinc),
        incumplimiento=bool(coinc),
        evidencia_positiva=not coinc,
    )
    return senales, _evidencia_escaneo(ctx, cat, clave_version, coinc)


def _c01(ctx: Contexto):
    return _evaluar_con_catalogo(
        ctx, nombre_catalogo="servicios_heredados", id_precondicion_catalogo=None,
        clave_version="version_catalogo_servicios_heredados", usa_udp=False,
    )


def _c10(ctx: Contexto):
    return _evaluar_con_catalogo(
        ctx, nombre_catalogo="protocolos_sin_cifrar", id_precondicion_catalogo="PRE-CATALOGO-PROTOCOLOS",
        clave_version="version_catalogo_protocolos", usa_udp=True,
    )


def _c12(ctx: Contexto):
    return _evaluar_con_catalogo(
        ctx, nombre_catalogo="depuracion", id_precondicion_catalogo="PRE-CATALOGO-DEPURACION",
        clave_version="version_catalogo_depuracion", usa_udp=False,
    )


def _c02(ctx: Contexto):
    """Servicios abiertos frente a la lista declarada por el fabricante. Solo TCP (CHK-ESCANEO-TCP en la matriz).
    Se compara por número de puerto: el nombre de servicio lo informa el dispositivo y no es fiable."""
    declarados, fuente, problema = declaracion_servicios(ctx.aportaciones)
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    pre["PRE-LISTA-DECLARADA"] = declarados is not None
    abiertos = ctx.tcp.abiertos if ctx.tcp is not None else ()
    sobran = [p for p in abiertos if declarados is not None and p.numero not in declarados]
    senales = Senales(
        precondiciones=pre,
        incumplimiento=bool(sobran),
        evidencia_positiva=ctx.tcp is not None and declarados is not None and not sobran,
        entradas={"lista_servicios_declarados": sorted(declarados) if declarados is not None else None},
    )
    ev = _evidencia_escaneo(ctx, None, None, sobran)
    ev.pop("udp", None)
    ev["no_declarados"] = ev.pop("coincidencias")
    if declarados is not None:
        ev["lista_declarada"] = sorted(declarados)
        ev["fuente_lista"] = fuente
    elif problema:
        ev["lista_declarada"] = f"no utilizable: {problema} mal formado"
    return senales, ev


EVALUADORES: dict[str, Callable[[Contexto], tuple[Senales, dict[str, Any]]]] = {
    "CRIBA-C01": _c01,
    "CRIBA-C02": _c02,
    "CRIBA-C10": _c10,
    "CRIBA-C12": _c12,
}


def _doc(control_id: str):
    return lambda ctx: senales_documental(control_id, ctx.aportaciones)


for _cid in DOCUMENTALES:
    EVALUADORES[_cid] = _doc(_cid)
EVALUADORES["CRIBA-C15"] = lambda ctx: senales_c15(ctx.aportaciones)
EVALUADORES["CRIBA-C16"] = lambda ctx: senales_c16(ctx.aportaciones)


def evaluar_control(matriz: Matriz, control_id: str, ctx: Contexto) -> ResultadoConEvidencia:
    if control_id not in matriz.controles:
        raise KeyError(f"Control desconocido: {control_id}")
    if control_id not in EVALUADORES:
        raise NotImplementedError(f"{control_id}: evaluador todavía no implementado")
    senales, evidencia = EVALUADORES[control_id](ctx)
    return ResultadoConEvidencia(evaluar(matriz, control_id, senales), evidencia)
