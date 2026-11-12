"""Evaluadores por control: reducen las observaciones (escaneos, catálogos) a `Senales` para el motor.

Un evaluador no decide el estado: solo dice qué se ha observado. La decisión es del motor.
Implementados en esta versión: C01, C10 y C12 (escaneo Nmap y catálogo), C02 (escaneo y lista declarada), C06 (sondeo MQTT)
y C11 (escaneo SSH y catálogo de algoritmos).

Coincidencia con el catálogo: se compara el nombre de servicio que informa Nmap (en minúsculas) y el protocolo
de transporte. Los datos del dispositivo son entradas no fiables y solo se comparan, nunca se interpretan.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .catalogos import Catalogo
from .documental import DOCUMENTALES, declaracion_servicios, senales_c15, senales_c16, senales_documental
from .escaneo import Escaneo, Puerto, precondiciones_tcp, precondiciones_udp
from .matriz import Matriz
from .motor import Resultado, Senales, evaluar
from .mqtt import SondeoMqtt, puertos_mqtt_de
from .ssh import CATEGORIAS, CatalogoSsh, EscaneoSsh


@dataclass(frozen=True)
class Contexto:
    """Todo lo que los evaluadores pueden consultar. Cualquier campo puede faltar."""

    tcp: Escaneo | None = None
    udp: Escaneo | None = None
    catalogos: Mapping[str, Catalogo] = field(default_factory=dict)
    aportaciones: Mapping[str, Any] = field(default_factory=dict)
    ssh: EscaneoSsh | None = None
    algoritmos_ssh: CatalogoSsh | None = None
    mqtt: SondeoMqtt | None = None


@dataclass(frozen=True)
class ResultadoConEvidencia:
    resultado: Resultado
    evidencia: Mapping[str, Any]


def _coincide(p: Puerto, entrada: Mapping[str, Any]) -> bool:
    if not p.abierto or not p.identificado:
        return False
    # El 'servicio' del catálogo es un nombre exacto o un patrón con comodines ("mosquitto*").
    if p.protocolo != entrada["protocolo"] or not fnmatch.fnmatchcase((p.servicio or "").lower(), entrada["servicio"]):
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


def _c06(ctx: Contexto):
    """Broker MQTT con acceso anónimo. Sin MQTT abierto y con el escaneo TCP válido, la regla 0 da cumple.
    Con MQTT: no cumple si algún puerto acepta conexión y suscripción anónimas; cumple si todos rechazan la conexión
    anónima de forma explícita. Conexión aceptada con la suscripción rechazada o sin respuesta: ni lo uno ni lo otro."""
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    puertos = puertos_mqtt_de(ctx.tcp)
    if ctx.tcp is not None and not puertos:
        pre["PRE-MQTT-CONEXION-RESUELTA"] = False  # no aplica; la regla 0 ignora las precondiciones propias
        return Senales(precondiciones=pre, servicio_presente=False), {"puertos_mqtt": []}
    por_puerto = {n: (ctx.mqtt.puerto(n) if ctx.mqtt is not None else None) for n in sorted(puertos)}
    sondeados = [p for p in por_puerto.values() if p is not None]
    todos = bool(puertos) and len(sondeados) == len(por_puerto)
    resuelta = todos and all(p.conexion_resuelta for p in sondeados)
    pre["PRE-MQTT-CONEXION-RESUELTA"] = resuelta
    incumplimiento = any(p.anonimo_aceptado for p in sondeados)
    ev: dict[str, Any] = {"puertos_mqtt": sorted(puertos)}
    for n, p in por_puerto.items():
        if p is None:
            ev[f"{n}/tcp"] = "sin datos del sondeo MQTT"
            continue
        ev[f"{n}/tcp"] = {
            "protocolo": "mqtt sobre TLS" if p.tls else "mqtt",
            "resultado": p.resultado,
            "codigo_de_retorno_connack": p.codigo_connack,
            "suscripcion_probada": p.suscripcion or "no probada",
            "codigo_de_retorno_suback": p.codigo_suback,
        }
    if ctx.mqtt is not None:
        ev["herramienta"] = "sondeo MQTT de CRIBA (conexión anónima y suscripción a '#')"
        ev["fecha"] = ctx.mqtt.fecha
    return Senales(
        precondiciones=pre,
        servicio_presente=True if ctx.tcp is not None else None,
        incumplimiento=incumplimiento,
        evidencia_positiva=resuelta and all(p.rechazo_explicito for p in sondeados),
    ), ev


def _c11(ctx: Contexto):
    """Configuración criptográfica de SSH. Sin SSH abierto y con el escaneo TCP válido, la regla 0 da cumple.
    Con SSH: hace falta el escaneo SSH completo de todos sus puertos; no cumple si admite SSH 1 o ofrece algún
    algoritmo del catálogo de obsoletos."""
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    puertos_ssh = sorted(
        p.numero for p in (ctx.tcp.abiertos if ctx.tcp is not None else ())
        if p.protocolo == "tcp" and p.identificado and (p.servicio or "").lower() == "ssh"
    )
    if ctx.tcp is not None and not puertos_ssh:
        pre["PRE-SSH-ENUMERACION-COMPLETA"] = False  # no aplica; la regla 0 ignora las precondiciones propias
        return Senales(precondiciones=pre, servicio_presente=False), {"puertos_ssh": []}
    ssh, cat = ctx.ssh, ctx.algoritmos_ssh
    por_puerto = {n: (ssh.puerto(n) if ssh is not None else None) for n in puertos_ssh}
    completa = (
        ssh is not None and ssh.host_arriba and ssh.terminado and cat is not None and bool(puertos_ssh)
        and all(p is not None and p.enumeracion_completa for p in por_puerto.values())
    )
    pre["PRE-SSH-ENUMERACION-COMPLETA"] = completa
    obsoletos: dict[int, list[str]] = {}
    v1: list[int] = []
    for n, p in por_puerto.items():
        if p is None:
            continue
        if p.sshv1:
            v1.append(n)
        if cat is not None:
            obsoletos[n] = [f"{c}:{a}" for c in CATEGORIAS for a in p.algoritmos.get(c, ()) if cat.es_obsoleto(c, a)]
    incumplimiento = bool(v1) or any(obsoletos.values())
    ev: dict[str, Any] = {"puertos_ssh": puertos_ssh}
    for n, p in por_puerto.items():
        if p is None:
            ev[f"{n}/tcp"] = "sin datos del escaneo SSH"
            continue
        ev[f"{n}/tcp"] = {
            "version_protocolo_ssh": "1 (admite SSH 1)" if p.sshv1 else "2 (sshv1 no informa que admita SSH 1)",
            "algoritmos_ofrecidos": {c: list(p.algoritmos.get(c, ())) for c in CATEGORIAS},
            "algoritmos_obsoletos": obsoletos.get(n, []),
        }
    if ssh is not None:
        ev["herramienta_y_version"] = f"nmap {ssh.version_nmap}"
        ev["fecha"] = ssh.fecha
    ev["catalogo_algoritmos_ssh"] = f"{cat.nombre}@{cat.version} ({cat.estado})" if cat else "no disponible"
    return Senales(
        precondiciones=pre,
        servicio_presente=True if ctx.tcp is not None else None,
        incumplimiento=incumplimiento,
        evidencia_positiva=completa and not incumplimiento,
    ), ev


EVALUADORES: dict[str, Callable[[Contexto], tuple[Senales, dict[str, Any]]]] = {
    "CRIBA-C01": _c01,
    "CRIBA-C02": _c02,
    "CRIBA-C06": _c06,
    "CRIBA-C10": _c10,
    "CRIBA-C11": _c11,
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
