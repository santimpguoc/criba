"""Evaluadores por control: reducen las observaciones (escaneos, catálogos) a `Senales` para el motor.

Un evaluador no decide el estado: solo dice qué se ha observado. La decisión es del motor.
Implementados en esta versión: C01, C10 y C12 (escaneo Nmap y catálogo), C02 (escaneo y lista declarada), C04 (escaneo TLS, catálogo y acceso en
claro según el sondeo de rutas), C05 (sondeo de rutas de administración), C03 (prueba de credenciales por defecto), C08 (security.txt del fabricante), C06 (sondeo MQTT), C07 (copia local de la NVD), C09 (banners y catálogo de patrones), C11 (escaneo SSH y catálogo de algoritmos) y C13/C18 (lectura de una captura de tráfico aportada por el operador: canal de actualización e inventario de destinos).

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
from .banners import CatalogoPatrones, EscaneoBanners
from .mqtt import SondeoMqtt, puertos_mqtt_de
from .rutas import CatalogoRutas, SondeoHttp, puertos_web_de
from .ssh import CATEGORIAS, CatalogoSsh, EscaneoSsh
from .tls import CatalogoTls, EscaneoTls
from .vulners import EscaneoVulners
from .credenciales import CatalogoCredenciales, EscaneoCredenciales, servicios_credenciales_de
from .seguridad_txt import ResultadoSecurityTxt
from .captura import Captura, Flujo, EN_CLARO, INDETERMINADO
from .vulnerabilidades import DIAS_MAX_BASE, ConsultaVulns, cpe_con_version, servicios_de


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
    http: SondeoHttp | None = None
    rutas_admin: CatalogoRutas | None = None
    tls: EscaneoTls | None = None
    catalogo_tls: CatalogoTls | None = None
    banners: EscaneoBanners | None = None
    patrones: CatalogoPatrones | None = None
    vulns: ConsultaVulns | None = None
    vulners: EscaneoVulners | None = None
    credenciales: EscaneoCredenciales | None = None
    catalogo_credenciales: CatalogoCredenciales | None = None
    dominio_fabricante: str = ""
    security_txt: ResultadoSecurityTxt | None = None
    captura: Captura | None = None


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


def _c04(ctx: Contexto):
    """Cifrado y versiones de TLS en la interfaz web. Sin interfaz web y con el escaneo TCP válido, la regla 0 da cumple.
    No cumple si un puerto web con TLS acepta una versión obsoleta o un cifrado débil del catálogo, o si un puerto web
    sin TLS responde en claro (cualquier respuesta HTTP que no sea una redirección a HTTPS del propio dispositivo).
    Cumple solo si hay algún puerto con TLS, todos aceptan únicamente versiones vigentes y no hay acceso en claro."""
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    puertos = puertos_web_de(ctx.tcp)
    if ctx.tcp is not None and not puertos:
        pre["PRE-TLS-NEGOCIADO"] = pre["PRE-TLS-ENUMERACION-COMPLETA"] = False  # no aplican (regla 0)
        return Senales(precondiciones=pre, servicio_presente=False), {"puertos_web": []}
    cat, esc = ctx.catalogo_tls, ctx.tls
    con_tls = sorted(n for n, tls in puertos.items() if tls)
    en_claro = sorted(n for n, tls in puertos.items() if not tls)
    ev: dict[str, Any] = {"puertos_web_con_tls": con_tls, "puertos_web_sin_tls": en_claro}
    escaneo_ok = esc is not None and esc.host_arriba and esc.terminado
    completa = cat is not None and (escaneo_ok or not con_tls)
    negociado = False
    incumplimiento = False
    positiva = bool(con_tls)
    for n in con_tls:
        pt = esc.puerto(n) if esc is not None else None
        if pt is None or not pt.negociado:
            ev[f"{n}/tcp"] = "sin negociación TLS en el escaneo"
            completa = positiva = False
            continue
        negociado = True
        aceptadas = sorted(v for v, cifrados in pt.versiones.items() if cifrados)
        obsoletas = [v for v in aceptadas if cat is not None and v in cat.versiones_obsoletas]
        debiles = sorted({c for v in aceptadas for c in pt.versiones[v] if cat is not None and cat.cifrado_debil(c)})
        if obsoletas or debiles:
            incumplimiento = True
        if cat is None or not all(v in cat.versiones_vigentes for v in aceptadas):
            positiva = False  # versión obsoleta o que el catálogo no conoce
        ev[f"{n}/tcp"] = {
            "versiones_tls_aceptadas": aceptadas,
            "conjuntos_de_cifrado": {v: list(pt.versiones[v]) for v in aceptadas},
            "versiones_obsoletas": obsoletas,
            "cifrados_debiles": debiles,
        }
    for n in en_claro:
        pw = ctx.http.puerto(n) if ctx.http is not None else None
        respuestas = [r for r in ((pw.control,) + pw.rutas if pw is not None else ()) if r.resultado == "respuesta"]
        if not respuestas:
            ev[f"{n}/tcp"] = {"acceso_en_claro": "sin determinar (sin respuestas del sondeo de rutas)"}
            completa = False
            continue
        claro = any(r.redireccion != "https" for r in respuestas)
        incumplimiento = incumplimiento or claro
        ev[f"{n}/tcp"] = {"acceso_en_claro": claro}
    pre["PRE-TLS-NEGOCIADO"] = negociado
    pre["PRE-TLS-ENUMERACION-COMPLETA"] = completa
    if esc is not None:
        ev["herramienta_y_version"] = f"nmap {esc.version_nmap} (ssl-enum-ciphers)"
        ev["fecha"] = esc.fecha
    ev["catalogo_tls"] = f"{cat.nombre}@{cat.version} ({cat.estado})" if cat else "no disponible"
    return Senales(
        precondiciones=pre,
        servicio_presente=True if ctx.tcp is not None else None,
        incumplimiento=incumplimiento,
        evidencia_positiva=completa and negociado and positiva and not incumplimiento,
    ), ev


def _c05(ctx: Contexto):
    """Interfaz de administración sin autenticación. Sin interfaz web y con el escaneo TCP válido, la regla 0 da cumple.
    Con interfaz web: no cumple si alguna ruta de administración responde con contenido sin autenticar. Cumple solo si
    se han probado todas las rutas del catálogo en todos los puertos web, todas las respuestas son interpretables y
    en cada puerto alguna ruta exige autenticación (o todo el puerto redirige a HTTPS). Si ninguna ruta existe, la
    lista no cubre la interfaz y no hay evidencia suficiente."""
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    puertos = puertos_web_de(ctx.tcp)
    if ctx.tcp is not None and not puertos:
        pre["PRE-RUTAS-PROBADAS"] = False  # no aplica; la regla 0 ignora las precondiciones propias
        return Senales(precondiciones=pre, servicio_presente=False), {"puertos_web": []}
    cat, sondeo = ctx.rutas_admin, ctx.http
    por_puerto = {n: (sondeo.puerto(n) if sondeo is not None else None) for n in sorted(puertos)}
    ev: dict[str, Any] = {"puertos_web": sorted(puertos)}
    probadas = cat is not None and bool(puertos)
    incumplimiento = False
    positiva = True
    for n, pw in por_puerto.items():
        if pw is None:
            ev[f"{n}/tcp"] = "sin datos del sondeo de rutas"
            probadas = positiva = False
            continue
        clases = {r.ruta: pw.clase_de(r) for r in pw.rutas}
        if cat is not None:
            del_catalogo = [clases.get(r, "sin_respuesta") for r in cat.rutas]
            if any(c == "sin_respuesta" for c in del_catalogo):
                probadas = False
            accesibles = sorted(r for r, c in clases.items() if c == "accesible" and r not in cat.portadas)
            incumplimiento = incumplimiento or bool(accesibles)
            publicas = sorted(r for r, c in clases.items() if c == "accesible" and r in cat.portadas)
            if "no_interpretable" in del_catalogo:
                positiva = False
            utiles = [c for r, c in zip(cat.rutas, del_catalogo) if not (c == "accesible" and r in cat.portadas)]
            if "protegida" not in utiles and not (utiles and all(c == "redirige_https" for c in utiles)):
                positiva = False  # ninguna ruta pide autenticación: la lista no cubre la interfaz
        else:
            accesibles, publicas = [], []
        ev[f"{n}/tcp"] = {
            "protocolo": "https" if pw.tls else "http",
            "rutas_probadas": [r.ruta for r in pw.rutas],
            "codigos_de_respuesta": {r.ruta: r.codigo for r in pw.rutas},
            "clasificacion": clases,
            "rutas_accesibles_sin_autenticar": accesibles,
            "portada_con_contenido_publico": publicas,
            "responde_200_a_cualquier_ruta": pw.responde_200_a_todo,
        }
    pre["PRE-RUTAS-PROBADAS"] = probadas
    if sondeo is not None:
        ev["version_lista_rutas"] = sondeo.catalogo
        ev["fecha"] = sondeo.fecha
        ev["condiciones_red"] = "peticiones GET sin credenciales desde la red local, sin seguir redirecciones"
    ev["catalogo_rutas"] = f"{cat.nombre}@{cat.version} ({cat.estado})" if cat else "no disponible"
    return Senales(
        precondiciones=pre,
        servicio_presente=True if ctx.tcp is not None else None,
        incumplimiento=incumplimiento,
        evidencia_positiva=probadas and positiva and not incumplimiento,
    ), ev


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


def _c08(ctx: Contexto):
    """Contacto de divulgación de vulnerabilidades (security.txt). Nunca demuestra cumplimiento: la política de
    divulgación es documental. La ausencia de security.txt NO es incumplimiento (puede estar publicada en otra parte).
    Con el dominio conocido y accesible, el resultado habitual es requiere_evidencia_documental; un security.txt con
    contacto se registra como evidencia parcial. Sin dominio o sin acceso, sin_evidencia_suficiente."""
    r = ctx.security_txt
    conocido = bool(ctx.dominio_fabricante) or r is not None
    responde = r is not None and r.resultado not in ("sin_respuesta", "error_conexion", "error_tls", "dominio_invalido")
    pre = {"PRE-DOMINIO-CONOCIDO": conocido, "PRE-DOMINIO-RESPONDE": responde}
    ev: dict[str, Any] = {"dominio": (r.dominio if r is not None else ctx.dominio_fabricante) or "no aportado"}
    if r is None:
        ev["security_txt"] = ("no comprobado (aporta el dominio del fabricante y ejecuta analyze, "
                              "o adjunta la política de divulgación como evidencia documental)")
    else:
        ev["url_consultada"] = r.url or f"https://{r.dominio}/.well-known/security.txt"
        ev["resultado_consulta"] = r.resultado
        ev["security_txt_encontrado"] = r.encontrado
        ev["contacto_publicado"] = r.tiene_contacto
        if r.contactos:
            ev["contactos"] = list(r.contactos)  # dato público del fabricante, no del dispositivo
        if r.campos:
            ev["campos_presentes"] = list(r.campos)
        if r.expira:
            ev["expira"] = r.expira
        ev["fecha"] = r.fecha
    ev["no_demuestra"] = ("que la política de divulgación exista, se aplique o se atienda; solo la presencia de un "
                          "contacto en la ubicación convencional. La política publicada debe aportarse como documento.")
    return Senales(precondiciones=pre, incumplimiento=False, evidencia_positiva=False), ev


def _c03(ctx: Contexto):
    """Credenciales por defecto aceptadas. Nunca demuestra cumplimiento (prueba intrusiva, la matriz lo impide).
    No cumple si algún servicio acepta un par de la lista. Si no se ejecutó la prueba, o todos los servicios rechazan,
    bloquean o no responden, queda sin evidencia suficiente."""
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    servicios = servicios_credenciales_de(ctx.tcp)
    if ctx.tcp is not None and not servicios:
        # Sin servicio de autenticación conocido, la matriz pide sin_evidencia (no cumple por ausencia): servicio_presente=False.
        pre["PRE-AUTH-RESPONDE"] = pre["PRE-AUTH-MECANISMO-CONOCIDO"] = pre["PRE-AUTH-SIN-BLOQUEO"] = False
        return Senales(precondiciones=pre, servicio_presente=False), {"servicios": []}
    esc = ctx.credenciales
    por_puerto = {n: (esc.servicio(n) if esc is not None else None) for n, _ in servicios}
    probados = [r for r in por_puerto.values() if r is not None]
    pre["PRE-AUTH-MECANISMO-CONOCIDO"] = bool(servicios)
    pre["PRE-AUTH-RESPONDE"] = bool(probados) and all(r.respondio for r in probados) and len(probados) == len(por_puerto)
    pre["PRE-AUTH-SIN-BLOQUEO"] = not any(r.bloqueo for r in probados)
    incumplimiento = any(r.acepta_defecto for r in probados)
    lista: list[dict[str, Any]] = []
    for (numero, servicio), r in zip(servicios, por_puerto.values()):
        if r is None:
            lista.append({"puerto": f"{numero}/tcp", "servicio": servicio, "estado": "no probado"})
            continue
        lista.append({
            "puerto": f"{numero}/tcp",
            "servicio_probado": servicio,
            "estado": r.resultado,
            "numero_de_pares_probados": r.pares_probados,
            "bloqueo_detectado": r.bloqueo,
            # Se registra cuántos pares acepta y el usuario, no la contraseña (queda solo en credenciales.json).
            "pares_por_defecto_aceptados": [a[0] for a in r.aceptados],
        })
    ev: dict[str, Any] = {
        "servicios": lista,
        "version_lista_credenciales": esc.catalogo if esc is not None else (
            ctx.catalogo_credenciales.etiqueta if ctx.catalogo_credenciales is not None else "no disponible"),
    }
    if esc is not None:
        ev["motor"] = esc.motor
        ev["fecha"] = esc.fecha
        ev["condiciones_red"] = f"prueba intrusiva desde la red local, un intento por par, pausa de {esc.pausa} s"
    else:
        ev["nota"] = "prueba no ejecutada (requiere analyze --credentials); sin evidencia"
    ev["no_demuestra"] = "rechazar estos pares no prueba que no existan otras credenciales débiles"
    return Senales(
        precondiciones=pre,
        servicio_presente=True if ctx.tcp is not None else None,
        incumplimiento=incumplimiento,
    ), ev


def _c07(ctx: Contexto):
    """Versiones con vulnerabilidades conocidas. Nunca demuestra cumplimiento (la matriz lo impide). No cumple si la
    versión identificada de algún servicio coincide con un criterio de producto afectado de la copia local de la NVD."""
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    servicios = servicios_de(ctx.tcp)
    pre["PRE-VERSION-IDENTIFICADA"] = bool(servicios) and all(cpe_con_version(p) is not None for p in servicios)
    cons = ctx.vulns
    pre["PRE-BASE-VULN-ACTUALIZADA"] = cons is not None and cons.actualizada
    if ctx.tcp is not None and not servicios:
        return Senales(precondiciones=pre, servicio_presente=False), {"servicios": []}
    lista: list[dict[str, Any]] = []
    incumplimiento = False
    for s in (cons.servicios if cons is not None else ()):
        if s.version is None:
            lista.append({"puerto": f"{s.numero}/tcp", "servicio": s.servicio, "version_detectada": None,
                          "nota": "Nmap no ha dado una versión (CPE) para este servicio"})
            continue
        incumplimiento = incumplimiento or bool(s.coincidencias)
        gravedades: dict[str, int] = {}
        for c in s.coincidencias:
            gravedades[c.gravedad or "SIN_PUNTUACION"] = gravedades.get(c.gravedad or "SIN_PUNTUACION", 0) + 1
        lista.append({
            "puerto": f"{s.numero}/tcp",
            "servicio": s.servicio,
            "cpe": s.cpe,
            "version_detectada": s.version,
            "productos_consultados_en_nvd": list(s.productos_nvd),
            "identificadores_encontrados": [
                {"cve": c.cve, "gravedad": c.gravedad, "puntuacion": c.puntuacion} for c in s.coincidencias],
            "total_por_gravedad": gravedades,
            "solo_vulnerables_en_combinacion": list(s.condicionales),
            "posible_parche_de_distribucion": s.aviso_distribucion,
            **({"comparacion_vulners": _comparar_vulners(ctx.vulners, s)} if ctx.vulners is not None else {}),
        })
    ev: dict[str, Any] = {"servicios": lista}
    if cons is None:
        ev["base_de_vulnerabilidades_y_fecha"] = "sin copia local de la NVD (python -m criba vulns update)"
    else:
        ev["base_de_vulnerabilidades_y_fecha"] = (
            f"NVD, copia local al día hasta {cons.fecha_base} (hace {cons.dias} días; máximo admitido {DIAS_MAX_BASE}),"
            f" {cons.total_cves_base} vulnerabilidades" if cons.fecha_base else "NVD, copia local incompleta")
        ev["limitaciones"] = [
            "Los parches de la distribución no cambian el número de versión: puede haber vulnerabilidades ya corregidas.",
            "Las vulnerabilidades que la NVD aún no ha analizado no tienen datos de producto y no se detectan.",
        ]
    if ctx.vulners is not None:
        ev["comparacion_en_linea"] = (
            f"script vulners de Nmap {ctx.vulners.version_nmap} ({ctx.vulners.fecha}); solo informativa, no decide el estado")
    if ctx.tcp is not None:
        ev["fecha"] = ctx.tcp.fecha
    return Senales(
        precondiciones=pre,
        servicio_presente=True if ctx.tcp is not None else None,
        incumplimiento=incumplimiento,
    ), ev


def _comparar_vulners(esc: EscaneoVulners, s) -> dict[str, Any] | str:
    """CVE que ve cada fuente para un servicio. No interviene en el estado."""
    pv = esc.puerto(s.numero)
    if pv is None or not pv.con_datos:
        return "sin datos de vulners (sin respuesta de vulners.com o sin coincidencias)"
    local = {c.cve for c in s.coincidencias}
    return {
        "en_ambas": len(local & pv.cves),
        "solo_en_la_copia_local": sorted(local - pv.cves),
        "solo_en_vulners": sorted(pv.cves - local),
        "referencias_a_exploits_publicos": pv.exploits,
    }


def _c09(ctx: Contexto):
    """Información sensible en banners y respuestas iniciales. Nunca demuestra cumplimiento: no encontrar patrones no
    prueba que no se exponga información. No cumple si el banner o las cabeceras de algún servicio abierto contienen
    un patrón del catálogo. En la evidencia va el identificador del patrón, nunca el texto encontrado."""
    pre: dict[str, bool] = dict(precondiciones_tcp(ctx.tcp))
    abiertos = sorted(p.numero for p in ctx.tcp.abiertos if p.protocolo == "tcp") if ctx.tcp is not None else []
    cat, esc = ctx.patrones, ctx.banners
    pre["PRE-CATALOGO-PATRONES"] = cat is not None
    if ctx.tcp is not None and not abiertos:
        pre["PRE-BANNERS-CAPTURADOS"] = False  # no aplica; la regla 0 ignora las precondiciones propias
        return Senales(precondiciones=pre, servicio_presente=False), {"servicios_examinados": {}}
    pre["PRE-BANNERS-CAPTURADOS"] = (
        esc is not None and esc.host_arriba and esc.terminado and bool(abiertos) and set(abiertos) <= esc.pedidos
    )
    examinados: dict[str, list[str]] = {}
    encontrados: list[dict[str, str]] = []
    for n in abiertos:
        pb = esc.puerto(n) if esc is not None else None
        textos = dict(pb.textos) if pb is not None else {}
        examinados[f"{n}/tcp"] = sorted(textos)
        for origen in sorted(textos):
            for pid in (cat.encontrados(textos[origen]) if cat is not None else []):
                encontrados.append({"puerto": f"{n}/tcp", "origen": origen, "patron": pid})
    ev: dict[str, Any] = {
        "servicios_examinados": examinados,
        "patrones_encontrados": encontrados,
        "version_catalogo_patrones": f"{cat.nombre}@{cat.version} ({cat.estado})" if cat else "no disponible",
        "nota": "se anota qué patrón aparece y dónde, no el texto encontrado",
    }
    if esc is not None:
        ev["herramienta_y_version"] = f"nmap {esc.version_nmap} (banner, http-headers)"
        ev["fecha"] = esc.fecha
        ev["condiciones_red"] = "conexión sin autenticar desde la red local; una petición de cabeceras por servicio web"
    return Senales(
        precondiciones=pre,
        servicio_presente=True if ctx.tcp is not None else None,
        incumplimiento=bool(encontrados),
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


# Palabras que, en un nombre DNS, sugieren un servicio de actualización. Son heurísticas: la evidencia anota por qué
# se consideró un flujo como de actualización, para que el revisor lo juzgue.
PALABRAS_ACTUALIZACION = ("update", "updates", "ota", "firmware", "fwupd", "fota", "upgrade", "swupdate", "download")


def _es_destino_actualizacion(f: Flujo, declarados: tuple[str, ...], dominio: str) -> str:
    """Devuelve el método por el que el flujo se asocia a una actualización, o '' si no se asocia.

    Prioridad: si el operador declaró destinos, solo esos cuentan (lo más preciso: sabe qué provocó). Si no declaró
    ninguno, se recurre al dominio del fabricante y a palabras clave del nombre DNS."""
    nombre = (f.nombre or "").lower()
    if declarados:
        for d in declarados:
            dl = d.lower()
            if dl and (dl == f.ip_destino or (nombre and dl in nombre)):
                return "destino_declarado"
        return ""
    if dominio and nombre and (nombre == dominio.lower() or nombre.endswith("." + dominio.lower())):
        return "dominio_fabricante"
    if any(p in nombre for p in PALABRAS_ACTUALIZACION):
        return "palabra_clave_en_nombre"
    return ""


def _destinos_declarados(aportaciones: Mapping[str, Any]) -> tuple[str, ...]:
    e = aportaciones.get("CRIBA-C13")
    if not isinstance(e, Mapping):
        return ()
    lista = e.get("destinos_actualizacion")
    if not isinstance(lista, list):
        return ()
    return tuple(str(x).strip() for x in lista if isinstance(x, (str,)) and str(x).strip())


def _c13(ctx: Contexto):
    """Canal cifrado en la consulta y descarga de actualizaciones. Puede demostrar cumplimiento (observación pasiva).
    El operador provoca una comprobación de actualizaciones mientras graba el tráfico; CRIBA lee la captura. Si el
    dispositivo no actualiza, el operador lo declara (sin_mecanismo_de_actualizacion) y el control pasa a documental.
    No cumple si algún flujo de actualización va en claro; cumple si se observa tráfico de actualización y todo va
    cifrado; sin evidencia si no se observa tráfico de actualización en la captura."""
    e = ctx.aportaciones.get("CRIBA-C13")
    e = e if isinstance(e, Mapping) else {}
    sin_mecanismo = True if e.get("sin_mecanismo_de_actualizacion") is True else None
    cap = ctx.captura
    declarados = _destinos_declarados(ctx.aportaciones)
    hay_captura = cap is not None and cap.hay_trafico
    flujos_act: list[tuple[Flujo, str]] = []
    if cap is not None:
        for f in cap.flujos:
            metodo = _es_destino_actualizacion(f, declarados, ctx.dominio_fabricante)
            if metodo:
                flujos_act.append((f, metodo))
    en_claro = [f for f, _ in flujos_act if f.cifrado == EN_CLARO]
    indeterminados = [f for f, _ in flujos_act if f.cifrado == INDETERMINADO]
    pre = {
        "PRE-CAPTURA-ACTUALIZACION": hay_captura,
        "PRE-TRAFICO-ACTUALIZACION-OBSERVADO": bool(flujos_act),
    }
    ev: dict[str, Any] = {}
    if cap is None:
        ev["captura"] = ("no aportada (graba el tráfico mientras provocas una comprobación de actualizaciones y "
                         "ejecútalo con 'capture'); o declara sin_mecanismo_de_actualizacion si el dispositivo no actualiza")
    else:
        ev["fichero_captura"] = cap.fichero
        ev["metodo_de_asociacion"] = ("destinos declarados por el operador" if declarados
                                      else "dominio del fabricante y palabras clave del nombre DNS")
        ev["destinos_de_actualizacion_declarados"] = list(declarados) if declarados else "ninguno"
        ev["flujos_de_actualizacion_observados"] = [{
            "destino": f.nombre or f.ip_destino, "ip": f.ip_destino, "puerto": f.puerto_destino,
            "protocolo": f.protocolo, "cifrado": f.cifrado, "motivo_cifrado": f.motivo, "asociado_por": metodo,
        } for f, metodo in flujos_act] or "ninguno"
        if indeterminados:
            ev["aviso"] = ("hay flujos de actualización cuyo cifrado no se pudo determinar por los metadatos; "
                           "no bastan para afirmar que el canal es cifrado")
        if e.get("procedimiento"):
            ev["procedimiento_del_operador"] = str(e.get("procedimiento"))
    ev["no_demuestra"] = ("la firma de las actualizaciones, la comprobación de integridad ni la autenticación del "
                          "servidor; solo si el canal observado va cifrado. Solo metadatos, nunca contenido")
    senales = Senales(
        precondiciones=pre,
        incumplimiento=bool(en_claro),
        evidencia_positiva=bool(flujos_act) and not en_claro and not indeterminados,
        entradas={"sin_mecanismo_de_actualizacion": sin_mecanismo},
    )
    return senales, ev


def _c18(ctx: Contexto):
    """Destinos de comunicación del dispositivo (minimización de datos). Nunca demuestra cumplimiento: CRIBA solo
    emite un inventario de destinos que el fabricante debe justificar. Con una captura con tráfico, el resultado es
    requiere_evidencia_documental; sin captura o sin tráfico, sin_evidencia_suficiente. No inspecciona contenido."""
    cap = ctx.captura
    hay_trafico = cap is not None and cap.hay_trafico
    pre = {"PRE-CAPTURA-TRAFICO-USO-NORMAL": hay_trafico}
    ev: dict[str, Any] = {}
    if cap is None:
        ev["captura"] = ("no aportada (graba el tráfico de uso normal del dispositivo y ejecútalo con 'capture')")
        return Senales(precondiciones=pre), ev
    publicos = [f for f in cap.flujos if f.ambito == "publico"]
    ev["fichero_captura"] = cap.fichero
    ev["paquetes_del_dispositivo"] = cap.paquetes_del_dispositivo
    ev["destinos_distintos"] = len({(f.ip_destino, f.puerto_destino, f.protocolo) for f in cap.flujos})
    ev["destinos_publicos"] = len({f.ip_destino for f in publicos})
    ev["inventario_de_destinos"] = [{
        "destino": f.nombre or f.ip_destino, "ip": f.ip_destino, "puerto": f.puerto_destino, "protocolo": f.protocolo,
        "ambito": f.ambito, "cifrado": f.cifrado, "motivo_cifrado": f.motivo,
        "bytes_salientes": f.bytes_salientes, "bytes_entrantes": f.bytes_entrantes, "paquetes": f.paquetes,
        "primero": f.primero, "ultimo": f.ultimo,
    } for f in cap.flujos]
    ev["no_demuestra"] = ("qué datos se envían ni si son necesarios; CRIBA no inspecciona el contenido. El inventario "
                          "es el punto de partida para que el fabricante justifique cada destino")
    return Senales(precondiciones=pre), ev


EVALUADORES: dict[str, Callable[[Contexto], tuple[Senales, dict[str, Any]]]] = {
    "CRIBA-C01": _c01,
    "CRIBA-C02": _c02,
    "CRIBA-C04": _c04,
    "CRIBA-C05": _c05,
    "CRIBA-C06": _c06,
    "CRIBA-C03": _c03,
    "CRIBA-C08": _c08,
    "CRIBA-C07": _c07,
    "CRIBA-C09": _c09,
    "CRIBA-C10": _c10,
    "CRIBA-C11": _c11,
    "CRIBA-C12": _c12,
    "CRIBA-C13": _c13,
    "CRIBA-C18": _c18,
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
