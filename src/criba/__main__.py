"""Command line of CRIBA. `python -m criba help` explains every command in the configured language.

Los nombres de las órdenes y de las opciones están siempre en inglés; los textos, en el idioma configurado
(ver `config.py` e `i18n.py`).
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import config as cfg
from .consola import aviso, cabecera, confirmar, decir, seccion
from .consola import lista as lista_
from .catalogos import CatalogoInvalido, cargar_catalogos
from .dispositivo import (
    CAMPOS_EDITABLES, RE_ID, DispositivoInvalido, actualizar_dispositivo, cargar_dispositivo, contexto_de,
    crear_dispositivo, eliminar_dispositivo, listar_dispositivos,
)
from .ejecucion import (
    NmapNoEncontrado, es_administrador, ejecutar_escaneo, localizar_nmap, orden_banners, orden_ssh, orden_tls, orden_vulners, ordenes, puertos_ssh_de,
)
from .escaneo import leer_fichero_nmap
from .banners import cargar_catalogo_patrones, leer_fichero_banners
from . import mqtt as sondeo_mqtt
from . import credenciales as cred
from . import seguridad_txt as segtxt
from . import captura as captura_trafico
from . import nvd
from . import rutas as sondeo_http
from .ssh import cargar_catalogo_ssh, leer_fichero_ssh
from .tls import cargar_catalogo_tls, leer_fichero_tls
from .vulnerabilidades import DIAS_MAX_BASE, cargar_equivalencias, consultar_fichero
from .vulners import leer_fichero_vulners, puertos_vulners_de
from .evaluadores import EVALUADORES, Contexto, evaluar_control
from .i18n import fijar_idioma, t
from .informe import a_html, construir_informe
from .requisitos import cargar_requisitos
from .matriz import MatrizInvalida, cargar_matriz

RAIZ_PAQUETE = Path(__file__).resolve().parents[2]


def _por_defecto(rel: str) -> str:
    """Ruta a matriz/catálogos: la del directorio actual si existe; si no, la del repositorio."""
    for base in (Path.cwd(), RAIZ_PAQUETE):
        if (base / rel).exists():
            return str(base / rel)
    return rel


def _matriz(args) -> str:
    return args.matrix or _por_defecto("matriz/criba_matriz_v0.3.yaml")


def _catalogos(args) -> str:
    return args.catalogs or _por_defecto("catalogos")


def _ruta_dispositivo(texto: str) -> Path:
    """Acepta una ruta existente o solo el id (carpeta dentro de dispositivos/)."""
    p = Path(texto)
    if (p / "dispositivo.yaml").is_file():
        return p
    if RE_ID.match(texto):
        return Path("dispositivos") / texto
    raise DispositivoInvalido(t("cli.device_not_found", nombre=texto))


def _error(msg) -> int:
    decir(t("cli.error", msg=msg))
    return 1


def _cmd_help(args) -> int:
    decir(t("help.text"))
    return 0


def _cmd_validate(args) -> int:
    try:
        m = cargar_matriz(args.matriz)
    except MatrizInvalida as ex:
        decir(t("cli.matrix_invalid_n", n=len(ex.errores)))
        for e in ex.errores:
            print(f"  - {e}")
        return 1
    decir(t("cli.matrix_valid", version=m.version, controles=len(m.controles), precondiciones=len(m.todas_las_precondiciones)))
    return 0


def _cmd_evaluate(args) -> int:
    try:
        m = cargar_matriz(_matriz(args))
        tcp = leer_fichero_nmap(args.tcp) if args.tcp else None
        ctx = Contexto(
            tcp=tcp,
            udp=leer_fichero_nmap(args.udp) if args.udp else None,
            catalogos=cargar_catalogos(_catalogos(args)),
            ssh=leer_fichero_ssh(args.ssh) if args.ssh else None,
            algoritmos_ssh=cargar_catalogo_ssh(_catalogos(args)),
            mqtt=sondeo_mqtt.leer_fichero_mqtt(args.mqtt) if args.mqtt else None,
            http=sondeo_http.leer_fichero_http(args.http) if args.http else None,
            rutas_admin=sondeo_http.cargar_catalogo_rutas(_catalogos(args)),
            tls=leer_fichero_tls(args.tls) if args.tls else None,
            catalogo_tls=cargar_catalogo_tls(_catalogos(args)),
            banners=leer_fichero_banners(args.banners) if args.banners else None,
            patrones=cargar_catalogo_patrones(_catalogos(args)),
            vulners=leer_fichero_vulners(args.vulners_xml) if args.vulners_xml else None,
            vulns=consultar_fichero(args.nvd, tcp, cargar_equivalencias(_catalogos(args))) if args.nvd and tcp else None,
            credenciales=cred.leer_fichero_credenciales(args.credentials_json) if args.credentials_json else None,
            catalogo_credenciales=cred.cargar_catalogo_credenciales(_catalogos(args)),
            dominio_fabricante=args.domain or "",
            security_txt=segtxt.leer_fichero_security_txt(args.security_txt) if args.security_txt else None,
            captura=captura_trafico.leer_fichero_captura(args.capture) if args.capture else None,
        )
    except MatrizInvalida as ex:
        decir(t("cli.matrix_invalid"), *ex.errores, sep="\n  - ")
        return 1
    except (CatalogoInvalido, ValueError, OSError, nvd.ErrorNvd) as ex:
        return _error(ex)
    salida = []
    for cid in args.control or sorted(EVALUADORES):
        try:
            r = evaluar_control(m, cid, ctx)
        except (KeyError, NotImplementedError) as ex:
            return _error(ex)
        salida.append({
            "control": cid, "estado": r.resultado.estado.value, "regla": r.resultado.regla,
            "motivo": t(r.resultado.motivo, **r.resultado.motivo_params),
            "precondiciones_fallidas": list(r.resultado.precondiciones_fallidas),
            "evidencia": r.evidencia,
        })
    print(json.dumps(salida, ensure_ascii=False, indent=2))
    return 0


def _plan(args):
    d = cargar_dispositivo(_ruta_dispositivo(args.device))
    cat = cargar_catalogos(_catalogos(args)).get("protocolos_sin_cifrar")
    return d, (cat.puertos_udp if cat else frozenset())


def _cmd_commands(args) -> int:
    try:
        d, puertos_udp = _plan(args)
    except (CatalogoInvalido, DispositivoInvalido, OSError) as ex:
        return _error(ex)
    decir(t("cli.commands_header").rstrip("\n"))
    lista = ordenes(args.nmap or "nmap", d.ip, d.ruta_tcp, d.ruta_udp, puertos_udp)
    try:
        esc_tcp = leer_fichero_nmap(str(d.ruta_tcp)) if d.ruta_tcp.is_file() else None
    except ValueError:
        esc_tcp = None
    puertos = puertos_ssh_de(esc_tcp)
    decir(t("cli.commands_ssh"))
    lista.append(orden_ssh(args.nmap or "nmap", d.ip, d.ruta_ssh, puertos or frozenset({22})))
    web_tls = _puertos_web_tls(esc_tcp)
    decir(t("cli.commands_tls"))
    lista.append(orden_tls(args.nmap or "nmap", d.ip, d.ruta_tls, web_tls or frozenset({443})))
    abiertos = _puertos_abiertos(esc_tcp)
    decir(t("cli.commands_banners"))
    lista.append(orden_banners(args.nmap or "nmap", d.ip, d.ruta_banners, abiertos or frozenset({22, 80})))
    for _, o, _ in lista:
        o = [x[:-4] if x.endswith(".tmp") else x for x in o]
        print(" ".join(f'"{x}"' if " " in x else x for x in o))
    decir(t("cli.commands_mqtt"))
    decir(t("cli.commands_http"))
    decir(t("cli.commands_vulners"))
    _, o, _ = orden_vulners(args.nmap or "nmap", d.ip, d.ruta_vulners, puertos_vulners_de(esc_tcp) or frozenset({22}))
    print(" ".join(f'"{x}"' if " " in x else x for x in [x[:-4] if x.endswith(".tmp") else x for x in o]))
    return 0


def _escanear_ssh(args, nmap: str, d, esc_tcp) -> int:
    """Si el TCP encontró SSH, lista sus algoritmos. Devuelve el número de fallos (0 o 1)."""
    d.ruta_ssh.unlink(missing_ok=True)  # un ssh.xml anterior sería de otra ejecución
    puertos = puertos_ssh_de(esc_tcp)
    if not puertos:
        decir(t("cli.ssh_not_detected"))
        return 0
    seccion(t("cli.scan_header", proto="SSH"))
    _, orden, destino = orden_ssh(nmap, d.ip, d.ruta_ssh, puertos)
    ok, msg, esc = ejecutar_escaneo(orden, destino, "ssh", tiempo_maximo=args.timeout)
    if ok:
        decir(t("cli.saved", ruta=destino))
        if esc is not None and not esc.host_arriba:
            aviso(t("cli.host_down", proto="SSH"))
        return 0
    decir(t("cli.scan_error", proto="SSH", msg=msg))
    return 1


def _puertos_web_tls(esc_tcp) -> frozenset[int]:
    return frozenset(n for n, tls in sondeo_http.puertos_web_de(esc_tcp).items() if tls)


def _escanear_tls(args, nmap: str, d, esc_tcp) -> int:
    """Si el TCP encontró una interfaz web con TLS, enumera versiones y cifrados. Devuelve el número de fallos."""
    d.ruta_tls.unlink(missing_ok=True)  # un tls.xml anterior sería de otra ejecución
    puertos = _puertos_web_tls(esc_tcp)
    if not puertos:
        decir(t("cli.tls_not_detected"))
        return 0
    seccion(t("cli.scan_header", proto="TLS"))
    _, orden, destino = orden_tls(nmap, d.ip, d.ruta_tls, puertos)
    ok, msg, esc = ejecutar_escaneo(orden, destino, "tls", tiempo_maximo=args.timeout)
    if ok:
        decir(t("cli.saved", ruta=destino))
        if esc is not None and not esc.host_arriba:
            aviso(t("cli.host_down", proto="TLS"))
        return 0
    decir(t("cli.scan_error", proto="TLS", msg=msg))
    return 1


def _puertos_abiertos(esc_tcp) -> frozenset[int]:
    return frozenset(p.numero for p in esc_tcp.abiertos if p.protocolo == "tcp") if esc_tcp is not None else frozenset()


def _escanear_banners(args, nmap: str, d, esc_tcp) -> int:
    """Captura los banners y cabeceras de los puertos TCP abiertos. Devuelve el número de fallos (0 o 1)."""
    d.ruta_banners.unlink(missing_ok=True)  # un banners.xml anterior sería de otra ejecución
    puertos = _puertos_abiertos(esc_tcp)
    if not puertos:
        return 0
    seccion(t("cli.scan_header", proto="banners"))
    _, orden, destino = orden_banners(nmap, d.ip, d.ruta_banners, puertos)
    ok, msg, esc = ejecutar_escaneo(orden, destino, "banners", tiempo_maximo=args.timeout)
    if ok:
        decir(t("cli.saved", ruta=destino))
        if esc is not None and not esc.host_arriba:
            aviso(t("cli.host_down", proto="banners"))
        return 0
    decir(t("cli.scan_error", proto="banners", msg=msg))
    return 1


def _decidir_vulners(args) -> bool:
    """La comparación en línea solo se hace si se pide con --vulners o si el usuario la acepta al preguntarle.
    Con --yes y sin --vulners no se pregunta y no se hace."""
    if not args.vulners and args.yes:
        return False
    aviso(t("cli.vulners_warning"))
    if args.yes:
        return True
    pregunta = t("cli.confirm") if args.vulners else t("cli.ask_vulners")
    return confirmar(pregunta)


def _escanear_vulners(args, nmap: str, d, esc_tcp, usar: bool) -> None:
    """Comparación opcional con vulners.com. Si falla, se avisa y se sigue: nunca impide el informe."""
    d.ruta_vulners.unlink(missing_ok=True)  # un vulners.xml anterior sería de otra ejecución
    if not usar:
        return
    puertos = puertos_vulners_de(esc_tcp)
    if not puertos:
        decir(t("cli.vulners_no_versions"))
        return
    seccion(t("cli.scan_header", proto="vulners"))
    _, orden, destino = orden_vulners(nmap, d.ip, d.ruta_vulners, puertos)
    ok, msg, _ = ejecutar_escaneo(orden, destino, "vulners", tiempo_maximo=args.timeout)
    if ok:
        decir(t("cli.saved", ruta=destino))
    else:
        aviso(t("cli.vulners_failed", msg=msg))


def _decidir_credenciales(args) -> bool:
    """C03 es intrusivo: solo se ejecuta con --credentials y confirmación. Con --yes y sin --credentials, no se hace."""
    if not args.credentials:
        return False
    aviso(t("cli.credentials_warning"))
    return bool(args.yes) or confirmar(t("cli.confirm"))


def _probar_credenciales(args, nmap: str, d, esc_tcp, usar: bool) -> None:
    """Prueba intrusiva de credenciales por defecto (C03). Si falla, se avisa y se sigue: nunca impide el informe."""
    d.ruta_credenciales.unlink(missing_ok=True)  # un credenciales.json anterior sería de otra ejecución
    if not usar:
        return
    servicios = cred.servicios_credenciales_de(esc_tcp)
    if not servicios:
        decir(t("cli.credentials_no_services"))
        return
    cat = cred.cargar_catalogo_credenciales(_catalogos(args))
    if cat is None:
        decir(t("cli.credentials_no_catalog"))
        return
    seccion(t("cli.scan_header", proto="credenciales"))
    motor = cred.MotorNmap(nmap, tiempo_maximo=args.timeout)
    e = motor.probar(d.ip, servicios, cat)
    for s in e.servicios:
        decir(t("cli.credentials_port", puerto=s.numero, servicio=s.servicio, estado=s.resultado,
                aceptados=len(s.aceptados), probados=s.pares_probados))
    cred.guardar(e, d.ruta_credenciales)
    decir(t("cli.saved", ruta=d.ruta_credenciales))


def _sondear_mqtt(d, esc_tcp) -> None:
    """Si el TCP encontró MQTT, prueba la conexión anónima. Un puerto sin respuesta queda anotado, no es un fallo."""
    d.ruta_mqtt.unlink(missing_ok=True)  # un mqtt.json anterior sería de otra ejecución
    puertos = sondeo_mqtt.puertos_mqtt_de(esc_tcp)
    if not puertos:
        decir(t("cli.mqtt_not_detected"))
        return
    seccion(t("cli.scan_header", proto="MQTT"))
    s = sondeo_mqtt.sondear(d.ip, puertos)
    for p in s.puertos:
        decir(t("cli.mqtt_port", puerto=p.numero, resultado=p.resultado,
                connack="-" if p.codigo_connack is None else p.codigo_connack, suscripcion=p.suscripcion or "-"))
    sondeo_mqtt.guardar(s, d.ruta_mqtt)
    decir(t("cli.saved", ruta=d.ruta_mqtt))


def _sondear_http(args, d, esc_tcp) -> None:
    """Si el TCP encontró una interfaz web, pide sin autenticación las rutas de administración del catálogo."""
    d.ruta_http.unlink(missing_ok=True)  # un http.json anterior sería de otra ejecución
    puertos = sondeo_http.puertos_web_de(esc_tcp)
    if not puertos:
        decir(t("cli.http_not_detected"))
        return
    cat = sondeo_http.cargar_catalogo_rutas(_catalogos(args))
    if cat is None:
        decir(t("cli.http_no_catalog"))
        return
    seccion(t("cli.scan_header", proto="HTTP"))
    s = sondeo_http.sondear(d.ip, puertos, cat)
    for p in s.puertos:
        clases = [p.clase_de(r) for r in p.rutas if not (r.ruta in cat.portadas and p.clase_de(r) == "accesible")]
        decir(t("cli.http_port", puerto=p.numero, rutas=len(p.rutas), protegidas=clases.count("protegida"),
                accesibles=clases.count("accesible"), sin_respuesta=clases.count("sin_respuesta")))
    sondeo_http.guardar(s, d.ruta_http)
    decir(t("cli.saved", ruta=d.ruta_http))


def _cmd_scan(args) -> int:
    try:
        d, puertos_udp = _plan(args)
        nmap = localizar_nmap(args.nmap)
    except (NmapNoEncontrado, CatalogoInvalido, DispositivoInvalido, OSError) as ex:
        return _error(ex)
    rapido = getattr(args, "fast", False)
    # El SYN scan (-sS) es el que acelera de verdad contra equipos que filtran, pero necesita administrador (Npcap).
    syn = rapido and es_administrador()
    lista = ordenes(nmap, d.ip, d.ruta_tcp, d.ruta_udp, puertos_udp, tcp=not args.udp_only, udp=not args.tcp_only,
                    rapido=rapido, sin_privilegios=not syn)
    if not lista:
        decir(t("cli.nothing_to_scan"))
        return 1
    cabecera(t("cli.banner_scan", id=d.id), t("cli.device_detail", nombre=d.nombre, ip=d.ip))
    plan = []
    if any(p == "tcp" for p, _, _ in lista):
        plan += [t("cli.plan_tcp"), t("cli.will_run_ssh"), t("cli.will_run_tls"), t("cli.will_run_banners"),
                 t("cli.will_run_mqtt"), t("cli.will_run_http")]
    if any(p == "udp" for p, _, _ in lista):
        plan.append(t("cli.plan_udp"))
    if d.dominio:
        plan.append(t("cli.plan_security_txt", dominio=d.dominio))
    lista_(t("cli.plan_header"), plan)
    aviso(t("cli.own_devices_only"))
    if any(p == "udp" for p, _, _ in lista) and not es_administrador():
        aviso(t("cli.udp_admin_warning"))
    if rapido and not syn:
        aviso(t("cli.fast_needs_admin"))
    if not args.yes and not confirmar(t("cli.confirm")):
        decir(t("cli.cancelled"))
        return 1
    hay_tcp = any(p == "tcp" for p, _, _ in lista)
    usar_vulners = _decidir_vulners(args) if hay_tcp else False
    usar_credenciales = _decidir_credenciales(args) if hay_tcp else False
    fallos = 0
    for proto, orden, destino in lista:
        seccion(t("cli.scan_header", proto=proto.upper()))
        ok, msg, esc = ejecutar_escaneo(orden, destino, proto, tiempo_maximo=args.timeout)
        if ok:
            decir(t("cli.saved", ruta=destino))
            if esc is not None and not esc.host_arriba:
                aviso(t("cli.host_down", proto=proto.upper()))
            if proto == "tcp":
                fallos += _escanear_ssh(args, nmap, d, esc)
                fallos += _escanear_tls(args, nmap, d, esc)
                fallos += _escanear_banners(args, nmap, d, esc)
                _sondear_mqtt(d, esc)
                _sondear_http(args, d, esc)
                _escanear_vulners(args, nmap, d, esc, usar_vulners)
                _probar_credenciales(args, nmap, d, esc, usar_credenciales)
        else:
            decir(t("cli.scan_error", proto=proto.upper(), msg=msg))
            fallos += 1
    _comprobar_security_txt(d)
    return 1 if fallos else 0


def _comprobar_security_txt(d) -> None:
    """C08: busca el security.txt del dominio del fabricante (si se registró uno). No envía nada del dispositivo."""
    d.ruta_security_txt.unlink(missing_ok=True)  # un resultado anterior sería de otra ejecución o de otro dominio
    if not d.dominio:
        return
    seccion(t("cli.scan_header", proto="security.txt"))
    r = segtxt.comprobar(d.dominio)
    decir(t("cli.security_txt_result", dominio=r.dominio, resultado=r.resultado,
            contacto=t("cli.yes") if r.tiene_contacto else t("cli.no")))
    segtxt.guardar(r, d.ruta_security_txt)
    decir(t("cli.saved", ruta=d.ruta_security_txt))


def _cmd_report(args) -> int:
    try:
        m = cargar_matriz(_matriz(args))
        d = cargar_dispositivo(_ruta_dispositivo(args.device))
        ctx = contexto_de(d, cargar_catalogos(_catalogos(args)), cargar_catalogo_ssh(_catalogos(args)),
                          sondeo_http.cargar_catalogo_rutas(_catalogos(args)), cargar_catalogo_tls(_catalogos(args)),
                          cargar_catalogo_patrones(_catalogos(args)), nvd_ruta=_ruta_nvd(args),
                          equivalencias=cargar_equivalencias(_catalogos(args)),
                          catalogo_credenciales=cred.cargar_catalogo_credenciales(_catalogos(args)))
        requisitos = cargar_requisitos(Path(_matriz(args)).with_name("requisitos_cra.yaml"))
    except MatrizInvalida as ex:
        decir(t("cli.matrix_invalid"), *ex.errores, sep="\n  - ")
        return 1
    except (CatalogoInvalido, DispositivoInvalido, ValueError, OSError, nvd.ErrorNvd) as ex:
        return _error(ex)
    if ctx.tcp is not None:
        if ctx.vulns is None:
            aviso(t("cli.vulns_missing", ruta=_ruta_nvd(args)))
        elif not ctx.vulns.actualizada:
            aviso(t("cli.vulns_old", fecha=ctx.vulns.fecha_base or "-", dias="-" if ctx.vulns.dias is None else ctx.vulns.dias,
                    maximo=DIAS_MAX_BASE))
    inf = construir_informe(m, d, ctx, requisitos=requisitos)
    destino = Path(getattr(args, "output", None) or d.ruta)
    destino.mkdir(parents=True, exist_ok=True)
    (destino / "informe.json").write_text(json.dumps(inf, ensure_ascii=False, indent=2), encoding="utf-8")
    (destino / "informe.html").write_text(a_html(inf), encoding="utf-8")
    cabecera(t("cli.report_title"), t("cli.report_done", ruta=destino, n=inf["cobertura"]["evaluados"],
                                       total=inf["cobertura"]["total"]))
    for k, v in inf["resumen"].items():
        if v:
            decir(f"  {t('report.state.' + k):<32}{v:>4}")
    print()
    decir("  " + t("cli.open_hint", ruta=destino / "informe.html"))
    return 0


def _ruta_nvd(args) -> Path:
    """Base local de la NVD: la opción --nvd/--db, la variable CRIBA_NVD o vulnerabilidades/nvd.sqlite."""
    return Path(getattr(args, "nvd", None) or getattr(args, "db", None) or os.environ.get("CRIBA_NVD")
                or "vulnerabilidades/nvd.sqlite")


def _cmd_analyze(args) -> int:
    rc = _cmd_scan(args)
    if rc != 0:
        aviso(t("cli.no_report"))
        return rc
    return _cmd_report(args)


def _cmd_capture(args) -> int:
    """Ingiere el pcap que el operador ha grabado (C13 y C18). No toca la red: solo lee el fichero.

    CRIBA extrae metadatos (destinos, puertos, cifrado, volumen) y los guarda en captura.json. Nunca contenido."""
    try:
        d = cargar_dispositivo(_ruta_dispositivo(args.device))
    except (DispositivoInvalido, OSError) as ex:
        return _error(ex)
    pcap = Path(args.pcap) if args.pcap else d.ruta_pcap()
    if pcap is None:
        return _error(t("cli.capture_no_pcap", ruta=d.ruta))
    if not pcap.is_file():
        return _error(t("cli.capture_not_found", ruta=pcap))
    cabecera(t("cli.banner_capture", id=d.id), t("cli.device_detail", nombre=d.nombre, ip=d.ip))
    seccion(t("cli.capture_header"))
    try:
        cap = captura_trafico.leer_fichero_pcap(pcap, d.ip)
    except (captura_trafico.CapturaInvalida, ValueError, OSError) as ex:
        return _error(t("cli.capture_error", ruta=pcap, msg=ex))
    captura_trafico.guardar(cap, d.ruta_captura)
    publicos = len({f.ip_destino for f in cap.flujos if f.ambito == "publico"})
    decir(t("cli.capture_result", fichero=pcap.name, leidos=cap.paquetes_leidos,
            propios=cap.paquetes_del_dispositivo, destinos=len(cap.flujos), publicos=publicos))
    cifrado_texto = {"cifrado": "cli.cifrado_cifrado", "en_claro": "cli.cifrado_en_claro",
                     "indeterminado": "cli.cifrado_indeterminado"}
    for f in cap.flujos:
        decir(t("cli.capture_flow", destino=f.nombre or f.ip_destino, puerto=f.puerto_destino,
                protocolo=f.protocolo, cifrado=t(cifrado_texto[f.cifrado])))
    decir(t("cli.saved", ruta=d.ruta_captura))
    return 0


def _cmd_new_device(args) -> int:
    try:
        d = crear_dispositivo(args.root, args.id, args.ip, args.name, args.type, args.notes,
                              args.manufacturer, args.model, args.firmware, args.domain)
    except (DispositivoInvalido, OSError) as ex:
        return _error(ex)
    decir(t("cli.device_created", ruta=d.ruta, aportaciones=d.ruta / "aportaciones.yaml"))
    return 0


def _cmd_device(args) -> int:
    accion = args.accion or "list"
    raiz = getattr(args, "root", "dispositivos")
    try:
        if accion == "list":
            lista, errores = listar_dispositivos(raiz)
            if not lista and not errores:
                decir(t("cli.device_list_empty"))
            for d in lista:
                detalle = " ".join(x for x in (d.fabricante, d.modelo) if x)
                print(f"{d.id:<20} {d.ip:<16} {d.nombre}" + (f"  [{d.tipo}]" if d.tipo else "") + (f"  ({detalle})" if detalle else ""))
            for e in errores:
                decir(t("cli.device_list_skipped", msg=e))
            return 0
        ruta = _ruta_dispositivo(args.device)
        if accion == "show":
            d = cargar_dispositivo(ruta)
            filas = [("id", d.id), ("name", d.nombre), ("ip", d.ip), ("type", d.tipo), ("manufacturer", d.fabricante),
                     ("model", d.modelo), ("firmware", d.firmware), ("domain", d.dominio),
                     ("notes", d.notas), ("folder", str(d.ruta))]
            for k, v in filas:
                print(f"{t('dev.field.' + k) + ':':<14} {v}")
            return 0
        if accion == "set":
            d, ip_cambiada = actualizar_dispositivo(ruta, args.campo, args.valor)
            decir(t("cli.device_updated", campo=args.campo, id=d.id, valor=args.valor))
            if ip_cambiada:
                decir(t("cli.device_ip_changed"))
            return 0
        d = cargar_dispositivo(ruta)  # remove
        if not args.yes and not confirmar(t("cli.device_remove_confirm", ruta=d.ruta)):
            decir(t("cli.cancelled"))
            return 1
        eliminar_dispositivo(ruta)
        decir(t("cli.device_removed", id=d.id))
        return 0
    except (DispositivoInvalido, OSError) as ex:
        return _error(ex)


def _cmd_config(args) -> int:
    accion = args.accion or "list"
    if accion == "path":
        decir(t("cli.config_path", ruta=cfg.ruta_config()))
        return 0
    efectiva = cfg.cargar()
    if accion == "list":
        for k, c in cfg.CLAVES.items():
            decir(t("cli.config_list_line", clave=k, valor=efectiva[k], valores=", ".join(map(str, c.valores))))
        decir(t("cli.config_path", ruta=cfg.ruta_config()))
        return 0
    if args.clave not in cfg.CLAVES:
        return _error(t("cli.config_unknown_key", clave=args.clave, claves=", ".join(cfg.CLAVES)))
    if accion == "get":
        print(efectiva[args.clave])
        return 0
    try:
        ruta = cfg.establecer(args.clave, args.valor)
    except ValueError:
        return _error(t("cli.config_bad_value", clave=args.clave, valor=args.valor,
                        valores=", ".join(map(str, cfg.CLAVES[args.clave].valores))))
    except (cfg.ConfigInvalida, OSError) as ex:
        return _error(ex)
    if args.clave == "language":
        fijar_idioma(args.valor)
    decir(t("cli.config_set", clave=args.clave, valor=args.valor, ruta=ruta))
    return 0


def _cmd_vulns(args) -> int:
    ruta = _ruta_nvd(args)
    clave = os.environ.get("CRIBA_NVD_API_KEY") or None
    if (args.accion or "status") == "status":
        if not ruta.is_file():
            decir(t("vulns.none", ruta=ruta))
            return 0
        try:
            con = nvd.abrir_base(ruta, crear=False)
            est = nvd.estado(con)
        except (nvd.ErrorNvd, sqlite3.Error) as ex:
            return _error(ex)
        try:
            _mostrar_estado_vulns(ruta, est)
            if not args.check or est.ultima_actualizacion is None:
                return 0
            cabecera(t("vulns.banner_check"))
            aviso(t("vulns.will_connect"))
            if not args.yes and not confirmar(t("cli.confirm")):
                decir(t("cli.cancelled"))
                return 1
            try:
                n = nvd.novedades(con, abrir=nvd._abrir_url, dormir=nvd.time.sleep, clave_api=clave)
            except nvd.ErrorNvd as ex:
                return _error(ex)
            decir(t("vulns.changes", n=n) if n else t("vulns.no_changes"))
            return 0
        finally:
            con.close()
    try:
        con = nvd.abrir_base(ruta)
        est = nvd.estado(con)
    except (nvd.ErrorNvd, sqlite3.Error, OSError) as ex:
        return _error(ex)
    try:
        pausa = nvd.PAUSA_CON_CLAVE if clave else nvd.PAUSA_SIN_CLAVE
        cabecera(t("vulns.banner_update"))
        aviso(t("vulns.will_connect"))
        print()
        if est.ultima_actualizacion is not None:
            decir(t("vulns.will_incremental", fecha=est.ultima_actualizacion))
        elif est.descarga_a_medias:
            decir(t("vulns.will_resume", pausa=pausa))
        else:
            decir(t("vulns.will_full", pausa=pausa))
        if clave:
            decir(t("vulns.api_key"))
        if not args.yes and not confirmar(t("cli.confirm")):
            decir(t("cli.cancelled"))
            return 1
        try:
            res = nvd.actualizar(con, abrir=nvd._abrir_url, dormir=nvd.time.sleep, clave_api=clave,
                                 progreso=lambda hechas, total: decir(t("vulns.progress", hechas=hechas, total=total), flush=True))
        except (nvd.ErrorNvd, sqlite3.Error) as ex:
            aviso(t("vulns.interrupted", msg=ex))
            return 1
        except KeyboardInterrupt:
            aviso(t("vulns.interrupted", msg="Ctrl+C"))
            return 1
        print()
        decir(t("vulns.done", fecha=res.hasta, n=res.vulnerabilidades, peticiones=res.peticiones))
        _mostrar_estado_vulns(ruta, nvd.estado(con))
        return 0
    finally:
        con.close()


def _mostrar_estado_vulns(ruta: Path, est) -> None:
    decir(t("vulns.path", ruta=ruta, tamano=round(ruta.stat().st_size / (1024 * 1024), 1)))
    if est.ultima_actualizacion is None:
        decir(t("vulns.no_date"))
    else:
        decir(t("vulns.date", fecha=est.ultima_actualizacion, dias=est.dias(datetime.now(timezone.utc))))
    decir(t("vulns.counts", cves=est.total_cves, criterios=est.total_criterios))
    if est.descarga_a_medias:
        decir(t("vulns.partial"))


def _arrancar_idioma() -> None:
    """Fija el idioma desde la configuración. Una configuración rota no impide usar la herramienta."""
    try:
        fijar_idioma(cfg.cargar()["language"])
    except cfg.ConfigInvalida as ex:
        decir(t("cli.config_broken", msg=ex))


def _construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="criba", add_help=False)
    sub = parser.add_subparsers(dest="orden")

    def nuevo(nombre, clave):
        return sub.add_parser(nombre, help=t(clave), description=t(clave))

    def comunes(p, escaneo=False):
        p.add_argument("--matrix", help=t("opt.matrix"))
        p.add_argument("--catalogs", help=t("opt.catalogs"))
        if escaneo:
            p.add_argument("--yes", action="store_true", help=t("opt.yes"))
            p.add_argument("--tcp-only", action="store_true", help=t("opt.tcp_only"))
            p.add_argument("--udp-only", action="store_true", help=t("opt.udp_only"))
            p.add_argument("--nmap", help=t("opt.nmap"))
            p.add_argument("--timeout", type=int, default=3600, help=t("opt.timeout"))
            p.add_argument("--vulners", action="store_true", help=t("opt.vulners"))
            p.add_argument("--credentials", action="store_true", help=t("opt.credentials"))
            p.add_argument("--fast", action="store_true", help=t("opt.fast"))

    nuevo("help", "cmd.help")
    v = nuevo("validate", "cmd.validate")
    v.add_argument("matriz")

    e = nuevo("evaluate", "cmd.evaluate")
    comunes(e)
    e.add_argument("--tcp", help=t("opt.tcp"))
    e.add_argument("--udp", help=t("opt.udp"))
    e.add_argument("--ssh", help=t("opt.ssh"))
    e.add_argument("--mqtt", help=t("opt.mqtt"))
    e.add_argument("--http", help=t("opt.http"))
    e.add_argument("--tls", help=t("opt.tls"))
    e.add_argument("--banners", help=t("opt.banners"))
    e.add_argument("--nvd", help=t("opt.db"))
    e.add_argument("--vulners-xml", help=t("opt.vulners_xml"))
    e.add_argument("--credentials-json", help=t("opt.credentials_json"))
    e.add_argument("--security-txt", help=t("opt.security_txt_json"))
    e.add_argument("--capture", help=t("opt.capture_json"))
    e.add_argument("--domain", default="", help=t("opt.domain"))
    e.add_argument("--control", action="append", help=t("opt.control"))

    c = nuevo("commands", "cmd.commands")
    c.add_argument("device")
    comunes(c)
    c.add_argument("--nmap", help=t("opt.nmap"))

    for nombre, clave in (("scan", "cmd.scan"), ("analyze", "cmd.analyze")):
        x = nuevo(nombre, clave)
        x.add_argument("device")
        comunes(x, escaneo=True)

    r = nuevo("report", "cmd.report")
    r.add_argument("device")
    comunes(r)
    r.add_argument("--output", help=t("opt.output"))

    cap = nuevo("capture", "cmd.capture")
    cap.add_argument("device")
    cap.add_argument("--pcap", help=t("opt.pcap"))

    n = nuevo("new-device", "cmd.new_device")
    n.add_argument("id")
    n.add_argument("--ip", required=True, help=t("opt.ip"))
    n.add_argument("--name", required=True, help=t("opt.name"))
    n.add_argument("--type", default="", help=t("opt.type"))
    n.add_argument("--root", default="dispositivos", help=t("opt.root"))
    n.add_argument("--manufacturer", default="", help=t("opt.manufacturer"))
    n.add_argument("--model", default="", help=t("opt.model"))
    n.add_argument("--firmware", default="", help=t("opt.firmware"))
    n.add_argument("--domain", default="", help=t("opt.domain"))
    n.add_argument("--notes", default="", help=t("opt.notes"))

    dv = nuevo("device", "cmd.device")
    dvs = dv.add_subparsers(dest="accion")
    dl = dvs.add_parser("list", help=t("cmd.device_list"))
    dl.add_argument("--root", default="dispositivos", help=t("opt.root"))
    dvs.add_parser("show", help=t("cmd.device_show")).add_argument("device")
    ds = dvs.add_parser("set", help=t("cmd.device_set"))
    ds.add_argument("device")
    ds.add_argument("campo", metavar="field", choices=sorted(CAMPOS_EDITABLES))
    ds.add_argument("valor", metavar="value")
    dr = dvs.add_parser("remove", help=t("cmd.device_remove"))
    dr.add_argument("device")
    dr.add_argument("--yes", action="store_true", help=t("opt.yes"))

    vu = nuevo("vulns", "cmd.vulns")
    vus = vu.add_subparsers(dest="accion")
    for nombre, clave_texto in (("status", "cmd.vulns_status"), ("update", "cmd.vulns_update")):
        p = vus.add_parser(nombre, help=t(clave_texto))
        p.add_argument("--db", help=t("opt.db"))
        p.add_argument("--yes", action="store_true", help=t("opt.yes"))
        if nombre == "status":
            p.add_argument("--check", action="store_true", help=t("opt.check"))
    vu.set_defaults(db=None, yes=False, check=False)

    k = nuevo("config", "cmd.config")
    ks = k.add_subparsers(dest="accion")
    ks.add_parser("list", help=t("cmd.config_list"))
    ks.add_parser("path", help=t("cmd.config_path"))
    kg = ks.add_parser("get", help=t("cmd.config_get"))
    kg.add_argument("clave")
    kset = ks.add_parser("set", help=t("cmd.config_set"))
    kset.add_argument("clave")
    kset.add_argument("valor")
    return parser


def main(argv: list[str] | None = None) -> int:
    _arrancar_idioma()
    try:
        args = _construir_parser().parse_args(argv)
    except SystemExit as ex:
        print("\n" + t("cli.unknown_command"))
        return int(ex.code or 2)
    if not args.orden:
        decir(t("help.text"))
        return 0
    return {
        "help": _cmd_help, "validate": _cmd_validate, "evaluate": _cmd_evaluate, "commands": _cmd_commands,
        "scan": _cmd_scan, "analyze": _cmd_analyze, "report": _cmd_report, "new-device": _cmd_new_device,
        "capture": _cmd_capture, "config": _cmd_config, "device": _cmd_device, "vulns": _cmd_vulns,
    }[args.orden](args)


if __name__ == "__main__":
    sys.exit(main())
