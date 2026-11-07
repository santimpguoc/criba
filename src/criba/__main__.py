"""Línea de órdenes.

  python -m criba validar MATRIZ.yaml
  python -m criba evaluar --matriz MATRIZ.yaml --catalogos DIR --tcp tcp.xml [--udp udp.xml] [--control CRIBA-C01 ...]
  python -m criba comandos OBJETIVO --catalogos DIR [--salida-tcp tcp.xml] [--salida-udp udp.xml]

CRIBA no ejecuta Nmap: `comandos` imprime las órdenes que debe lanzar el operador contra su propio dispositivo
de prueba, y `evaluar` lee los XML resultantes.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys

from .catalogos import CatalogoInvalido, cargar_catalogos
from .escaneo import comando_tcp, comando_udp, leer_fichero_nmap
from .evaluadores import EVALUADORES, Contexto, evaluar_control
from .matriz import MatrizInvalida, cargar_matriz


def _cmd_validar(args) -> int:
    try:
        m = cargar_matriz(args.matriz)
    except MatrizInvalida as ex:
        print(f"Matriz no válida ({len(ex.errores)} errores):")
        for e in ex.errores:
            print(f"  - {e}")
        return 1
    print(f"Matriz {m.version} válida: {len(m.controles)} controles, {len(m.todas_las_precondiciones)} precondiciones")
    return 0


def _cmd_evaluar(args) -> int:
    try:
        m = cargar_matriz(args.matriz)
        catalogos = cargar_catalogos(args.catalogos)
        ctx = Contexto(
            tcp=leer_fichero_nmap(args.tcp) if args.tcp else None,
            udp=leer_fichero_nmap(args.udp) if args.udp else None,
            catalogos=catalogos,
        )
    except MatrizInvalida as ex:
        print("Matriz no válida:", *ex.errores, sep="\n  - ")
        return 1
    except (CatalogoInvalido, ValueError, OSError) as ex:
        print(f"Error: {ex}")
        return 1
    ids = args.control or sorted(EVALUADORES)
    salida = []
    for cid in ids:
        try:
            r = evaluar_control(m, cid, ctx)
        except (KeyError, NotImplementedError) as ex:
            print(f"Error: {ex}")
            return 1
        salida.append({
            "control": cid,
            "estado": r.resultado.estado.value,
            "regla": r.resultado.regla,
            "motivo": r.resultado.motivo,
            "precondiciones_fallidas": list(r.resultado.precondiciones_fallidas),
            "evidencia": r.evidencia,
        })
    print(json.dumps(salida, ensure_ascii=False, indent=2))
    return 0


def _cmd_comandos(args) -> int:
    try:
        catalogos = cargar_catalogos(args.catalogos)
    except (CatalogoInvalido, OSError) as ex:
        print(f"Error: {ex}")
        return 1
    print("# Ejecutar solo contra un dispositivo propio, en una red aislada de pruebas.")
    print("# En Windows, el escaneo UDP y -sS necesitan Npcap y una consola con privilegios.")
    print(shlex.join(comando_tcp(args.objetivo, args.salida_tcp)))
    cat = catalogos.get("protocolos_sin_cifrar")
    if cat is None or not cat.puertos_udp:
        print("# No hay lista de puertos UDP en los catálogos: el escaneo UDP no se puede generar.")
        return 0
    print(shlex.join(comando_udp(args.objetivo, cat.puertos_udp, args.salida_udp)))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="criba")
    sub = parser.add_subparsers(dest="orden", required=True)

    v = sub.add_parser("validar", help="Valida un fichero de matriz sin tocar la red")
    v.add_argument("matriz", help="Ruta al YAML de la matriz")

    e = sub.add_parser("evaluar", help="Evalúa controles a partir de salidas XML de Nmap")
    e.add_argument("--matriz", required=True)
    e.add_argument("--catalogos", required=True)
    e.add_argument("--tcp", help="XML (-oX) del escaneo TCP")
    e.add_argument("--udp", help="XML (-oX) del escaneo UDP")
    e.add_argument("--control", action="append", help="Id de control; repetible. Por defecto, todos los implementados")

    c = sub.add_parser("comandos", help="Imprime las órdenes de Nmap que debe lanzar el operador")
    c.add_argument("objetivo", help="IP del dispositivo bajo prueba")
    c.add_argument("--catalogos", required=True)
    c.add_argument("--salida-tcp", default="tcp.xml")
    c.add_argument("--salida-udp", default="udp.xml")

    args = parser.parse_args(argv)
    return {"validar": _cmd_validar, "evaluar": _cmd_evaluar, "comandos": _cmd_comandos}[args.orden](args)


if __name__ == "__main__":
    sys.exit(main())
