"""Línea de órdenes.

  python -m criba validar MATRIZ.yaml
  python -m criba evaluar --matriz MATRIZ.yaml --catalogos DIR --tcp tcp.xml [--udp udp.xml] [--control CRIBA-C01 ...]
  python -m criba comandos (OBJETIVO | --dispositivo DIR) --catalogos DIR [--nmap RUTA]
  python -m criba nuevo-dispositivo ID --ip IP --nombre NOMBRE [--tipo TIPO]
  python -m criba informe dispositivos/ID --matriz MATRIZ.yaml --catalogos DIR

CRIBA no ejecuta Nmap: `comandos` imprime las órdenes que debe lanzar el operador contra su propio dispositivo
de prueba, y `evaluar` lee los XML resultantes.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys

from .catalogos import CatalogoInvalido, cargar_catalogos
from pathlib import Path

from .dispositivo import DispositivoInvalido, cargar_dispositivo, contexto_de, crear_dispositivo, validar_ip_privada
from .escaneo import comando_tcp, comando_udp, leer_fichero_nmap
from .evaluadores import EVALUADORES, Contexto, evaluar_control
from .informe import a_html, construir_informe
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
        if args.dispositivo:
            d = cargar_dispositivo(args.dispositivo)
            objetivo, salida_tcp, salida_udp = d.ip, str(d.ruta_tcp), str(d.ruta_udp)
        elif args.objetivo:
            objetivo, salida_tcp, salida_udp = validar_ip_privada(args.objetivo), args.salida_tcp, args.salida_udp
        else:
            print("Error: indica una IP o --dispositivo DIR")
            return 1
    except (CatalogoInvalido, DispositivoInvalido, OSError) as ex:
        print(f"Error: {ex}")
        return 1
    print("# Ejecutar solo contra un dispositivo propio, en una red aislada de pruebas.")
    print("# En Windows, el escaneo UDP y -sS necesitan Npcap y una consola con privilegios.")
    tcp = comando_tcp(objetivo, salida_tcp)
    tcp[0] = args.nmap
    print(" ".join(f'"{x}"' if " " in x else x for x in tcp))
    cat = catalogos.get("protocolos_sin_cifrar")
    if cat is None or not cat.puertos_udp:
        print("# No hay lista de puertos UDP en los catálogos: el escaneo UDP no se puede generar.")
        return 0
    udp = comando_udp(objetivo, cat.puertos_udp, salida_udp)
    udp[0] = args.nmap
    print(" ".join(f'"{x}"' if " " in x else x for x in udp))
    return 0


def _cmd_nuevo(args) -> int:
    try:
        d = crear_dispositivo(args.raiz, args.id, args.ip, args.nombre, args.tipo)
    except (DispositivoInvalido, OSError) as ex:
        print(f"Error: {ex}")
        return 1
    print(f"Creado {d.ruta}. Rellena {d.ruta / 'aportaciones.yaml'} cuando tengas documentación del fabricante.")
    return 0


def _cmd_informe(args) -> int:
    try:
        m = cargar_matriz(args.matriz)
        d = cargar_dispositivo(args.dispositivo)
        ctx = contexto_de(d, cargar_catalogos(args.catalogos))
    except MatrizInvalida as ex:
        print("Matriz no válida:", *ex.errores, sep="\n  - ")
        return 1
    except (CatalogoInvalido, DispositivoInvalido, ValueError, OSError) as ex:
        print(f"Error: {ex}")
        return 1
    inf = construir_informe(m, d, ctx)
    destino = Path(args.salida) if args.salida else d.ruta
    destino.mkdir(parents=True, exist_ok=True)
    (destino / "informe.json").write_text(json.dumps(inf, ensure_ascii=False, indent=2), encoding="utf-8")
    (destino / "informe.html").write_text(a_html(inf), encoding="utf-8")
    print(f"Informe en {destino}: {inf['cobertura']['evaluados']}/{inf['cobertura']['total']} controles evaluados")
    print("  " + ", ".join(f"{k}: {v}" for k, v in inf["resumen"].items() if v))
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
    c.add_argument("objetivo", nargs="?", help="IP privada del dispositivo bajo prueba")
    c.add_argument("--dispositivo", help="Carpeta dispositivos/<id>: usa su IP y deja los XML en ella")
    c.add_argument("--nmap", default="nmap", help="Ruta a nmap.exe si no está en el PATH")
    c.add_argument("--catalogos", required=True)
    c.add_argument("--salida-tcp", default="tcp.xml")
    c.add_argument("--salida-udp", default="udp.xml")

    n = sub.add_parser("nuevo-dispositivo", help="Crea la carpeta de un dispositivo bajo prueba")
    n.add_argument("id", help="Identificador corto: minúsculas, números, - o _")
    n.add_argument("--ip", required=True, help="IP privada del dispositivo")
    n.add_argument("--nombre", required=True)
    n.add_argument("--tipo", default="")
    n.add_argument("--raiz", default="dispositivos")

    i = sub.add_parser("informe", help="Evalúa un dispositivo y escribe informe.json e informe.html")
    i.add_argument("dispositivo", help="Carpeta dispositivos/<id>")
    i.add_argument("--matriz", required=True)
    i.add_argument("--catalogos", required=True)
    i.add_argument("--salida", help="Carpeta de salida (por defecto, la del dispositivo)")

    args = parser.parse_args(argv)
    return {
        "validar": _cmd_validar, "evaluar": _cmd_evaluar, "comandos": _cmd_comandos,
        "nuevo-dispositivo": _cmd_nuevo, "informe": _cmd_informe,
    }[args.orden](args)


if __name__ == "__main__":
    sys.exit(main())
