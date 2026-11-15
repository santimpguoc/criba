"""Presentación de los mensajes en la consola: cabeceras, secciones, listas, avisos y preguntas.

En una consola interactiva los textos largos se ajustan al ancho de la ventana (como máximo ANCHO_MAXIMO columnas).
Si la salida va a un fichero o a otro programa no se ajusta nada, para no partir líneas que alguien pueda buscar.
Solo caracteres ASCII en los adornos: la consola de Windows no siempre muestra bien otros.
"""

from __future__ import annotations

import shutil
import sys
import textwrap

ANCHO_MAXIMO = 88
ANCHO_ADORNOS = 66  # sin consola interactiva


def ancho() -> int:
    """Columnas disponibles en una consola interactiva; 0 si la salida no es una consola."""
    try:
        if not sys.stdout.isatty():
            return 0
    except (AttributeError, ValueError):
        return 0
    return max(40, min(ANCHO_MAXIMO, shutil.get_terminal_size((ANCHO_MAXIMO, 24)).columns - 1))


def _ajustar(linea: str, primera: str = "", siguientes: str | None = None) -> str:
    """Una línea con su sangría; en consola, partida en varias si no cabe."""
    siguientes = primera if siguientes is None else siguientes
    a = ancho()
    if not a or len(primera) + len(linea) <= a:
        return primera + linea
    return textwrap.fill(linea, width=a, initial_indent=primera, subsequent_indent=siguientes,
                         break_long_words=False, break_on_hyphens=False)


def decir(*partes, sep: str = " ", end: str = "\n", flush: bool = False) -> None:
    """Como print, pero ajustando al ancho de la consola. Si una línea no cabe, su continuación va dos espacios más
    adentro que la propia línea, para que se vea que sigue."""
    texto = sep.join(str(p) for p in partes)
    lineas = []
    for linea in texto.split("\n"):
        sangria = linea[: len(linea) - len(linea.lstrip(" "))]
        lineas.append(_ajustar(linea[len(sangria):], sangria, sangria + "  ") if linea.strip() else linea)
    print("\n".join(lineas), end=end, flush=flush)


def _raya(caracter: str) -> str:
    return caracter * (ancho() or ANCHO_ADORNOS)


def cabecera(titulo: str, *lineas: str) -> None:
    """Bloque destacado al empezar una orden:
    ==========
      CRIBA - título
      línea
    =========="""
    print()
    print(_raya("="))
    decir("  CRIBA - " + titulo)
    for linea in lineas:
        decir("  " + linea)
    print(_raya("="))


def seccion(titulo: str) -> None:
    """Separador de una fase:  -- Escaneo TCP -----------"""
    resto = (ancho() or ANCHO_ADORNOS) - len(titulo) - 4
    print(f"\n-- {titulo} " + "-" * max(3, resto))


def lista(titulo: str, elementos: list[str]) -> None:
    """Título y una viñeta por elemento; las líneas largas siguen alineadas bajo el texto de la viñeta."""
    print()
    decir(titulo)
    for e in elementos:
        print(_ajustar(e, "  - ", "    "))


def aviso(texto: str) -> None:
    """Aviso separado del resto, con un signo de admiración delante del primer párrafo."""
    print()
    for i, linea in enumerate(texto.split("\n")):
        print(_ajustar(linea, "  ! " if i == 0 else "    ", "    "))


RESPUESTAS_SI = ("s", "si", "sí", "y", "yes")


def preguntar(texto: str) -> str:
    """Pregunta destacada en su propia línea. Devuelve la respuesta tal cual."""
    print()
    return input("  > " + texto)


def confirmar(texto: str) -> bool:
    """Pregunta de sí o no. Solo cuenta como sí una respuesta afirmativa explícita; Intro o cualquier otra cosa es no."""
    return preguntar(texto).strip().lower() in RESPUESTAS_SI
