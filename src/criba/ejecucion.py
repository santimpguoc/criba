"""Ejecución de Nmap por parte de CRIBA, con las mínimas garantías:

- Solo contra la IP privada de un dispositivo registrado (dispositivo.yaml). Nunca se acepta una IP suelta.
- Sin shell: los argumentos van en una lista, no hay interpolación de texto del usuario en una línea de órdenes.
- Siempre con confirmación del usuario (salvo `--si`).
- El XML se escribe primero en un fichero temporal y solo se renombra si Nmap termina bien y el XML es válido,
  para no dejar nunca un escaneo a medias como si fuera el bueno.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable

from .escaneo import Escaneo, comando_tcp, comando_udp, leer_fichero_nmap
from .banners import comando_banners, leer_fichero_banners
from .vulners import comando_vulners, leer_fichero_vulners
from .ssh import EscaneoSsh, comando_ssh, leer_fichero_ssh
from .tls import comando_tls, leer_fichero_tls
from .i18n import t

RUTAS_NMAP_WINDOWS = (
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
)


class NmapNoEncontrado(RuntimeError):
    pass


def localizar_nmap(
    ruta: str | None = None,
    buscar: Callable[[str], str | None] = shutil.which,
    existe: Callable[[str], bool] = os.path.isfile,
) -> str:
    if ruta:
        if existe(ruta):
            return ruta
        raise NmapNoEncontrado(t("nmap.path_not_found", ruta=ruta, aviso=t("nmap.notice")))
    enc = buscar("nmap")
    if enc:
        return enc
    for r in RUTAS_NMAP_WINDOWS:
        if existe(r):
            return r
    raise NmapNoEncontrado(t("nmap.not_found", aviso=t("nmap.notice")))


def es_administrador() -> bool:
    try:
        if sys.platform == "win32":
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
    except Exception:
        return False


Ejecutor = Callable[..., "subprocess.CompletedProcess"]


def ejecutar_escaneo(
    orden: list[str],
    destino: Path,
    protocolo: str,
    *,
    ejecutor: Ejecutor = subprocess.run,
    tiempo_maximo: int = 3600,
) -> tuple[bool, str, Escaneo | EscaneoSsh | None]:
    """Lanza `orden` (que debe escribir su XML en `destino` + '.tmp'). Devuelve (ok, mensaje, escaneo)."""
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.unlink(missing_ok=True)
    try:
        r = ejecutor(orden, shell=False, timeout=tiempo_maximo)
    except subprocess.TimeoutExpired:
        tmp.unlink(missing_ok=True)
        return False, t("run.timeout", segundos=tiempo_maximo), None
    except OSError as e:
        return False, t("run.launch_failed", msg=e), None
    if r.returncode != 0:
        tmp.unlink(missing_ok=True)
        return False, t("run.exit_error", codigo=r.returncode), None
    if not tmp.is_file():
        return False, t("run.no_xml"), None
    try:
        esc = {"ssh": leer_fichero_ssh, "tls": leer_fichero_tls, "banners": leer_fichero_banners,
               "vulners": leer_fichero_vulners}.get(protocolo, leer_fichero_nmap)(str(tmp))
    except ValueError as e:
        tmp.unlink(missing_ok=True)
        return False, t("run.invalid_xml", msg=e), None
    if esc.protocolo != protocolo or not esc.terminado:
        tmp.unlink(missing_ok=True)
        return False, t("run.incomplete"), None
    os.replace(tmp, destino)
    return True, "OK", esc


def orden_ssh(nmap: str, ip: str, destino_ssh: Path, puertos: frozenset[int]) -> tuple[str, list[str], Path]:
    """Escaneo SSH (algoritmos) contra los puertos donde el TCP detectó SSH. Mismo formato que `ordenes`."""
    o = comando_ssh(ip, puertos, str(destino_ssh) + ".tmp")
    o[0] = nmap
    return ("ssh", o, destino_ssh)


def orden_tls(nmap: str, ip: str, destino_tls: Path, puertos: frozenset[int]) -> tuple[str, list[str], Path]:
    """Escaneo TLS (versiones y cifrados) contra los puertos web con TLS. Mismo formato que `ordenes`."""
    o = comando_tls(ip, puertos, str(destino_tls) + ".tmp")
    o[0] = nmap
    return ("tls", o, destino_tls)


def orden_banners(nmap: str, ip: str, destino: Path, puertos: frozenset[int]) -> tuple[str, list[str], Path]:
    """Captura de banners y cabeceras en los puertos TCP abiertos. Mismo formato que `ordenes`."""
    o = comando_banners(ip, puertos, str(destino) + ".tmp")
    o[0] = nmap
    return ("banners", o, destino)


def orden_vulners(nmap: str, ip: str, destino: Path, puertos: frozenset[int]) -> tuple[str, list[str], Path]:
    """Comparación en línea con vulners.com (opcional). Mismo formato que `ordenes`."""
    o = comando_vulners(ip, puertos, str(destino) + ".tmp")
    o[0] = nmap
    return ("vulners", o, destino)


def puertos_ssh_de(esc: Escaneo | None) -> frozenset[int]:
    """Puertos TCP abiertos donde Nmap identificó (con sondeo) el servicio ssh."""
    if esc is None:
        return frozenset()
    return frozenset(p.numero for p in esc.abiertos if p.protocolo == "tcp" and p.identificado and (p.servicio or "").lower() == "ssh")


def ordenes(nmap: str, ip: str, destino_tcp: Path, destino_udp: Path, puertos_udp: frozenset[int],
            tcp: bool = True, udp: bool = True, rapido: bool = False,
            sin_privilegios: bool = True) -> list[tuple[str, list[str], Path]]:
    """Lista de (protocolo, orden, destino final). El XML se escribe en destino + '.tmp'.
    `rapido` y `sin_privilegios`: ver comando_tcp (SYN scan si sin_privilegios=False, para equipos que filtran)."""
    res: list[tuple[str, list[str], Path]] = []
    if tcp:
        o = comando_tcp(ip, str(destino_tcp) + ".tmp", rapido=rapido, sin_privilegios=sin_privilegios)
        o[0] = nmap
        res.append(("tcp", o, destino_tcp))
    if udp and puertos_udp:
        o = comando_udp(ip, puertos_udp, str(destino_udp) + ".tmp")
        o[0] = nmap
        res.append(("udp", o, destino_udp))
    return res
