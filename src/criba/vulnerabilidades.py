"""Versiones con vulnerabilidades conocidas (control C07): consulta de la copia local de la NVD.

Se usa el CPE que Nmap asigna a cada servicio identificado (`<cpe>cpe:/a:openbsd:openssh:9.6p1</cpe>`), se traduce el
fabricante con el catálogo de equivalencias y se compara la versión con los criterios de producto afectado de la NVD.
La consulta se hace al cargar el contexto; el evaluador solo reduce el resultado a señales.

Limitaciones (se declaran en la memoria):
- Los parches de las distribuciones (Ubuntu, Debian...) corrigen vulnerabilidades sin cambiar el número de versión:
  habrá coincidencias ya corregidas. Se avisa cuando la versión de Nmap menciona una distribución.
- Las vulnerabilidades que la NVD aún no ha analizado no tienen criterios de producto y no se pueden emparejar.
- La comparación de versiones es una aproximación (números y letras por separado); no entiende todos los esquemas.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from . import nvd
from .escaneo import Escaneo, Puerto

DIAS_MAX_BASE = 7
DISTRIBUCIONES = ("ubuntu", "debian", "raspbian", "red hat", "rhel", "centos", "fedora", "alpine", "suse", "openwrt")
PRELANZAMIENTO = ("alpha", "beta", "rc", "pre", "dev", "a", "b")
RE_VERSION = re.compile(r"^(\d+(?:\.\d+)*)([a-z]+\d*)?$")
RE_NOMBRE = re.compile(r"^[a-z0-9._\-~!+]+$")


class CatalogoEquivalenciasInvalido(ValueError):
    pass


# ---------------------------------------------------------------- CPE y versiones

def partir_cpe22(cpe: str) -> tuple[str, str, str, str] | None:
    """'cpe:/a:openbsd:openssh:9.6p1' -> ('a', 'openbsd', 'openssh', '9.6p1'). La versión puede ser ''. None si no es
    un CPE 2.2 de aplicación, sistema operativo o hardware."""
    if not isinstance(cpe, str) or not cpe.startswith("cpe:/") or len(cpe) > 500:
        return None
    campos = [unquote(c).lower() for c in cpe[5:].split(":")]
    if len(campos) < 3 or campos[0] not in nvd.PARTES or not campos[1] or not campos[2]:
        return None
    return campos[0], campos[1], campos[2], (campos[3] if len(campos) > 3 else "")


def partir_version(version: str) -> tuple[str, str]:
    """'9.6p1' -> ('9.6', 'p1'); '1.24.0' -> ('1.24.0', ''). Lo que no encaja se devuelve entero."""
    v = version.strip().lower()
    m = RE_VERSION.match(v)
    return (m.group(1), m.group(2) or "") if m else (v, "")


def _trozos(version: str) -> list[int | str]:
    return [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-z]+", version.lower())]


def comparar(a: str, b: str) -> int:
    """-1, 0 o 1. Números como números y letras como texto; un número va después de unas letras (1.0 > 1.0rc1).
    Si una versión es prolongación de la otra, va después, salvo que lo que sigue sea un prelanzamiento (1.0rc1 < 1.0)."""
    x, y = _trozos(a), _trozos(b)
    for i in range(max(len(x), len(y))):
        if i >= len(x) or i >= len(y):
            resto = (y if i >= len(x) else x)[i]
            mayor = not (isinstance(resto, str) and resto in PRELANZAMIENTO)
            sale = 1 if mayor else -1
            return sale if i >= len(y) else -sale
        p, q = x[i], y[i]
        if p == q:
            continue
        if isinstance(p, int) and isinstance(q, int):
            return -1 if p < q else 1
        if isinstance(p, str) and isinstance(q, str):
            return -1 if p < q else 1
        return 1 if isinstance(p, int) else -1
    return 0


def criterio_coincide(fila: tuple, base: str, actualizacion: str) -> bool:
    """fila = (version, actualizacion, desde_inc, desde_exc, hasta_inc, hasta_exc) de la tabla afecta."""
    version, upd, d_inc, d_exc, h_inc, h_exc = fila
    if version == "-":
        return False
    if version != "*":
        if comparar(version, base) != 0:
            return False
        if upd == "*":
            return True
        return upd == ("-" if not actualizacion else actualizacion)
    completa = base + actualizacion
    if d_inc and comparar(completa, d_inc) < 0:
        return False
    if d_exc and comparar(completa, d_exc) <= 0:
        return False
    if h_inc and comparar(completa, h_inc) > 0:
        return False
    if h_exc and comparar(completa, h_exc) >= 0:
        return False
    return True


# ---------------------------------------------------------------- equivalencias

def cargar_equivalencias(directorio_catalogos: str | Path) -> dict[str, tuple[str, ...]]:
    """Lee `<directorio>/vulnerabilidades/equivalencias_cpe.yaml` ('vendedor:producto' de Nmap -> los de la NVD).
    Sin fichero, devuelve un diccionario vacío (solo se consulta el mismo nombre que da Nmap)."""
    ruta = Path(directorio_catalogos) / "vulnerabilidades" / "equivalencias_cpe.yaml"
    if not ruta.is_file():
        return {}
    try:
        raw = yaml.safe_load(ruta.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise CatalogoEquivalenciasInvalido(f"{ruta}: YAML no válido: {e}") from e
    if not isinstance(raw, dict) or not isinstance(raw.get("equivalencias"), list):
        raise CatalogoEquivalenciasInvalido(f"{ruta}: falta la lista 'equivalencias'")
    res: dict[str, tuple[str, ...]] = {}
    for i, e in enumerate(raw["equivalencias"]):
        ok = isinstance(e, dict) and _par(e.get("nmap")) and isinstance(e.get("nvd"), list) and e["nvd"] \
            and all(_par(x) for x in e["nvd"])
        if not ok:
            raise CatalogoEquivalenciasInvalido(f"{ruta}: equivalencias[{i}] necesita 'nmap' y 'nvd' como vendedor:producto")
        res[e["nmap"]] = tuple(e["nvd"])
    return res


def _par(v: Any) -> bool:
    if not isinstance(v, str) or v.count(":") != 1:
        return False
    a, b = v.split(":")
    return bool(RE_NOMBRE.match(a)) and bool(RE_NOMBRE.match(b))


# ---------------------------------------------------------------- consulta

@dataclass(frozen=True)
class Coincidencia:
    cve: str
    gravedad: str | None
    puntuacion: float | None
    estado_nvd: str | None


@dataclass(frozen=True)
class ServicioConsultado:
    numero: int
    servicio: str
    cpe: str | None  # CPE 2.2 de aplicación con versión, tal como lo da Nmap; None si no lo hay
    version: str | None
    productos_nvd: tuple[str, ...]
    coincidencias: tuple[Coincidencia, ...]
    condicionales: tuple[str, ...]  # solo vulnerables combinados con otro producto: no cuentan como incumplimiento
    aviso_distribucion: bool


@dataclass(frozen=True)
class ConsultaVulns:
    fecha_base: str | None
    dias: int | None
    total_cves_base: int
    servicios: tuple[ServicioConsultado, ...]

    @property
    def actualizada(self) -> bool:
        return self.fecha_base is not None and self.dias is not None and self.dias <= DIAS_MAX_BASE


def cpe_con_version(p: Puerto) -> tuple[str, str, str, str] | None:
    """El primer CPE de aplicación con versión del servicio, ya partido."""
    for c in p.cpes:
        r = partir_cpe22(c)
        if r is not None and r[0] == "a" and r[3]:
            return r
    return None


def servicios_de(esc: Escaneo | None) -> list[Puerto]:
    """Puertos TCP abiertos con un servicio identificado: lo que C07 examina."""
    return [p for p in (esc.abiertos if esc is not None else ()) if p.protocolo == "tcp" and p.identificado]


def consultar(con: sqlite3.Connection, esc: Escaneo | None, equivalencias: dict[str, tuple[str, ...]],
              ahora: datetime | None = None) -> ConsultaVulns:
    est = nvd.estado(con)
    ahora = ahora or datetime.now(timezone.utc)
    res: list[ServicioConsultado] = []
    for p in servicios_de(esc):
        r = cpe_con_version(p)
        # La distribución puede ir en la versión (OpenSSH: "9.6p1 Ubuntu 3ubuntu13.20") o en extrainfo (nginx: "Ubuntu")
        aviso = any(d in f"{p.version or ''} {p.producto or ''} {p.extra or ''}".lower() for d in DISTRIBUCIONES)
        if r is None:
            res.append(ServicioConsultado(p.numero, p.servicio or "", None, None, (), (), (), aviso))
            continue
        parte, vendedor, producto, version = r
        nombres = (f"{vendedor}:{producto}",) + equivalencias.get(f"{vendedor}:{producto}", ())
        nombres = tuple(dict.fromkeys(nombres))
        base, upd = partir_version(version)
        firmes: dict[str, Coincidencia] = {}
        condicionales: set[str] = set()
        for nombre in nombres:
            v, pr = nombre.split(":")
            filas = con.execute(
                "SELECT a.cve_id, a.version, a.actualizacion, a.desde_inc, a.desde_exc, a.hasta_inc, a.hasta_exc, "
                "a.condicional, c.gravedad, c.puntuacion, c.estado FROM afecta a JOIN cve c ON c.id = a.cve_id "
                "WHERE a.parte = ? AND a.producto = ? AND a.vendedor = ? AND COALESCE(c.estado, '') != 'Rejected'",
                (parte, pr, v)).fetchall()
            for f in filas:
                if not criterio_coincide(f[1:7], base, upd):
                    continue
                if f[7]:
                    condicionales.add(f[0])
                else:
                    firmes[f[0]] = Coincidencia(f[0], f[8], f[9], f[10])
        orden = sorted(firmes.values(), key=lambda c: (-(c.puntuacion or 0), c.cve))
        res.append(ServicioConsultado(
            p.numero, p.servicio or "", next(c for c in p.cpes if partir_cpe22(c) == r), version, nombres,
            tuple(orden), tuple(sorted(condicionales - set(firmes))), aviso))
    return ConsultaVulns(est.ultima_actualizacion, est.dias(ahora), est.total_cves, tuple(res))


def consultar_fichero(ruta: str | Path, esc: Escaneo | None, equivalencias: dict[str, tuple[str, ...]],
                      ahora: datetime | None = None) -> ConsultaVulns | None:
    """Consulta la base local si existe; None si no hay base. Lanza nvd.ErrorNvd si el fichero no es válido."""
    if not Path(ruta).is_file():
        return None
    con = nvd.abrir_base(ruta, crear=False)
    try:
        return consultar(con, esc, equivalencias, ahora)
    finally:
        con.close()
