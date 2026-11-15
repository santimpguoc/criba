"""Copia local de la base de vulnerabilidades NVD del NIST (control C07).

`actualizar` descarga la NVD por su API pública 2.0 y la guarda en una base SQLite local; el análisis de un
dispositivo solo lee esa base, sin red. Garantías:

- Solo se conecta a services.nvd.nist.gov, por HTTPS con verificación de certificado, y solo cuando el usuario lanza
  `vulns update` o `vulns status --check` y confirma.
- Nunca se envía nada sobre los dispositivos: las peticiones solo llevan paginación y fechas.
- La respuesta de la NVD es una entrada externa: se valida campo a campo y lo que no encaja se descarta.

Primera vez: descarga completa, reanudable si se corta. Después: solo lo modificado desde la última actualización
(parámetros lastModStartDate y lastModEndDate, en ventanas de 120 días como máximo, que es el límite de la API).
Ritmo: una petición cada 6 s sin clave de API (límite público de la NVD: 5 peticiones cada 30 s); con la variable de
entorno CRIBA_NVD_API_KEY, más rápido.

De cada vulnerabilidad se guarda lo necesario para comparar versiones: identificador, fechas, estado, gravedad y los
criterios de producto afectado (CPE 2.3 con sus rangos de versión). No se guardan descripciones ni referencias.

SUPOSICIONES a verificar con la primera descarga real: estructura de la respuesta de la API 2.0, que acepte fechas
con desplazamiento "+00:00" y que el orden de los resultados sea estable entre páginas.
"""

from __future__ import annotations

import gzip
import http.client
import json
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

URL_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
POR_PAGINA = 2000  # máximo que admite la API
PAUSA_SIN_CLAVE = 6.0
PAUSA_CON_CLAVE = 0.7
VENTANA_DIAS = 120
REINTENTOS = 5
ESPERA_REINTENTO = 30.0
TIEMPO_PETICION = 180
MAX_RESPUESTA = 400 * 1024 * 1024  # bytes, ya descomprimidos
ESQUEMA = "1"
AGENTE = "CRIBA (herramienta academica de auditoria IoT)"
RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
PARTES = ("a", "o", "h")

Abrir = Callable[[str, dict[str, str]], bytes]


class ErrorNvd(RuntimeError):
    pass


# ---------------------------------------------------------------- base local

TABLAS = """
CREATE TABLE IF NOT EXISTS meta (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cve (
    id TEXT PRIMARY KEY, publicado TEXT, modificado TEXT, estado TEXT, gravedad TEXT, puntuacion REAL
);
CREATE TABLE IF NOT EXISTS afecta (
    cve_id TEXT NOT NULL, parte TEXT NOT NULL, vendedor TEXT NOT NULL, producto TEXT NOT NULL,
    version TEXT NOT NULL, actualizacion TEXT NOT NULL,
    desde_inc TEXT, desde_exc TEXT, hasta_inc TEXT, hasta_exc TEXT, condicional INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS afecta_producto ON afecta (producto, vendedor);
CREATE INDEX IF NOT EXISTS afecta_cve ON afecta (cve_id);
"""


def abrir_base(ruta: str | Path, crear: bool = True) -> sqlite3.Connection:
    """Abre la base local. Con crear=False, lanza ErrorNvd si no existe."""
    ruta = Path(ruta)
    if not ruta.is_file():
        if not crear:
            raise ErrorNvd(f"no existe la base local {ruta}")
        ruta.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(ruta))
    try:
        con.executescript(TABLAS)
        v = _meta(con, "esquema")
        if v is None:
            _poner_meta(con, "esquema", ESQUEMA)
            con.commit()
        elif v != ESQUEMA:
            raise ErrorNvd(f"{ruta}: la base es de otra versión de CRIBA (esquema {v}); bórrala y vuelve a descargarla")
    except sqlite3.Error as e:
        con.close()  # sin cerrar, en Windows el fichero quedaría bloqueado
        raise ErrorNvd(f"{ruta}: no es una base de CRIBA válida ({e})") from e
    except ErrorNvd:
        con.close()
        raise
    return con


def _meta(con: sqlite3.Connection, clave: str) -> str | None:
    fila = con.execute("SELECT valor FROM meta WHERE clave = ?", (clave,)).fetchone()
    return fila[0] if fila else None


def _poner_meta(con: sqlite3.Connection, clave: str, valor: str | None) -> None:
    if valor is None:
        con.execute("DELETE FROM meta WHERE clave = ?", (clave,))
    else:
        con.execute("INSERT INTO meta (clave, valor) VALUES (?, ?) ON CONFLICT(clave) DO UPDATE SET valor = excluded.valor",
                    (clave, valor))


@dataclass(frozen=True)
class Estado:
    ultima_actualizacion: str | None  # fecha ISO (UTC) hasta la que la copia local está al día
    total_cves: int
    total_criterios: int
    descarga_a_medias: bool  # hay una descarga completa empezada y sin terminar

    def dias(self, ahora: datetime) -> int | None:
        """Días transcurridos desde la última actualización."""
        if not self.ultima_actualizacion:
            return None
        return max(0, (ahora - _fecha(self.ultima_actualizacion)).days)


def estado(con: sqlite3.Connection) -> Estado:
    return Estado(
        ultima_actualizacion=_meta(con, "ultima_actualizacion"),
        total_cves=con.execute("SELECT COUNT(*) FROM cve").fetchone()[0],
        total_criterios=con.execute("SELECT COUNT(*) FROM afecta").fetchone()[0],
        descarga_a_medias=_meta(con, "completa_inicio") is not None,
    )


# ---------------------------------------------------------------- lectura de la respuesta

def partir_cpe(criterio: Any) -> tuple[str, str, str, str, str] | None:
    """'cpe:2.3:a:openbsd:openssh:9.6:p1:...' -> (parte, vendedor, producto, versión, actualización), en minúsculas
    y sin las barras de escape. None si no es un CPE 2.3 de aplicación, sistema operativo o hardware."""
    if not isinstance(criterio, str) or not criterio.startswith("cpe:2.3:") or len(criterio) > 1000:
        return None
    campos = [c.replace("\\", "").lower() for c in re.split(r"(?<!\\):", criterio)]
    if len(campos) != 13 or campos[2] not in PARTES or not campos[3] or not campos[4]:
        return None
    return campos[2], campos[3], campos[4], campos[5] or "*", campos[6] or "*"


def _texto(v: Any, maximo: int = 100) -> str | None:
    return v if isinstance(v, str) and 0 < len(v) <= maximo else None


def _gravedad(metricas: Any) -> tuple[str | None, float | None]:
    """Gravedad y puntuación CVSS, de la versión más reciente disponible; se prefiere la valoración principal."""
    if not isinstance(metricas, dict):
        return None, None
    for clave in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        lista = metricas.get(clave)
        if not isinstance(lista, list):
            continue
        validas = [m for m in lista if isinstance(m, dict) and isinstance(m.get("cvssData"), dict)]
        validas.sort(key=lambda m: m.get("type") != "Primary")
        for m in validas:
            datos = m["cvssData"]
            punt = datos.get("baseScore")
            grav = _texto(datos.get("baseSeverity"), 20) or _texto(m.get("baseSeverity"), 20)
            if isinstance(punt, (int, float)) and not isinstance(punt, bool) and 0 <= punt <= 10:
                return (grav.upper() if grav else None), float(punt)
    return None, None


def extraer(elemento: Any) -> tuple[tuple, list[tuple]] | None:
    """Un elemento de 'vulnerabilities' -> (fila de cve, filas de afecta). None si no tiene un identificador válido."""
    cve = elemento.get("cve") if isinstance(elemento, dict) else None
    if not isinstance(cve, dict) or not isinstance(cve.get("id"), str) or not RE_CVE.match(cve["id"]):
        return None
    cid = cve["id"]
    gravedad, puntuacion = _gravedad(cve.get("metrics"))
    fila = (cid, _texto(cve.get("published"), 40), _texto(cve.get("lastModified"), 40), _texto(cve.get("vulnStatus"), 40),
            gravedad, puntuacion)
    criterios: set[tuple] = set()
    configuraciones = cve.get("configurations")
    for conf in (configuraciones if isinstance(configuraciones, list) else []):
        nodos = conf.get("nodes") if isinstance(conf, dict) else None
        if not isinstance(nodos, list):
            continue
        # Operador AND entre nodos: el producto solo es vulnerable en combinación con otro (p. ej. sobre cierto sistema).
        condicional = int(str(conf.get("operator", "")).upper() == "AND" and len(nodos) > 1)
        for nodo in nodos:
            if not isinstance(nodo, dict) or nodo.get("negate") is True or not isinstance(nodo.get("cpeMatch"), list):
                continue
            for m in nodo["cpeMatch"]:
                if not isinstance(m, dict) or m.get("vulnerable") is not True:
                    continue
                cpe = partir_cpe(m.get("criteria"))
                if cpe is None:
                    continue
                criterios.add((cid, *cpe, _texto(m.get("versionStartIncluding")), _texto(m.get("versionStartExcluding")),
                               _texto(m.get("versionEndIncluding")), _texto(m.get("versionEndExcluding")), condicional))
    return fila, sorted(criterios, key=repr)


def guardar(con: sqlite3.Connection, elementos: Iterable[Any]) -> int:
    """Guarda (o sustituye) las vulnerabilidades de una página. Devuelve cuántas eran válidas. No hace commit."""
    n = 0
    for el in elementos:
        r = extraer(el)
        if r is None:
            continue
        fila, criterios = r
        con.execute("INSERT OR REPLACE INTO cve (id, publicado, modificado, estado, gravedad, puntuacion) VALUES (?,?,?,?,?,?)", fila)
        con.execute("DELETE FROM afecta WHERE cve_id = ?", (fila[0],))
        con.executemany("INSERT INTO afecta VALUES (?,?,?,?,?,?,?,?,?,?,?)", criterios)
        n += 1
    return n


# ---------------------------------------------------------------- red

def _abrir_url(url: str, cabeceras: dict[str, str]) -> bytes:
    """Petición GET real. Solo admite la dirección de la API de la NVD."""
    if not url.startswith(URL_API + "?"):
        raise ErrorNvd("dirección no permitida")
    pet = urllib.request.Request(url, headers={**cabeceras, "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(pet, timeout=TIEMPO_PETICION) as resp:
        datos = resp.read(MAX_RESPUESTA + 1)
        if resp.headers.get("Content-Encoding", "").lower() == "gzip":
            datos = gzip.decompress(datos)
    if len(datos) > MAX_RESPUESTA:
        raise ErrorNvd("respuesta demasiado grande")
    return datos


def _fecha(texto: str) -> datetime:
    f = datetime.fromisoformat(texto.replace("Z", "+00:00"))
    return f if f.tzinfo else f.replace(tzinfo=timezone.utc)


def _iso(f: datetime) -> str:
    return f.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _para_api(f: datetime) -> str:
    return f.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


class _Cliente:
    def __init__(self, abrir: Abrir, dormir: Callable[[float], None], clave_api: str | None):
        self.abrir, self.dormir = abrir, dormir
        self.cabeceras = {"User-Agent": AGENTE, **({"apiKey": clave_api} if clave_api else {})}
        self.pausa = PAUSA_CON_CLAVE if clave_api else PAUSA_SIN_CLAVE
        self.peticiones = 0

    def pedir(self, **parametros: Any) -> dict[str, Any]:
        """Una página de la API, con pausa entre peticiones y reintentos. Lanza ErrorNvd si no hay forma."""
        url = URL_API + "?" + urllib.parse.urlencode(parametros)
        ultimo = ""
        for intento in range(REINTENTOS):
            if self.peticiones:
                self.dormir(self.pausa if intento == 0 else ESPERA_REINTENTO * intento)
            self.peticiones += 1
            try:
                raw = json.loads(self.abrir(url, self.cabeceras))
            except urllib.error.HTTPError as e:
                ultimo = f"HTTP {e.code}"
                if e.code in (400, 404):  # petición mal formada: reintentar no sirve
                    break
                continue
            except (OSError, ValueError, ErrorNvd, http.client.HTTPException, EOFError, zlib.error) as e:
                # red, tiempo de espera, conexión cortada a mitad de respuesta, compresión o JSON no válidos
                ultimo = str(e) or type(e).__name__
                continue
            if (isinstance(raw, dict) and isinstance(raw.get("vulnerabilities"), list)
                    and isinstance(raw.get("totalResults"), int) and not isinstance(raw["totalResults"], bool)
                    and raw["totalResults"] >= 0):
                return raw
            ultimo = "respuesta con formato inesperado"
        raise ErrorNvd(f"la NVD no ha respondido correctamente ({ultimo})")


@dataclass(frozen=True)
class Resumen:
    modo: str  # "completa" o "incremental"
    peticiones: int
    vulnerabilidades: int  # entradas guardadas o sustituidas en esta ejecución
    hasta: str  # fecha hasta la que la copia queda al día


def actualizar(con: sqlite3.Connection, *, abrir: Abrir = _abrir_url, dormir: Callable[[float], None] = time.sleep,
               ahora: Callable[[], datetime] = lambda: datetime.now(timezone.utc), clave_api: str | None = None,
               progreso: Callable[[int, int], None] = lambda hechas, total: None) -> Resumen:
    """Descarga completa la primera vez (o la reanuda); después, solo lo modificado desde la última actualización."""
    cli = _Cliente(abrir, dormir, clave_api)
    guardadas = 0
    ultima = _meta(con, "ultima_actualizacion")
    if ultima is None:
        modo = "completa"
        inicio = _meta(con, "completa_inicio")
        if inicio is None:
            inicio = _iso(ahora())
            _poner_meta(con, "completa_inicio", inicio)
            _poner_meta(con, "completa_indice", "0")
            con.commit()
        indice = int(_meta(con, "completa_indice") or "0")
        while True:
            pag = cli.pedir(resultsPerPage=POR_PAGINA, startIndex=indice)
            guardadas += guardar(con, pag["vulnerabilities"])
            indice += len(pag["vulnerabilities"])
            _poner_meta(con, "completa_indice", str(indice))
            con.commit()  # cada página queda guardada: si se corta, se reanuda desde aquí
            progreso(min(indice, pag["totalResults"]), pag["totalResults"])
            if not pag["vulnerabilities"] or indice >= pag["totalResults"]:
                break
        # La copia está al día hasta el momento en que EMPEZÓ la descarga: lo modificado mientras tanto
        # lo recoge la siguiente actualización incremental.
        _poner_meta(con, "ultima_actualizacion", inicio)
        _poner_meta(con, "completa_inicio", None)
        _poner_meta(con, "completa_indice", None)
        con.commit()
        hasta = inicio
    else:
        modo = "incremental"
        desde, fin = _fecha(ultima), ahora()
        while desde < fin:
            tope = min(fin, desde + timedelta(days=VENTANA_DIAS))
            indice = 0
            while True:
                pag = cli.pedir(resultsPerPage=POR_PAGINA, startIndex=indice,
                                lastModStartDate=_para_api(desde), lastModEndDate=_para_api(tope))
                guardadas += guardar(con, pag["vulnerabilities"])
                indice += len(pag["vulnerabilities"])
                progreso(min(indice, pag["totalResults"]), pag["totalResults"])
                if not pag["vulnerabilities"] or indice >= pag["totalResults"]:
                    break
            _poner_meta(con, "ultima_actualizacion", _iso(tope))
            con.commit()  # una ventana entera o nada
            desde = tope
        hasta = _meta(con, "ultima_actualizacion") or ultima
    return Resumen(modo, cli.peticiones, guardadas, hasta)


def novedades(con: sqlite3.Connection, *, abrir: Abrir = _abrir_url, dormir: Callable[[float], None] = time.sleep,
              ahora: Callable[[], datetime] = lambda: datetime.now(timezone.utc), clave_api: str | None = None) -> int:
    """Cuántas entradas de la NVD se han añadido o modificado desde la última actualización local, sin descargarlas."""
    ultima = _meta(con, "ultima_actualizacion")
    if ultima is None:
        raise ErrorNvd("todavía no hay una copia local completa")
    cli = _Cliente(abrir, dormir, clave_api)
    total, desde, fin = 0, _fecha(ultima), ahora()
    while desde < fin:
        tope = min(fin, desde + timedelta(days=VENTANA_DIAS))
        total += cli.pedir(resultsPerPage=1, startIndex=0, lastModStartDate=_para_api(desde),
                           lastModEndDate=_para_api(tope))["totalResults"]
        desde = tope
    return total
