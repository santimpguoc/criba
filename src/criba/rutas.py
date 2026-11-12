"""Sondeo de rutas de administración (control C05): peticiones HTTP sin autenticación a una lista versionada de rutas.

Lo hace CRIBA directamente (biblioteca estándar, sin Nmap). Garantías:

- Solo contra la IP del dispositivo registrado y los puertos donde el escaneo TCP identificó una interfaz web.
- Solo peticiones GET, sin credenciales, sin cookies y sin seguir redirecciones. No se envía ningún formulario.
- Una petición por ruta del catálogo y una más a una ruta inventada (para detectar servidores que responden 200 a todo).
- Las respuestas son entradas no fiables: del cuerpo solo se mira si hay un campo de contraseña, con límite de tamaño,
  y no se guarda. En `http.json` solo quedan códigos y clasificaciones, nunca contenido del dispositivo.

Clasificación de cada respuesta (interpretación de la matriz, a revisar con el director):
  protegida        401, 403, redirección a una dirección de inicio de sesión, o página con campo de contraseña
  accesible        2xx con contenido y sin campo de contraseña: la ruta responde sin autenticar
  no_existe        404 o 410
  redirige_https   redirección al mismo dispositivo por HTTPS, en un puerto web que también se sondea
  no_interpretable el resto (errores del servidor, otras redirecciones, otros códigos)
  sin_respuesta    no hubo respuesta HTTP válida
Si la ruta inventada también resulta "accesible", el servidor responde 200 a cualquier cosa y sus "accesible" no
significan nada: pasan a no_interpretable.

SUPOSICIONES a verificar con dispositivos reales: nombres de servicio de Nmap para interfaces web y la heurística de
página de inicio de sesión (campo de contraseña en el HTML; las aplicaciones que lo generan con JavaScript no se detectan).
"""

from __future__ import annotations

import fnmatch
import http.client
import json
import os
import re
import secrets
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

import yaml

from .escaneo import Escaneo

FORMATO = "criba-http/1"
SERVICIOS_WEB = ("http", "https", "http-*", "https-*")
SERVICIOS_WEB_TLS = ("https", "https-*")
PUERTOS_HABITUALES = {80: False, 443: True, 8080: False, 8443: True}  # puerto -> va sobre TLS
TIEMPO_POR_PETICION = 5.0
MAX_CUERPO = 256 * 1024  # bytes del cuerpo que se examinan
MAX_FALLOS_SEGUIDOS = 3  # peticiones sin respuesta seguidas tras las que se abandona el puerto
AGENTE = "CRIBA (auditoria propia)"
PISTAS_LOGIN = ("login", "logon", "signin", "sign-in", "sign_in", "auth", "session", "sso")
CAMPO_CONTRASENA = re.compile(rb"<input\b[^>]*\btype\s*=\s*[\"']?password", re.IGNORECASE)

RESULTADOS = frozenset({"respuesta", "sin_respuesta", "error_conexion", "error_tls", "respuesta_invalida"})
REDIRECCIONES = frozenset({"login", "https", "otra"})


class CatalogoRutasInvalido(ValueError):
    pass


# ---------------------------------------------------------------- catálogo de rutas

@dataclass(frozen=True)
class CatalogoRutas:
    nombre: str
    version: str
    fecha: str
    estado: str
    fuente: str
    rutas: tuple[str, ...]
    portadas: frozenset[str]  # rutas que no son de administración por sí mismas (p. ej. "/")


def _ruta_valida(r: Any) -> bool:
    return isinstance(r, str) and r.startswith("/") and r.isascii() and r.isprintable() and not any(c in r for c in " #?\\")


def _validar_catalogo(raw: Any, origen: str) -> CatalogoRutas:
    if not isinstance(raw, dict):
        raise CatalogoRutasInvalido(f"{origen}: no es un mapa YAML")
    for campo in ("nombre", "version", "fecha", "estado", "fuente", "rutas"):
        if not raw.get(campo):
            raise CatalogoRutasInvalido(f"{origen}: falta '{campo}'")
    if not isinstance(raw["rutas"], list):
        raise CatalogoRutasInvalido(f"{origen}: 'rutas' debe ser una lista")
    rutas: list[str] = []
    portadas: set[str] = set()
    for i, e in enumerate(raw["rutas"]):
        if not isinstance(e, dict) or not _ruta_valida(e.get("ruta")) or not isinstance(e.get("portada", False), bool):
            raise CatalogoRutasInvalido(f"{origen}: rutas[{i}] necesita 'ruta' (empieza por /, sin espacios, ? ni #)")
        if e["ruta"] in rutas:
            raise CatalogoRutasInvalido(f"{origen}: ruta repetida '{e['ruta']}'")
        rutas.append(e["ruta"])
        if e.get("portada", False):
            portadas.add(e["ruta"])
    return CatalogoRutas(str(raw["nombre"]), str(raw["version"]), str(raw["fecha"]), str(raw["estado"]),
                         str(raw["fuente"]), tuple(rutas), frozenset(portadas))


def cargar_catalogo_rutas(directorio_catalogos: str | Path) -> CatalogoRutas | None:
    """Lee `<directorio>/http/rutas_admin.yaml`. Devuelve None si el fichero no existe."""
    ruta = Path(directorio_catalogos) / "http" / "rutas_admin.yaml"
    if not ruta.is_file():
        return None
    try:
        return _validar_catalogo(yaml.safe_load(ruta.read_text(encoding="utf-8")), str(ruta))
    except yaml.YAMLError as e:
        raise CatalogoRutasInvalido(f"{ruta}: YAML no válido: {e}") from e


# ---------------------------------------------------------------- resultado

@dataclass(frozen=True)
class RutaSondeada:
    ruta: str
    resultado: str  # uno de RESULTADOS
    codigo: int | None = None
    redireccion: str | None = None  # uno de REDIRECCIONES, si la respuesta es una redirección con Location
    campo_contrasena: bool = False  # el cuerpo contiene un campo de contraseña

    @property
    def clase(self) -> str:
        if self.resultado != "respuesta" or self.codigo is None:
            return "sin_respuesta"
        c = self.codigo
        if c in (401, 403) or self.redireccion == "login":
            return "protegida"
        if 300 <= c < 400:
            return "redirige_https" if self.redireccion == "https" else "no_interpretable"
        if c in (404, 410):
            return "no_existe"
        if 200 <= c < 300:
            if self.campo_contrasena:
                return "protegida"
            return "accesible" if c != 204 else "no_interpretable"
        return "no_interpretable"


@dataclass(frozen=True)
class PuertoWeb:
    numero: int
    tls: bool
    control: RutaSondeada  # petición a una ruta inventada
    rutas: tuple[RutaSondeada, ...]

    @property
    def responde_200_a_todo(self) -> bool:
        return self.control.clase == "accesible"

    def clase_de(self, r: RutaSondeada) -> str:
        """Clase de la ruta teniendo en cuenta la petición de control."""
        if r.clase == "accesible" and (self.responde_200_a_todo or self.control.clase == "sin_respuesta"):
            return "no_interpretable"
        return r.clase

    def ruta(self, ruta: str) -> RutaSondeada | None:
        return next((r for r in self.rutas if r.ruta == ruta), None)


@dataclass(frozen=True)
class SondeoHttp:
    objetivo: str
    fecha: str
    catalogo: str  # nombre@versión de la lista de rutas usada
    puertos: tuple[PuertoWeb, ...]

    def puerto(self, numero: int) -> PuertoWeb | None:
        return next((p for p in self.puertos if p.numero == numero), None)


def _es(servicio: str, patrones: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(servicio, patron) for patron in patrones)


def puertos_web_de(esc: Escaneo | None) -> dict[int, bool]:
    """Puertos TCP abiertos que hay que sondear -> si van sobre TLS. Los que Nmap identificó (con sondeo) como web y
    los puertos web habituales que Nmap no supo identificar (la respuesta HTTP es la que confirma que hay interfaz)."""
    res: dict[int, bool] = {}
    for p in (esc.abiertos if esc is not None else ()):
        if p.protocolo != "tcp":
            continue
        serv = (p.servicio or "").lower()
        tunel = (p.tunel or "").lower() == "ssl"
        if p.identificado and _es(serv, SERVICIOS_WEB):
            res[p.numero] = _es(serv, SERVICIOS_WEB_TLS) or tunel
        elif not p.identificado and p.numero in PUERTOS_HABITUALES:
            res[p.numero] = PUERTOS_HABITUALES[p.numero] or tunel
    return res


# ---------------------------------------------------------------- sondeo

def _conexion(ip: str, puerto: int, tls: bool, tiempo: float):
    if tls:
        # Se evalúa la autenticación, no el certificado (eso es de C04): no se valida el certificado.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection(ip, puerto, timeout=tiempo, context=ctx)
    return http.client.HTTPConnection(ip, puerto, timeout=tiempo)


def clasificar_redireccion(location: str | None, ip: str, puerto: int, tls: bool, puertos: Mapping[int, bool]) -> str | None:
    """'login', 'https' (mismo dispositivo, puerto web con TLS que también se sondea) u 'otra'. None si no hay Location."""
    if not location:
        return None
    try:
        u = urlsplit(location.strip())
        destino_puerto = u.port
    except ValueError:
        return "otra"
    host = (u.hostname or "").lower()
    if host and host != ip.lower():
        return "otra"  # fuera del dispositivo: no se interpreta
    if any(pista in (u.path + "?" + u.query).lower() for pista in PISTAS_LOGIN):
        return "login"
    if u.scheme.lower() == "https" and host and not tls:
        destino = destino_puerto or 443
        if puertos.get(destino) is True:
            return "https"
    return "otra"


def pedir(ip: str, puerto: int, tls: bool, ruta: str, puertos: Mapping[int, bool], *,
          tiempo: float = TIEMPO_POR_PETICION, conexion: Callable[..., Any] = _conexion) -> RutaSondeada:
    """Un GET sin credenciales. Nunca lanza por fallos de red."""
    try:
        con = conexion(ip, puerto, tls, tiempo)
    except (OSError, ssl.SSLError):
        return RutaSondeada(ruta, "error_conexion")
    try:
        try:
            con.request("GET", ruta, headers={"User-Agent": AGENTE, "Accept": "*/*", "Connection": "close"})
            resp = con.getresponse()
            codigo = resp.status
            location = resp.getheader("Location")
            cuerpo = resp.read(MAX_CUERPO) if 200 <= codigo < 300 else b""
        except ssl.SSLError:
            return RutaSondeada(ruta, "error_tls")
        except TimeoutError:
            return RutaSondeada(ruta, "sin_respuesta")
        except http.client.HTTPException:
            return RutaSondeada(ruta, "respuesta_invalida")
        except ConnectionRefusedError:
            return RutaSondeada(ruta, "error_conexion")
        except OSError:
            return RutaSondeada(ruta, "sin_respuesta")
        if not isinstance(codigo, int) or not 100 <= codigo <= 599:
            return RutaSondeada(ruta, "respuesta_invalida")
        red = clasificar_redireccion(location, ip, puerto, tls, puertos) if 300 <= codigo < 400 else None
        return RutaSondeada(ruta, "respuesta", codigo, red, bool(CAMPO_CONTRASENA.search(cuerpo)))
    finally:
        try:
            con.close()
        except OSError:
            pass


def sondear(ip: str, puertos: Mapping[int, bool], catalogo: CatalogoRutas, *, tiempo: float = TIEMPO_POR_PETICION,
            conexion: Callable[..., Any] = _conexion) -> SondeoHttp:
    """Sondea cada puerto web (número -> va sobre TLS) con las rutas del catálogo."""
    fecha = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    res: list[PuertoWeb] = []
    for n in sorted(puertos):
        tls = puertos[n]
        fallos = 0

        def una(ruta: str) -> RutaSondeada:
            nonlocal fallos
            if fallos >= MAX_FALLOS_SEGUIDOS:
                return RutaSondeada(ruta, "sin_respuesta")  # puerto abandonado: no se insiste
            r = pedir(ip, n, tls, ruta, puertos, tiempo=tiempo, conexion=conexion)
            fallos = fallos + 1 if r.resultado != "respuesta" else 0
            return r

        control = una("/criba-" + secrets.token_hex(8))
        res.append(PuertoWeb(n, tls, control, tuple(una(r) for r in catalogo.rutas)))
    return SondeoHttp(ip, fecha, f"{catalogo.nombre}@{catalogo.version}", tuple(res))


# ---------------------------------------------------------------- fichero http.json

def _ruta_a_dict(r: RutaSondeada) -> dict[str, Any]:
    return {"ruta": r.ruta, "resultado": r.resultado, "codigo": r.codigo, "redireccion": r.redireccion,
            "campo_contrasena": r.campo_contrasena}


def a_json(s: SondeoHttp) -> str:
    return json.dumps({
        "formato": FORMATO, "objetivo": s.objetivo, "fecha": s.fecha, "catalogo": s.catalogo,
        "puertos": [{"puerto": p.numero, "tls": p.tls, "control": _ruta_a_dict(p.control),
                     "rutas": [_ruta_a_dict(r) for r in p.rutas]} for p in s.puertos],
    }, ensure_ascii=False, indent=2)


def _leer_ruta(d: Any) -> RutaSondeada:
    ok = (
        isinstance(d, dict) and _ruta_valida(d.get("ruta")) and d.get("resultado") in RESULTADOS
        and isinstance(d.get("campo_contrasena"), bool)
        and (d.get("redireccion") is None or d.get("redireccion") in REDIRECCIONES)
    )
    if ok:
        c = d.get("codigo")
        if d["resultado"] == "respuesta":
            ok = isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599
            ok = ok and (d.get("redireccion") is None or 300 <= c < 400)
        else:
            ok = c is None and d.get("redireccion") is None and d["campo_contrasena"] is False
    if not ok:
        raise ValueError("http.json no válido: ruta mal formada")
    return RutaSondeada(d["ruta"], d["resultado"], d.get("codigo"), d.get("redireccion"), d["campo_contrasena"])


def leer_json(texto: str) -> SondeoHttp:
    """Interpreta un http.json. Lanza ValueError si no es válido."""
    try:
        raw = json.loads(texto)
    except json.JSONDecodeError as e:
        raise ValueError(f"http.json no válido: {e}") from e
    if not isinstance(raw, dict) or raw.get("formato") != FORMATO:
        raise ValueError(f"http.json no válido: se esperaba el formato {FORMATO}")
    if not all(isinstance(raw.get(k), str) for k in ("objetivo", "fecha", "catalogo")) or not isinstance(raw.get("puertos"), list):
        raise ValueError("http.json no válido: faltan 'objetivo', 'fecha', 'catalogo' o 'puertos'")
    puertos: list[PuertoWeb] = []
    for p in raw["puertos"]:
        n = p.get("puerto") if isinstance(p, dict) else None
        if (not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 65535 or not isinstance(p.get("tls"), bool)
                or not isinstance(p.get("rutas"), list)):
            raise ValueError("http.json no válido: puerto mal formado")
        puertos.append(PuertoWeb(n, p["tls"], _leer_ruta(p.get("control")), tuple(_leer_ruta(r) for r in p["rutas"])))
    return SondeoHttp(raw["objetivo"], raw["fecha"], raw["catalogo"], tuple(puertos))


def leer_fichero_http(ruta: str | Path) -> SondeoHttp:
    return leer_json(Path(ruta).read_text(encoding="utf-8"))


def guardar(s: SondeoHttp, destino: Path) -> None:
    """Escribe en un temporal y renombra, para no dejar nunca un fichero a medias."""
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.write_text(a_json(s), encoding="utf-8")
    os.replace(tmp, destino)
