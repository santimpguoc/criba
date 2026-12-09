"""Contacto de divulgación de vulnerabilidades (control C08): busca el fichero security.txt del fabricante.

El RFC 9116 define un fichero de texto en una ubicación convencional del sitio del fabricante con un contacto para
comunicar vulnerabilidades. CRIBA lo busca en `https://<dominio>/.well-known/security.txt` y, si no, en
`https://<dominio>/security.txt`. Garantías:

- Solo se conecta al dominio del fabricante que el operador ha registrado en el dispositivo. No envía nada del
  dispositivo: solo pide un fichero público.
- Solo peticiones GET por HTTPS con verificación de certificado. Sigue redirecciones (hasta 3) solo si se quedan en el mismo dominio o un subdominio y en HTTPS (p. ej. el dominio raíz que redirige a www); nunca a otro dominio ni a HTTP.
- Del fichero solo se leen los nombres de campo del RFC 9116 (Contact, Expires, Encryption, Policy...), no su valor
  completo salvo el del contacto, con límites de tamaño.

Esto NO demuestra que exista una política de divulgación ni que se atienda: solo la presencia de un contacto en la
ubicación convencional. La matriz lo marca como comprobación externa; lo que falte queda como evidencia documental.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

FORMATO = "criba-security-txt/1"
RUTAS = ("/.well-known/security.txt", "/security.txt")  # orden del RFC 9116
TIEMPO = 10.0
MAX_REDIR = 3  # redirecciones seguidas (p. ej. dominio raíz -> www), solo dentro del mismo dominio y por HTTPS
MAX_CUERPO = 256 * 1024
MAX_VALOR = 500
RE_DOMINIO = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
RE_CAMPO = re.compile(r"^([A-Za-z-]+):\s*(.*)$")
CAMPOS_RFC = ("contact", "expires", "encryption", "acknowledgments", "preferred-languages", "canonical", "policy", "hiring")
RESULTADOS = frozenset({"encontrado", "no_encontrado", "sin_respuesta", "error_conexion", "error_tls", "dominio_invalido"})


def normalizar_dominio(dominio: str) -> str | None:
    """Deja solo el nombre de dominio (sin esquema, ruta ni usuario). None si no es un dominio válido."""
    d = dominio.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split("@")[-1].split(":")[0]
    return d if d and RE_DOMINIO.match(d) else None


@dataclass(frozen=True)
class ResultadoSecurityTxt:
    dominio: str
    fecha: str
    resultado: str  # uno de RESULTADOS
    url: str | None = None          # dirección donde se encontró
    codigo: int | None = None
    campos: tuple[str, ...] = ()     # nombres de campo del RFC 9116 presentes
    contactos: tuple[str, ...] = ()  # valores de los campos Contact
    expira: str | None = None        # valor del campo Expires, si está

    @property
    def encontrado(self) -> bool:
        return self.resultado == "encontrado"

    @property
    def tiene_contacto(self) -> bool:
        return self.encontrado and bool(self.contactos)


def _conexion(dominio: str, tiempo: float):
    ctx = ssl.create_default_context()
    return http.client.HTTPSConnection(dominio, timeout=tiempo, context=ctx)


def _en_ambito(host: str, base: str) -> bool:
    """El host de una redirección pertenece al dominio del fabricante (él mismo o un subdominio)."""
    host = host.lower()
    return host == base or host.endswith("." + base)


def _destino_redireccion(location: str, host_actual: str, base: str) -> tuple[str, str] | None:
    """(host, ruta) a seguir tras una redirección, o None si no se sigue (otro dominio, no HTTPS, mal formada)."""
    if not location:
        return None
    try:
        u = urlsplit(location.strip())
    except ValueError:
        return None
    if not u.scheme and not u.netloc:  # redirección relativa: mismo host
        return (host_actual, location if location.startswith("/") else "/" + location)
    if u.scheme.lower() != "https":  # no se sigue a HTTP
        return None
    host = (u.hostname or "").lower()
    if not host or not _en_ambito(host, base):
        return None
    return (host, (u.path or "/") + (("?" + u.query) if u.query else ""))


def _pedir(dominio: str, ruta: str, tiempo: float, conexion: Callable[..., Any]) -> tuple[str, int | None, str, str]:
    """Pide la ruta siguiendo redirecciones dentro del dominio. Devuelve (resultado, codigo, cuerpo, url_final)."""
    host, camino = dominio, ruta
    for _ in range(MAX_REDIR + 1):
        try:
            con = conexion(host, tiempo)
        except ssl.SSLError:
            return "error_tls", None, "", f"https://{host}{camino}"
        except (OSError, ValueError):
            return "error_conexion", None, "", f"https://{host}{camino}"
        try:
            try:
                con.request("GET", camino, headers={"User-Agent": "CRIBA (auditoria propia)", "Connection": "close"})
                resp = con.getresponse()
                codigo = resp.status
                location = resp.getheader("Location")
                cuerpo = resp.read(MAX_CUERPO) if codigo == 200 else b""
            except ssl.SSLError:
                return "error_tls", None, "", f"https://{host}{camino}"
            except (http.client.HTTPException, OSError):
                return "sin_respuesta", None, "", f"https://{host}{camino}"
        finally:
            try:
                con.close()
            except OSError:
                pass
        url = f"https://{host}{camino}"
        if codigo in (301, 302, 303, 307, 308):
            destino = _destino_redireccion(location or "", host, dominio)
            if destino is None:
                return "no_200", codigo, "", url  # redirección fuera del dominio o no HTTPS: no se sigue
            host, camino = destino
            continue
        texto = cuerpo.decode("utf-8", "replace") if codigo == 200 else ""
        return ("200" if codigo == 200 else "no_200"), codigo, texto, url
    return "no_200", None, "", f"https://{host}{camino}"  # demasiadas redirecciones


def interpretar(texto: str) -> tuple[tuple[str, ...], tuple[str, ...], str | None]:
    """Nombres de campo RFC 9116 presentes, valores de Contact y valor de Expires. Solo el principio del fichero."""
    campos: list[str] = []
    contactos: list[str] = []
    expira = None
    for linea in texto[:MAX_CUERPO].splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#"):
            continue
        m = RE_CAMPO.match(linea)
        if not m:
            continue
        nombre, valor = m.group(1).lower(), m.group(2).strip()[:MAX_VALOR]
        if nombre in CAMPOS_RFC and nombre not in campos:
            campos.append(nombre)
        if nombre == "contact" and valor and valor not in contactos:
            contactos.append(valor)
        elif nombre == "expires" and expira is None and valor:
            expira = valor
    return tuple(campos), tuple(contactos), expira


def comprobar(dominio: str, *, tiempo: float = TIEMPO, conexion: Callable[..., Any] = _conexion) -> ResultadoSecurityTxt:
    """Busca el security.txt del dominio. Nunca lanza por fallos de red."""
    fecha = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    normal = normalizar_dominio(dominio)
    if normal is None:
        return ResultadoSecurityTxt(dominio, fecha, "dominio_invalido")
    ultimo = ("no_encontrado", None)
    for ruta in RUTAS:
        resultado, codigo, texto, url = _pedir(normal, ruta, tiempo, conexion)
        if resultado == "200":
            campos, contactos, expira = interpretar(texto)
            if campos:  # un 200 solo es un security.txt si tiene de verdad campos del RFC 9116 (no una página HTML)
                return ResultadoSecurityTxt(normal, fecha, "encontrado", url, codigo, campos, contactos, expira)
            ultimo = ("no_encontrado", codigo)
        elif resultado == "no_200":
            ultimo = ("no_encontrado", codigo)
        else:  # error_tls, error_conexion, sin_respuesta: el dominio no responde, no se insiste con la segunda ruta
            return ResultadoSecurityTxt(normal, fecha, resultado, None, codigo)
    return ResultadoSecurityTxt(normal, fecha, ultimo[0], None, ultimo[1])


# ---------------------------------------------------------------- fichero security_txt.json

def a_json(r: ResultadoSecurityTxt) -> str:
    return json.dumps({
        "formato": FORMATO, "dominio": r.dominio, "fecha": r.fecha, "resultado": r.resultado, "url": r.url,
        "codigo": r.codigo, "campos": list(r.campos), "contactos": list(r.contactos), "expira": r.expira,
    }, ensure_ascii=False, indent=2)


def leer_json(texto: str) -> ResultadoSecurityTxt:
    try:
        raw = json.loads(texto)
    except json.JSONDecodeError as e:
        raise ValueError(f"security_txt.json no válido: {e}") from e
    if not isinstance(raw, dict) or raw.get("formato") != FORMATO:
        raise ValueError(f"security_txt.json no válido: se esperaba el formato {FORMATO}")
    if not isinstance(raw.get("dominio"), str) or not isinstance(raw.get("fecha"), str) or raw.get("resultado") not in RESULTADOS:
        raise ValueError("security_txt.json no válido: faltan 'dominio', 'fecha' o 'resultado'")
    for clave in ("campos", "contactos"):
        if not isinstance(raw.get(clave), list) or not all(isinstance(x, str) for x in raw[clave]):
            raise ValueError(f"security_txt.json no válido: '{clave}' debe ser una lista de textos")
    cod = raw.get("codigo")
    if not (cod is None or (isinstance(cod, int) and not isinstance(cod, bool) and 100 <= cod <= 599)):
        raise ValueError("security_txt.json no válido: 'codigo' mal formado")
    if not (raw.get("url") is None or isinstance(raw["url"], str)) or not (raw.get("expira") is None or isinstance(raw["expira"], str)):
        raise ValueError("security_txt.json no válido: 'url' o 'expira' mal formados")
    return ResultadoSecurityTxt(raw["dominio"], raw["fecha"], raw["resultado"], raw.get("url"), cod,
                                tuple(raw["campos"]), tuple(raw["contactos"]), raw.get("expira"))


def leer_fichero_security_txt(ruta: str | Path) -> ResultadoSecurityTxt:
    return leer_json(Path(ruta).read_text(encoding="utf-8"))


def guardar(r: ResultadoSecurityTxt, destino: Path) -> None:
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.write_text(a_json(r), encoding="utf-8")
    os.replace(tmp, destino)
