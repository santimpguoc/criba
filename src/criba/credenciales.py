"""Prueba de credenciales por defecto (control C03).

Es una prueba INTRUSIVA: intenta iniciar sesión de verdad en el dispositivo con una lista corta y versionada de pares
usuario/contraseña muy conocidos, un intento por par y con pausa entre intentos. No es fuerza bruta. Garantías:

- Solo se ejecuta con la opción --credentials de `analyze` y con una confirmación propia; nunca por defecto.
- Solo contra la IP del dispositivo registrado y los puertos donde el escaneo TCP identificó un servicio con
  mecanismo de autenticación conocido (ahora SSH y FTP).
- Un intento por par, con pausa. Si el servicio empieza a bloquear o deja de responder, se anota y no se insiste.

El resultado se guarda en `credenciales.json` con un formato propio de CRIBA, independiente del motor de prueba. Así
un segundo motor (p. ej. paramiko para SSH) produce el mismo fichero y el evaluador no sabe cuál se usó. Nunca se
guarda ninguna contraseña aceptada en claro fuera de ese fichero del propio dispositivo (que no se sube al repositorio).

SUPOSICIONES a verificar con un escaneo real: formato XML de los scripts ssh-brute y ftp-brute de Nmap, y que
brute.mode=creds prueba exactamente un par por línea del fichero de credenciales.
"""

from __future__ import annotations

import json
import re
import os
import tempfile
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import yaml

from .escaneo import Escaneo, resumir_puertos

FORMATO = "criba-credenciales/1"
PAUSA_POR_DEFECTO = 3.0  # segundos entre intentos
MAX_PARES = 50  # tope de seguridad del catálogo: una lista más larga se parecería a un ataque
SERVICIOS_SOPORTADOS = ("ssh", "ftp")
SCRIPT_DE = {"ssh": "ssh-brute", "ftp": "ftp-brute"}
RESULTADOS = frozenset({"respondio", "sin_respuesta", "bloqueo", "error"})
# Nmap escribe el número de intentos en el texto del script ("Performed 5 guesses in 8 seconds").
RE_INTENTOS = re.compile(r"performed\s+(\d+)\s+guess", re.IGNORECASE)
# Marcas en la salida de Nmap que sugieren bloqueo o rechazo de la conexión (heurística, a revisar con el director).
MARCAS_BLOQUEO = ("too many", "locked", "lockout", "connection refused", "unable to connect", "timeout")


class CatalogoCredencialesInvalido(ValueError):
    pass


# ---------------------------------------------------------------- catálogo

@dataclass(frozen=True)
class CatalogoCredenciales:
    nombre: str
    version: str
    fecha: str
    estado: str
    fuente: str
    pares: tuple[tuple[str, str], ...]  # (usuario, contraseña)

    @property
    def etiqueta(self) -> str:
        return f"{self.nombre}@{self.version} ({self.estado})"


def _validar_catalogo(raw: Any, origen: str) -> CatalogoCredenciales:
    if not isinstance(raw, dict):
        raise CatalogoCredencialesInvalido(f"{origen}: no es un mapa YAML")
    for campo in ("nombre", "version", "fecha", "estado", "fuente", "pares"):
        if not raw.get(campo):
            raise CatalogoCredencialesInvalido(f"{origen}: falta '{campo}'")
    if not isinstance(raw["pares"], list):
        raise CatalogoCredencialesInvalido(f"{origen}: 'pares' debe ser una lista")
    pares: list[tuple[str, str]] = []
    for i, p in enumerate(raw["pares"]):
        # La contraseña puede ser vacía (cuenta sin contraseña), pero debe estar la clave; el usuario no puede faltar.
        ok = isinstance(p, dict) and isinstance(p.get("usuario"), str) and p["usuario"] \
            and isinstance(p.get("contrasena"), str) and "\n" not in p["usuario"] + p["contrasena"] \
            and "/" not in p["usuario"]
        if not ok:
            raise CatalogoCredencialesInvalido(f"{origen}: pares[{i}] necesita 'usuario' (sin '/') y 'contrasena'")
        par = (p["usuario"], p["contrasena"])
        if par not in pares:
            pares.append(par)
    if not pares:
        raise CatalogoCredencialesInvalido(f"{origen}: no hay ningún par")
    if len(pares) > MAX_PARES:
        raise CatalogoCredencialesInvalido(f"{origen}: demasiados pares ({len(pares)} > {MAX_PARES}); no es fuerza bruta")
    return CatalogoCredenciales(str(raw["nombre"]), str(raw["version"]), str(raw["fecha"]), str(raw["estado"]),
                                str(raw["fuente"]), tuple(pares))


def cargar_catalogo_credenciales(directorio_catalogos: str | Path) -> CatalogoCredenciales | None:
    """Lee `<directorio>/credenciales/pares_comunes.yaml`. Devuelve None si el fichero no existe."""
    ruta = Path(directorio_catalogos) / "credenciales" / "pares_comunes.yaml"
    if not ruta.is_file():
        return None
    try:
        return _validar_catalogo(yaml.safe_load(ruta.read_text(encoding="utf-8")), str(ruta))
    except yaml.YAMLError as e:
        raise CatalogoCredencialesInvalido(f"{ruta}: YAML no válido: {e}") from e


# ---------------------------------------------------------------- resultado

@dataclass(frozen=True)
class ResultadoServicio:
    numero: int
    servicio: str
    resultado: str  # uno de RESULTADOS
    pares_probados: int
    aceptados: tuple[tuple[str, str], ...]  # pares aceptados (usuario, contraseña)

    @property
    def respondio(self) -> bool:
        return self.resultado == "respondio"

    @property
    def bloqueo(self) -> bool:
        return self.resultado == "bloqueo"

    @property
    def acepta_defecto(self) -> bool:
        return self.respondio and bool(self.aceptados)


@dataclass(frozen=True)
class EscaneoCredenciales:
    objetivo: str
    fecha: str
    motor: str
    catalogo: str
    pausa: float
    servicios: tuple[ResultadoServicio, ...]

    def servicio(self, numero: int) -> ResultadoServicio | None:
        return next((s for s in self.servicios if s.numero == numero), None)


def servicios_credenciales_de(esc: Escaneo | None) -> list[tuple[int, str]]:
    """Puertos TCP abiertos con un servicio identificado cuyo mecanismo de autenticación CRIBA sabe probar."""
    res = []
    for p in (esc.abiertos if esc is not None else ()):
        serv = (p.servicio or "").lower()
        if p.protocolo == "tcp" and p.identificado and serv in SERVICIOS_SOPORTADOS:
            res.append((p.numero, serv))
    return sorted(res)


# ---------------------------------------------------------------- motores de prueba

class MotorCredenciales(ABC):
    """Interfaz de un motor de prueba. Un motor recibe los servicios y la lista de pares y devuelve el resultado.
    El evaluador no sabe qué motor se usó: todos producen el mismo `EscaneoCredenciales`."""

    nombre: str

    @abstractmethod
    def probar(self, ip: str, servicios: list[tuple[int, str]], catalogo: CatalogoCredenciales, *,
               pausa: float) -> EscaneoCredenciales:
        ...


def _ahora() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class MotorNmap(MotorCredenciales):
    """Motor basado en los scripts ssh-brute y ftp-brute de Nmap, limitados a un intento por par con pausa
    (brute.mode=creds, brute.threads=1, brute.delay, brute.retries=0). Es el motor por defecto: no añade dependencias."""

    nombre = "nmap"

    def __init__(self, nmap: str = "nmap",
                 ejecutor: Callable[..., Any] | None = None, tiempo_maximo: int | None = None):
        self.nmap = nmap
        self.tiempo_maximo = tiempo_maximo
        if ejecutor is None:
            import subprocess
            ejecutor = subprocess.run
        self.ejecutor = ejecutor

    def comando(self, ip: str, puertos: frozenset[int], credfile: str, salida_xml: str, pausa: float) -> list[str]:
        scripts = ",".join(sorted(set(SCRIPT_DE.values())))
        args = (f"brute.mode=creds,brute.credfile={credfile},brute.threads=1,"
                f"brute.delay={pausa}s,brute.retries=0,brute.firstonly=false")
        return [self.nmap, "-sT", "--unprivileged", "-sV", "-p", resumir_puertos(puertos), "--script", scripts,
                "--script-args", args, "-T2", "-oX", salida_xml, ip]

    def probar(self, ip, servicios, catalogo, *, pausa=PAUSA_POR_DEFECTO) -> EscaneoCredenciales:
        puertos = frozenset(n for n, _ in servicios)
        with tempfile.TemporaryDirectory() as tmp:
            credfile = Path(tmp) / "pares.txt"
            # Fichero de credenciales de Nmap (modo creds): un par "usuario/contraseña" por línea.
            credfile.write_text("".join(f"{u}/{c}\n" for u, c in catalogo.pares), encoding="utf-8")
            salida = Path(tmp) / "cred.xml"
            orden = self.comando(ip, puertos, str(credfile), str(salida), pausa)
            try:
                self.ejecutor(orden, shell=False, timeout=self.tiempo_maximo)
            except Exception as e:  # noqa: BLE001 - cualquier fallo del proceso se refleja como error del servicio
                return EscaneoCredenciales(ip, _ahora(), self.nombre, catalogo.etiqueta, pausa, tuple(
                    ResultadoServicio(n, s, "error", 0, ()) for n, s in servicios))
            resultados = _interpretar_xml(salida.read_text(encoding="utf-8") if salida.is_file() else "", servicios,
                                          len(catalogo.pares))
        return EscaneoCredenciales(ip, _ahora(), self.nombre, catalogo.etiqueta, pausa, resultados)


def _interpretar_xml(texto: str, servicios: list[tuple[int, str]], total_pares: int) -> tuple[ResultadoServicio, ...]:
    """Lee la salida de los scripts brute. Cada servicio esperado se busca por su puerto; lo que no aparece es 'error'."""
    por_puerto: dict[int, ET.Element] = {}
    if texto.strip():
        try:
            raiz = ET.fromstring(texto)
        except ET.ParseError:
            raiz = None
        for p in (raiz.iter("port") if raiz is not None else ()):
            por_puerto[int(p.get("portid", "0"))] = p
    res = []
    for numero, servicio in servicios:
        res.append(_resultado_puerto(por_puerto.get(numero), numero, servicio, total_pares))
    return tuple(res)


def _resultado_puerto(port: ET.Element | None, numero: int, servicio: str, total_pares: int) -> ResultadoServicio:
    if port is None:
        return ResultadoServicio(numero, servicio, "error", 0, ())
    script = next((s for s in port.findall("script") if s.get("id") == SCRIPT_DE.get(servicio)), None)
    if script is None:
        # El puerto respondió al escaneo pero el script no llegó a correr (no es el servicio esperado, u otro motivo).
        return ResultadoServicio(numero, servicio, "error", 0, ())
    texto_salida = script.get("output") or ""
    salida = texto_salida.lower()
    aceptados: list[tuple[str, str]] = []
    guesses = None
    for tabla in script.findall("table"):
        clave = tabla.get("key")
        if clave == "Accounts":
            for cuenta in tabla.findall("table"):
                campos = {e.get("key"): (e.text or "") for e in cuenta.findall("elem")}
                if "valid" in (campos.get("state") or "").lower() and campos.get("username") is not None:
                    aceptados.append((campos.get("username", ""), campos.get("password", "")))
        elif clave == "Statistics":
            for e in tabla.findall("elem"):
                if e.get("key") == "guesses" and (e.text or "").isdigit():
                    guesses = int(e.text)
    if guesses is None:  # formato habitual: el número va en el texto, no en una tabla
        m = RE_INTENTOS.search(texto_salida)
        if m:
            guesses = int(m.group(1))
    bloqueo = any(m in salida for m in MARCAS_BLOQUEO) or (guesses is not None and guesses < total_pares and not aceptados)
    if aceptados:
        resultado = "respondio"
    elif bloqueo:
        resultado = "bloqueo"
    elif guesses is not None:
        resultado = "respondio"
    else:
        resultado = "error"
    return ResultadoServicio(numero, servicio, resultado, guesses if guesses is not None else 0,
                             tuple(dict.fromkeys(aceptados)))


# ---------------------------------------------------------------- fichero credenciales.json

def a_json(e: EscaneoCredenciales) -> str:
    return json.dumps({
        "formato": FORMATO, "objetivo": e.objetivo, "fecha": e.fecha, "motor": e.motor, "catalogo": e.catalogo,
        "pausa_segundos": e.pausa,
        "servicios": [{
            "puerto": s.numero, "servicio": s.servicio, "resultado": s.resultado, "pares_probados": s.pares_probados,
            "aceptados": [{"usuario": u, "contrasena": c} for u, c in s.aceptados],
        } for s in e.servicios],
    }, ensure_ascii=False, indent=2)


def _entero(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def leer_json(texto: str) -> EscaneoCredenciales:
    try:
        raw = json.loads(texto)
    except json.JSONDecodeError as e:
        raise ValueError(f"credenciales.json no válido: {e}") from e
    if not isinstance(raw, dict) or raw.get("formato") != FORMATO:
        raise ValueError(f"credenciales.json no válido: se esperaba el formato {FORMATO}")
    for campo in ("objetivo", "fecha", "motor", "catalogo"):
        if not isinstance(raw.get(campo), str):
            raise ValueError(f"credenciales.json no válido: falta '{campo}'")
    if not isinstance(raw.get("pausa_segundos"), (int, float)) or isinstance(raw["pausa_segundos"], bool) \
            or not isinstance(raw.get("servicios"), list):
        raise ValueError("credenciales.json no válido: 'pausa_segundos' o 'servicios' mal formados")
    servicios: list[ResultadoServicio] = []
    for s in raw["servicios"]:
        aceptados = s.get("aceptados") if isinstance(s, dict) else None
        ok = (isinstance(s, dict) and _entero(s.get("puerto")) and 1 <= s["puerto"] <= 65535
              and isinstance(s.get("servicio"), str) and s.get("resultado") in RESULTADOS
              and _entero(s.get("pares_probados")) and isinstance(aceptados, list))
        if ok:
            pares = []
            for a in aceptados:
                if not (isinstance(a, dict) and isinstance(a.get("usuario"), str) and isinstance(a.get("contrasena"), str)):
                    ok = False
                    break
                pares.append((a["usuario"], a["contrasena"]))
        if not ok or (s["resultado"] != "respondio" and aceptados):
            raise ValueError("credenciales.json no válido: servicio mal formado")
        servicios.append(ResultadoServicio(s["puerto"], s["servicio"], s["resultado"], s["pares_probados"], tuple(pares)))
    return EscaneoCredenciales(raw["objetivo"], raw["fecha"], raw["motor"], raw["catalogo"],
                               float(raw["pausa_segundos"]), tuple(servicios))


def leer_fichero_credenciales(ruta: str | Path) -> EscaneoCredenciales:
    return leer_json(Path(ruta).read_text(encoding="utf-8"))


def guardar(e: EscaneoCredenciales, destino: Path) -> None:
    """Escribe en un temporal y renombra, para no dejar nunca un fichero a medias."""
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.write_text(a_json(e), encoding="utf-8")
    os.replace(tmp, destino)
