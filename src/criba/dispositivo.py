"""Carpeta de un dispositivo bajo prueba: `dispositivos/<id>/`.

  dispositivo.yaml   id, nombre, ip, tipo, fabricante, modelo, firmware, notas
  tcp.xml, udp.xml   salidas de Nmap (-oX), si existen
  ssh.xml            algoritmos SSH (scripts de Nmap), si el TCP detectó SSH
  tls.xml            versiones y cifrados TLS (script de Nmap), si el TCP detectó interfaz web con TLS
  banners.xml        banners y cabeceras de los servicios abiertos (scripts de Nmap)
  credenciales.json  resultado de la prueba de credenciales por defecto (C03), solo si se pidió
  vulners.xml        comparación opcional en línea con vulners.com (C07), solo si se pidió
  http.json          sondeo de rutas de administración de CRIBA, si el TCP detectó interfaz web
  mqtt.json          sondeo MQTT de CRIBA (conexión anónima), si el TCP detectó MQTT
  captura.pcap(ng)   captura de tráfico que aporta el operador (C13 y C18); CRIBA solo la lee
  captura.json       metadatos extraídos de la captura (destinos, puertos, cifrado, volumen), sin contenido
  aportaciones.yaml  lo aportado por el fabricante o anotado por el operador (ver documental.py)
  informe.json/html  generados por `python -m criba informe`

Solo se aceptan IP privadas: CRIBA se usa contra dispositivos propios en redes de pruebas.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from .escaneo import leer_fichero_nmap
from .i18n import t
from .evaluadores import Contexto
from .banners import CatalogoPatrones, leer_fichero_banners
from .mqtt import leer_fichero_mqtt
from .credenciales import CatalogoCredenciales, leer_fichero_credenciales
from .seguridad_txt import leer_fichero_security_txt
from .captura import leer_fichero_captura
from .vulnerabilidades import consultar_fichero
from .vulners import leer_fichero_vulners
from .rutas import CatalogoRutas, leer_fichero_http
from .ssh import CatalogoSsh, leer_fichero_ssh
from .tls import CatalogoTls, leer_fichero_tls

RE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")

# Campo de la línea de órdenes (inglés) -> clave en dispositivo.yaml. El id no se puede cambiar.
CAMPOS_EDITABLES = {
    "name": "nombre", "type": "tipo", "ip": "ip", "manufacturer": "fabricante",
    "model": "modelo", "firmware": "firmware", "notes": "notas", "domain": "dominio",
}

class DispositivoInvalido(ValueError):
    pass


@dataclass(frozen=True)
class Dispositivo:
    id: str
    nombre: str
    ip: str
    tipo: str
    notas: str
    ruta: Path
    fabricante: str = ""
    modelo: str = ""
    firmware: str = ""
    dominio: str = ""  # dominio del fabricante, para C08 (security.txt)

    @property
    def ruta_tcp(self) -> Path:
        return self.ruta / "tcp.xml"

    @property
    def ruta_udp(self) -> Path:
        return self.ruta / "udp.xml"

    @property
    def ruta_ssh(self) -> Path:
        return self.ruta / "ssh.xml"

    @property
    def ruta_mqtt(self) -> Path:
        return self.ruta / "mqtt.json"

    @property
    def ruta_tls(self) -> Path:
        return self.ruta / "tls.xml"

    @property
    def ruta_banners(self) -> Path:
        return self.ruta / "banners.xml"

    @property
    def ruta_vulners(self) -> Path:
        return self.ruta / "vulners.xml"

    @property
    def ruta_credenciales(self) -> Path:
        return self.ruta / "credenciales.json"

    @property
    def ruta_http(self) -> Path:
        return self.ruta / "http.json"

    @property
    def ruta_security_txt(self) -> Path:
        return self.ruta / "security_txt.json"

    @property
    def ruta_captura(self) -> Path:
        """Artefacto de metadatos de la captura (lo genera CRIBA a partir del pcap del operador)."""
        return self.ruta / "captura.json"

    def ruta_pcap(self) -> Path | None:
        """Localiza el pcap aportado por el operador en la carpeta del dispositivo, o None.

        Prioridad: captura.pcapng, captura.pcap; en su defecto, el primer *.pcapng o *.pcap por orden alfabético."""
        for nombre in ("captura.pcapng", "captura.pcap"):
            c = self.ruta / nombre
            if c.is_file():
                return c
        for patron in ("*.pcapng", "*.pcap"):
            encontrados = sorted(self.ruta.glob(patron))
            if encontrados:
                return encontrados[0]
        return None


def validar_ip_privada(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError as e:
        raise DispositivoInvalido(t("dev.bad_ip", ip=ip)) from e
    if not a.is_private or a.is_unspecified or a.is_multicast:
        raise DispositivoInvalido(t("dev.not_private", ip=a))
    return str(a)


def _guardar(d: Dispositivo) -> None:
    meta = {
        "id": d.id, "nombre": d.nombre, "ip": d.ip, "tipo": d.tipo, "fabricante": d.fabricante,
        "modelo": d.modelo, "firmware": d.firmware, "dominio": d.dominio, "notas": d.notas,
    }
    f = d.ruta / "dispositivo.yaml"
    tmp = f.with_name(f.name + ".tmp")
    tmp.write_text(yaml.safe_dump(meta, allow_unicode=True, sort_keys=False), encoding="utf-8")
    os.replace(tmp, f)


def crear_dispositivo(raiz: str | Path, id_: str, ip: str, nombre: str, tipo: str = "", notas: str = "",
                      fabricante: str = "", modelo: str = "", firmware: str = "", dominio: str = "") -> Dispositivo:
    if not RE_ID.match(id_):
        raise DispositivoInvalido(t("dev.bad_id"))
    ip = validar_ip_privada(ip)
    ruta = Path(raiz) / id_
    if ruta.exists():
        raise DispositivoInvalido(t("dev.exists", ruta=ruta))
    ruta.mkdir(parents=True)
    d = Dispositivo(id_, nombre, ip, tipo, notas, ruta, fabricante, modelo, firmware, dominio)
    _guardar(d)
    (ruta / "aportaciones.yaml").write_text(t("dev.template"), encoding="utf-8")
    return d


def actualizar_dispositivo(ruta: str | Path, campo: str, valor: str) -> tuple[Dispositivo, bool]:
    """Cambia un campo. Devuelve (dispositivo, ip_cambiada). `campo` es el nombre de la línea de órdenes (inglés)."""
    if campo not in CAMPOS_EDITABLES:
        raise DispositivoInvalido(t("dev.bad_field", campo=campo, campos=", ".join(CAMPOS_EDITABLES)))
    d = cargar_dispositivo(ruta)
    clave = CAMPOS_EDITABLES[campo]
    if clave == "ip":
        valor = validar_ip_privada(valor)
    nuevo = replace(d, **{clave: valor})
    _guardar(nuevo)
    return nuevo, clave == "ip" and valor != d.ip


def listar_dispositivos(raiz: str | Path) -> tuple[list[Dispositivo], list[str]]:
    """Dispositivos registrados en `raiz` y, aparte, los errores de las carpetas que no se pudieron leer."""
    raiz = Path(raiz)
    ok: list[Dispositivo] = []
    errores: list[str] = []
    if not raiz.is_dir():
        return ok, errores
    for sub in sorted(p for p in raiz.iterdir() if p.is_dir()):
        if not (sub / "dispositivo.yaml").is_file():
            continue
        try:
            ok.append(cargar_dispositivo(sub))
        except DispositivoInvalido as e:
            errores.append(str(e))
    return ok, errores


def eliminar_dispositivo(ruta: str | Path) -> None:
    """Borra la carpeta de un dispositivo (con sus escaneos e informes). Solo si contiene un dispositivo.yaml válido."""
    d = cargar_dispositivo(ruta)
    shutil.rmtree(d.ruta)


def cargar_dispositivo(ruta: str | Path) -> Dispositivo:
    ruta = Path(ruta)
    f = ruta / "dispositivo.yaml"
    if not f.is_file():
        raise DispositivoInvalido(t("dev.missing", ruta=f))
    try:
        raw = yaml.safe_load(f.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise DispositivoInvalido(t("dev.yaml_invalid", ruta=f, msg=e)) from e
    if not isinstance(raw, dict) or not RE_ID.match(str(raw.get("id", ""))):
        raise DispositivoInvalido(t("dev.no_id", ruta=f))
    return Dispositivo(
        id=str(raw["id"]),
        nombre=str(raw.get("nombre", "")),
        ip=validar_ip_privada(str(raw.get("ip", ""))),
        tipo=str(raw.get("tipo", "")),
        notas=str(raw.get("notas", "")),
        ruta=ruta,
        fabricante=str(raw.get("fabricante", "")),
        modelo=str(raw.get("modelo", "")),
        firmware=str(raw.get("firmware", "")),
        dominio=str(raw.get("dominio", "")),
    )


def cargar_aportaciones(ruta: str | Path) -> dict[str, Any]:
    f = Path(ruta) / "aportaciones.yaml"
    if not f.is_file():
        return {}
    try:
        raw = yaml.safe_load(f.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise DispositivoInvalido(t("dev.yaml_invalid", ruta=f, msg=e)) from e
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise DispositivoInvalido(t("dev.must_be_map", ruta=f))
    return raw


def contexto_de(dispositivo: Dispositivo, catalogos, algoritmos_ssh: CatalogoSsh | None = None,
                rutas_admin: CatalogoRutas | None = None, catalogo_tls: CatalogoTls | None = None,
                patrones: CatalogoPatrones | None = None, catalogo_credenciales: CatalogoCredenciales | None = None, nvd_ruta: Path | None = None,
                equivalencias: dict | None = None, ahora=None) -> Contexto:
    tcp = leer_fichero_nmap(str(dispositivo.ruta_tcp)) if dispositivo.ruta_tcp.is_file() else None
    return Contexto(
        tcp=tcp,
        udp=leer_fichero_nmap(str(dispositivo.ruta_udp)) if dispositivo.ruta_udp.is_file() else None,
        catalogos=catalogos,
        aportaciones=cargar_aportaciones(dispositivo.ruta),
        ssh=leer_fichero_ssh(dispositivo.ruta_ssh) if dispositivo.ruta_ssh.is_file() else None,
        algoritmos_ssh=algoritmos_ssh,
        mqtt=leer_fichero_mqtt(dispositivo.ruta_mqtt) if dispositivo.ruta_mqtt.is_file() else None,
        http=leer_fichero_http(dispositivo.ruta_http) if dispositivo.ruta_http.is_file() else None,
        rutas_admin=rutas_admin,
        tls=leer_fichero_tls(dispositivo.ruta_tls) if dispositivo.ruta_tls.is_file() else None,
        catalogo_tls=catalogo_tls,
        banners=leer_fichero_banners(dispositivo.ruta_banners) if dispositivo.ruta_banners.is_file() else None,
        patrones=patrones,
        vulners=leer_fichero_vulners(dispositivo.ruta_vulners) if dispositivo.ruta_vulners.is_file() else None,
        credenciales=leer_fichero_credenciales(dispositivo.ruta_credenciales) if dispositivo.ruta_credenciales.is_file() else None,
        catalogo_credenciales=catalogo_credenciales,
        dominio_fabricante=dispositivo.dominio,
        security_txt=leer_fichero_security_txt(dispositivo.ruta_security_txt) if dispositivo.ruta_security_txt.is_file() else None,
        captura=leer_fichero_captura(dispositivo.ruta_captura) if dispositivo.ruta_captura.is_file() else None,
        vulns=consultar_fichero(nvd_ruta, tcp, equivalencias or {}, ahora) if nvd_ruta is not None and tcp is not None else None,
    )
