"""Informe de un dispositivo: JSON (para procesar) y HTML (para leer).

El informe separa lo evaluado de lo que todavía no tiene evaluador: un control sin evaluador NO recibe estado,
porque ninguno de los cinco estados describe "no se ha intentado".
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any

from .dispositivo import Dispositivo
from .estados import ESTADOS_VALIDOS
from .evaluadores import EVALUADORES, Contexto, evaluar_control
from .matriz import Matriz

AVISO = (
    "«Cumple» solo se emite con evidencia positiva observada. Los controles que solo detectan incumplimientos "
    "(credenciales por defecto, versiones vulnerables conocidas) y los documentales o manuales no pueden dar «cumple» "
    "desde este análisis: lo aportado se registra como evidencia aportada, no como cumplimiento."
)

ETIQUETAS = {
    "cumple": "Cumple",
    "no_cumple": "No cumple",
    "sin_evidencia_suficiente": "Sin evidencia suficiente",
    "no_verificable": "No verificable",
    "requiere_evidencia_documental": "Requiere evidencia documental",
}
ORDEN_ESTADOS = ["no_cumple", "sin_evidencia_suficiente", "requiere_evidencia_documental", "no_verificable", "cumple"]


def construir_informe(matriz: Matriz, dispositivo: Dispositivo, ctx: Contexto, ahora: datetime | None = None) -> dict[str, Any]:
    ahora = ahora or datetime.now(timezone.utc)
    controles: list[dict[str, Any]] = []
    pendientes: list[dict[str, str]] = []
    for cid in sorted(matriz.controles):
        c = matriz.controles[cid]
        if cid not in EVALUADORES:
            pendientes.append({"control": cid, "titulo": c.titulo, "tipo_verificacion": c.tipo_verificacion})
            continue
        r = evaluar_control(matriz, cid, ctx)
        controles.append({
            "control": cid,
            "titulo": c.titulo,
            "tipo_verificacion": c.tipo_verificacion,
            "prioridad_brecha": c.prioridad,
            "estado": r.resultado.estado.value,
            "regla": r.resultado.regla,
            "motivo": r.resultado.motivo,
            "precondiciones_fallidas": list(r.resultado.precondiciones_fallidas),
            "evidencia": r.evidencia,
        })
    resumen = {e: 0 for e in sorted(ESTADOS_VALIDOS)}
    for c in controles:
        resumen[c["estado"]] += 1
    return {
        "generado_utc": ahora.replace(microsecond=0).isoformat(),
        "version_matriz": matriz.version,
        "dispositivo": {"id": dispositivo.id, "nombre": dispositivo.nombre, "ip": dispositivo.ip, "tipo": dispositivo.tipo},
        "escaneos": {"tcp": ctx.tcp is not None, "udp": ctx.udp is not None},
        "cobertura": {"evaluados": len(controles), "total": len(matriz.controles)},
        "resumen": resumen,
        "controles": controles,
        "sin_evaluador": pendientes,
        "aviso": AVISO,
    }


def _e(x: Any) -> str:
    return html.escape(str(x))


def _evidencia_html(ev: Any) -> str:
    if isinstance(ev, dict):
        filas = "".join(f"<tr><th>{_e(k)}</th><td>{_evidencia_html(v)}</td></tr>" for k, v in ev.items())
        return f"<table class='ev'>{filas}</table>"
    if isinstance(ev, list):
        return "<br>".join(_e(x) for x in ev) or "—"
    return _e(ev)


def a_html(inf: dict[str, Any]) -> str:
    d = inf["dispositivo"]
    resumen = "".join(
        f"<li class='{e}'><b>{inf['resumen'][e]}</b> {_e(ETIQUETAS[e])}</li>" for e in ORDEN_ESTADOS
    )
    filas = []
    for c in sorted(inf["controles"], key=lambda x: (ORDEN_ESTADOS.index(x["estado"]), x["control"])):
        fallidas = f"<p>Precondiciones fallidas: {_e(', '.join(c['precondiciones_fallidas']))}</p>" if c["precondiciones_fallidas"] else ""
        filas.append(
            f"<details class='{c['estado']}'><summary><span class='id'>{_e(c['control'])}</span> {_e(c['titulo'])}"
            f"<span class='est'>{_e(ETIQUETAS[c['estado']])}</span></summary>"
            f"<p>{_e(c['motivo'])} <small>(regla {_e(c['regla'])}; prioridad {_e(c['prioridad_brecha'])}; "
            f"tipo {_e(c['tipo_verificacion'])})</small></p>{fallidas}{_evidencia_html(c['evidencia'])}</details>"
        )
    pend = "".join(f"<li>{_e(p['control'])} — {_e(p['titulo'])}</li>" for p in inf["sin_evaluador"]) or "<li>Ninguno</li>"
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Informe CRIBA — {_e(d['id'])}</title>
<style>
:root{{--fg:#1d2330;--bg:#fff;--mut:#5b6475;--bd:#d9dde5;--no:#b3261e;--sin:#8a6100;--doc:#3b5bdb;--ok:#1b7f3b}}
@media (prefers-color-scheme:dark){{:root{{--fg:#e7eaf0;--bg:#14171f;--mut:#a3abbb;--bd:#2b3140;--no:#ff8a80;--sin:#ffcc66;--doc:#9db4ff;--ok:#7fd99a}}}}
body{{font:16px/1.5 system-ui,sans-serif;color:var(--fg);background:var(--bg);max-width:60rem;margin:0 auto;padding:1rem 16px 3rem}}
h1{{font-size:1.5rem}} .meta,.aviso,small{{color:var(--mut)}} ul.res{{display:flex;flex-wrap:wrap;gap:.5rem;padding:0;list-style:none}}
ul.res li{{border:1px solid var(--bd);border-radius:.4rem;padding:.3rem .7rem}}
details{{border:1px solid var(--bd);border-left-width:.35rem;border-radius:.4rem;margin:.5rem 0;padding:.4rem .8rem}}
details.no_cumple{{border-left-color:var(--no)}} details.sin_evidencia_suficiente{{border-left-color:var(--sin)}}
details.requiere_evidencia_documental{{border-left-color:var(--doc)}} details.cumple{{border-left-color:var(--ok)}}
summary{{cursor:pointer}} .id{{font-weight:600;margin-right:.4rem}} .est{{float:right;font-size:.85rem;color:var(--mut)}}
table.ev{{border-collapse:collapse;font-size:.85rem;margin:.3rem 0}} table.ev th,table.ev td{{border:1px solid var(--bd);padding:.2rem .5rem;text-align:left;vertical-align:top}}
</style></head><body>
<h1>Informe CRIBA — {_e(d['nombre'] or d['id'])}</h1>
<p class="meta">Dispositivo {_e(d['id'])} · {_e(d['ip'])} · {_e(d['tipo'])}<br>Matriz {_e(inf['version_matriz'])} · generado {_e(inf['generado_utc'])} UTC ·
escaneo TCP: {'sí' if inf['escaneos']['tcp'] else 'no'} · UDP: {'sí' if inf['escaneos']['udp'] else 'no'}<br>
Controles evaluados: {inf['cobertura']['evaluados']} de {inf['cobertura']['total']}</p>
<p class="aviso">{_e(inf['aviso'])}</p>
<ul class="res">{resumen}</ul>
{''.join(filas)}
<h2>Controles sin evaluador todavía (sin estado)</h2><ul>{pend}</ul>
</body></html>
"""
