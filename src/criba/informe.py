"""Informe de un dispositivo: JSON (para procesar) y HTML (para leer).

El informe separa lo evaluado de lo que todavía no tiene evaluador: un control sin evaluador NO recibe estado,
porque ninguno de los cinco estados describe "no se ha intentado".
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Mapping

from .dispositivo import Dispositivo
from .estados import ESTADOS_VALIDOS
from .evaluadores import EVALUADORES, Contexto, evaluar_control
from .i18n import idioma_actual, t
from .matriz import Matriz

ORDEN_ESTADOS = ["no_cumple", "sin_evidencia_suficiente", "requiere_evidencia_documental", "no_verificable", "cumple"]


ORDEN_PRIORIDAD = ["alta", "media", "baja"]

# Barra de filtros y ordenación del HTML. Sin dependencias externas. Los textos llegan por atributos data-* (ver a_html),
# nunca fijos aquí. Sin JavaScript el informe se ve completo: la barra está oculta (`hidden`) hasta que este script la activa.
JS_FILTROS = """
(function () {
  var barra = document.getElementById('filtros');
  var cont = document.getElementById('controles');
  if (!barra || !cont) { return; }
  var tarjetas = Array.prototype.slice.call(cont.querySelectorAll('details.ctl'));
  var f = {estado: '', prioridad: '', tipo: '', cra: '', texto: ''};
  var orden = document.getElementById('f-orden');
  var cuenta = document.getElementById('f-cuenta');
  var vacio = document.getElementById('f-vacio');
  function aplicar() {
    var n = 0, t = f.texto.toLowerCase();
    tarjetas.forEach(function (c) {
      var ok = (!f.estado || c.dataset.estado === f.estado) &&
               (!f.prioridad || c.dataset.prioridad === f.prioridad) &&
               (!f.tipo || c.dataset.tipo === f.tipo) &&
               (!f.cra || (' ' + c.dataset.cra + ' ').indexOf(' ' + f.cra + ' ') >= 0) &&
               (!t || c.dataset.buscar.indexOf(t) >= 0);
      c.hidden = !ok;
      if (ok) { n++; }
    });
    cuenta.textContent = cuenta.dataset.plantilla.replace('{n}', n).replace('{total}', tarjetas.length);
    vacio.hidden = n !== 0;
    Array.prototype.forEach.call(document.querySelectorAll('ul.res li[data-estado]'), function (li) {
      li.classList.toggle('activo', li.dataset.estado === f.estado);
    });
  }
  function ordenar() {
    var clave = orden.value;
    var rango = {control: null, estado: 'rangoEstado', prioridad: 'rangoPrioridad', tipo: 'tipo'}[clave];
    tarjetas.slice().sort(function (a, b) {
      var x = rango ? a.dataset[rango] : '', y = rango ? b.dataset[rango] : '';
      if (rango && rango !== 'tipo') { x = +x; y = +y; }
      if (x < y) { return -1; }
      if (x > y) { return 1; }
      return a.dataset.id < b.dataset.id ? -1 : a.dataset.id > b.dataset.id ? 1 : 0;
    }).forEach(function (c) { cont.appendChild(c); });
  }
  [['f-estado', 'estado'], ['f-prioridad', 'prioridad'], ['f-tipo', 'tipo'], ['f-cra', 'cra']].forEach(function (p) {
    document.getElementById(p[0]).addEventListener('change', function (e) { f[p[1]] = e.target.value; aplicar(); });
  });
  document.getElementById('f-texto').addEventListener('input', function (e) { f.texto = e.target.value; aplicar(); });
  orden.addEventListener('change', ordenar);
  Array.prototype.forEach.call(document.querySelectorAll('ul.res li[data-estado]'), function (li) {
    li.addEventListener('click', function () {
      var v = f.estado === li.dataset.estado ? '' : li.dataset.estado;
      f.estado = v; document.getElementById('f-estado').value = v; aplicar();
    });
  });
  document.getElementById('f-reiniciar').addEventListener('click', function () {
    f = {estado: '', prioridad: '', tipo: '', cra: '', texto: ''};
    Array.prototype.forEach.call(barra.querySelectorAll('select,input'), function (el) { el.value = el === orden ? 'estado' : ''; });
    ordenar(); aplicar();
  });
  barra.hidden = false;
  aplicar();
})();
"""


def construir_informe(matriz: Matriz, dispositivo: Dispositivo, ctx: Contexto, ahora: datetime | None = None,
                      requisitos: Mapping[str, str] | None = None) -> dict[str, Any]:
    """`requisitos`: id de requisito del CRA -> resumen (ver requisitos.py); opcional."""
    ahora = ahora or datetime.now(timezone.utc)
    requisitos = requisitos or {}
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
            "requisitos": {
                "cra": [{"id": i, "resumen": requisitos.get(i, "")} for i in c.requisitos_cra],
                "etsi": list(c.etsi),
                "isvs": list(c.isvs),
            },
            "no_demuestra": c.no_demuestra,
            "estado": r.resultado.estado.value,
            "regla": r.resultado.regla,
            "motivo": t(r.resultado.motivo, **r.resultado.motivo_params),
            "precondiciones_fallidas": list(r.resultado.precondiciones_fallidas),
            "evidencia": r.evidencia,
        })
    resumen = {e: 0 for e in sorted(ESTADOS_VALIDOS)}
    for c in controles:
        resumen[c["estado"]] += 1
    return {
        "generado_utc": ahora.replace(microsecond=0).isoformat(),
        "version_matriz": matriz.version,
        "dispositivo": {
            "id": dispositivo.id, "nombre": dispositivo.nombre, "ip": dispositivo.ip, "tipo": dispositivo.tipo,
            "fabricante": dispositivo.fabricante, "modelo": dispositivo.modelo, "firmware": dispositivo.firmware,
        },
        "escaneos": {"tcp": ctx.tcp is not None, "udp": ctx.udp is not None},
        "cobertura": {"evaluados": len(controles), "total": len(matriz.controles)},
        "resumen": resumen,
        "controles": controles,
        "sin_evaluador": pendientes,
        "no_verificables": [{"ref": n.ref, "aspecto": n.aspecto, "motivo": n.motivo} for n in matriz.no_verificables],
        "idioma": idioma_actual(),
        "aviso": t("report.notice"),
    }


def _requisitos_html(c: dict[str, Any]) -> str:
    r = c.get("requisitos") or {}
    lineas = []
    if r.get("cra"):
        items = "; ".join(f"<b>{_e(x['id'])}</b>" + (f" — {_e(x['resumen'])}" if x["resumen"] else "") for x in r["cra"])
        lineas.append(f"{_e(t('report.req_cra'))}: {items}")
    if r.get("etsi"):
        lineas.append(f"{_e(t('report.req_etsi'))}: {_e(', '.join(r['etsi']))}")
    if r.get("isvs"):
        lineas.append(f"{_e(t('report.req_isvs'))}: {_e(', '.join(r['isvs']))}")
    if c.get("no_demuestra"):
        lineas.append(f"<i>{_e(t('report.not_proven'))}:</i> {_e(c['no_demuestra'])}")
    return f"<p class='req'><small>{'<br>'.join(lineas)}</small></p>" if lineas else ""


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
    nv = inf.get("no_verificables") or []
    resumen = "".join(
        f"<li class='{e}' data-estado='{e}'><b>{inf['resumen'][e]}</b> {_e(t('report.state.' + e))}</li>"
        for e in ORDEN_ESTADOS
        if not (e == "no_verificable" and inf["resumen"][e] == 0 and nv)
    )
    if nv:
        # Ningún control termina en "no verificable": son aspectos del anexo I fuera del alcance, listados aparte.
        resumen += f"<li class='no_verificable'><a href='#no-verificables'>{_e(t('report.not_verifiable_count', n=len(nv)))}</a></li>"
    seccion_nv = (
        f"<h2 id='no-verificables'>{_e(t('report.not_verifiable_title'))}</h2>"
        f"<p>{_e(t('report.not_verifiable_intro'))}</p><ul class='nv'>"
        + "".join(f"<li><b>{_e(n['ref'])}</b> — {_e(n['aspecto'])}<br><small>{_e(n['motivo'])}</small></li>" for n in nv)
        + "</ul>"
    ) if nv else ""
    filas = []
    for c in sorted(inf["controles"], key=lambda x: (ORDEN_ESTADOS.index(x["estado"]), x["control"])):
        cra_ids = " ".join(x["id"] for x in (c.get("requisitos") or {}).get("cra", []))
        prio = c["prioridad_brecha"]
        rango_prio = ORDEN_PRIORIDAD.index(prio) if prio in ORDEN_PRIORIDAD else len(ORDEN_PRIORIDAD)
        buscar = " ".join([c["control"], c["titulo"], cra_ids]).lower()
        fallidas = (
            f"<p>{_e(t('report.failed_preconditions', lista=', '.join(c['precondiciones_fallidas'])))}</p>"
            if c["precondiciones_fallidas"] else ""
        )
        filas.append(
            f"<details class='ctl {c['estado']}' data-id='{_e(c['control'])}' data-estado='{_e(c['estado'])}' "
            f"data-prioridad='{_e(prio)}' data-tipo='{_e(c['tipo_verificacion'])}' data-cra='{_e(cra_ids)}' "
            f"data-rango-estado='{ORDEN_ESTADOS.index(c['estado'])}' data-rango-prioridad='{rango_prio}' "
            f"data-buscar='{_e(buscar)}'><summary><span class='id'>{_e(c['control'])}</span> {_e(c['titulo'])}"
            f"<span class='est'>{_e(t('report.state.' + c['estado']))}</span></summary>"
            f"<p>{_e(c['motivo'])} <small>({_e(t('report.rule'))} {_e(c['regla'])}; {_e(t('report.priority'))} "
            f"{_e(c['prioridad_brecha'])}; {_e(t('report.type'))} {_e(c['tipo_verificacion'])})</small></p>"
            f"{_requisitos_html(c)}{fallidas}{_evidencia_html(c['evidencia'])}</details>"
        )
    pend = "".join(f"<li>{_e(p['control'])} — {_e(p['titulo'])}</li>" for p in inf["sin_evaluador"]) \
        or f"<li>{_e(t('report.none'))}</li>"
    ctls = inf["controles"]
    opcion = lambda valor, texto: f"<option value='{_e(valor)}'>{_e(texto)}</option>"  # noqa: E731
    todos = opcion("", t("report.filter_all"))
    estados = sorted({c["estado"] for c in ctls}, key=ORDEN_ESTADOS.index)
    prioridades = sorted({c["prioridad_brecha"] for c in ctls},
                         key=lambda x: ORDEN_PRIORIDAD.index(x) if x in ORDEN_PRIORIDAD else len(ORDEN_PRIORIDAD))
    tipos = sorted({c["tipo_verificacion"] for c in ctls})
    cras = sorted({x["id"] for c in ctls for x in (c.get("requisitos") or {}).get("cra", [])})
    selector = lambda ident, etiqueta, opciones: (  # noqa: E731
        f"<label>{_e(etiqueta)} <select id='{ident}'>{todos}{''.join(opciones)}</select></label>"
    )
    barra = (
        "<div id='filtros' class='filtros' hidden>"
        + selector("f-estado", t("report.filter_state"), [opcion(e, t("report.state." + e)) for e in estados])
        + selector("f-prioridad", t("report.filter_priority"), [opcion(x, x) for x in prioridades if x])
        + selector("f-tipo", t("report.filter_type"), [opcion(x, x) for x in tipos])
        + selector("f-cra", t("report.filter_req"), [opcion(x, x) for x in cras])
        + f"<label>{_e(t('report.filter_search'))} <input id='f-texto' type='search'></label>"
        + f"<label>{_e(t('report.sort_by'))} <select id='f-orden'>"
        + f"<option value='estado' selected>{_e(t('report.sort_state'))}</option>"
        + f"<option value='control'>{_e(t('report.sort_control'))}</option>"
        + f"<option value='prioridad'>{_e(t('report.sort_priority'))}</option>"
        + f"<option value='tipo'>{_e(t('report.sort_type'))}</option></select></label>"
        + f"<button type='button' id='f-reiniciar'>{_e(t('report.filter_reset'))}</button>"
        + f"<span id='f-cuenta' class='cuenta' aria-live='polite' data-plantilla='{_e(t('report.showing'))}'></span></div>"
    )
    si_no = lambda v: t("report.yes") if v else t("report.no")  # noqa: E731
    titulo = t("report.title")
    partes = [x for x in (d.get("fabricante"), d.get("modelo")) if x]
    if d.get("firmware"):
        partes.append(f"{t('report.firmware')} {d['firmware']}")
    ficha = _e(" · ".join(partes)) + "<br>" if partes else ""
    return f"""<!doctype html>
<html lang="{_e(inf.get('idioma', 'es'))}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(titulo)} — {_e(d['id'])}</title>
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
.filtros{{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:end;margin:.8rem 0;padding:.6rem .8rem;border:1px solid var(--bd);border-radius:.4rem}}
.filtros label{{display:flex;flex-direction:column;font-size:.8rem;color:var(--mut)}} .filtros select,.filtros input,.filtros button{{font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--bd);border-radius:.3rem;padding:.25rem .4rem}}
.cuenta{{margin-left:auto;font-size:.85rem;color:var(--mut)}} ul.res li[data-estado]{{cursor:pointer}} ul.res li.activo{{outline:2px solid var(--doc)}}
details[hidden],.filtros[hidden]{{display:none}} p.req{{margin:.3rem 0}} ul.nv li{{margin:.3rem 0}}
@media print{{.filtros{{display:none}}}}
table.ev{{border-collapse:collapse;font-size:.85rem;margin:.3rem 0}} table.ev th,table.ev td{{border:1px solid var(--bd);padding:.2rem .5rem;text-align:left;vertical-align:top}}
</style></head><body>
<h1>{_e(titulo)} — {_e(d['nombre'] or d['id'])}</h1>
<p class="meta">{_e(t('report.device'))} {_e(d['id'])} · {_e(d['ip'])} · {_e(d['tipo'])}<br>{ficha}{_e(t('report.matrix'))} {_e(inf['version_matriz'])} · {_e(t('report.generated'))} {_e(inf['generado_utc'])} UTC ·
{_e(t('report.tcp_scan'))}: {_e(si_no(inf['escaneos']['tcp']))} · {_e(t('report.udp_scan'))}: {_e(si_no(inf['escaneos']['udp']))}<br>
{_e(t('report.evaluated', n=inf['cobertura']['evaluados'], total=inf['cobertura']['total']))}</p>
<p class="aviso">{_e(inf['aviso'])}</p>
<ul class="res">{resumen}</ul>
{barra}
<div id="controles">{''.join(filas)}</div>
<p id="f-vacio" hidden>{_e(t('report.no_match'))}</p>
{seccion_nv}
<h2>{_e(t('report.no_evaluator'))}</h2><ul>{pend}</ul>
<script>{JS_FILTROS}</script>
</body></html>
"""
