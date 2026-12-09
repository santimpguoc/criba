import itertools
import unittest
from pathlib import Path

from criba.estados import Estado
from criba.matriz import cargar_matriz
from criba.motor import Senales, evaluar

RUTA = Path(__file__).resolve().parents[1] / "matriz" / "criba_matriz_v0.3.yaml"
M = cargar_matriz(RUTA)


def pre(cid, ok=True, falla=()):
    """Precondiciones del control: todas a `ok`, salvo las de `falla` que se invierten."""
    return {i: (ok if i not in falla else not ok) for i in M.ids_precondiciones_de(M.controles[cid])}


def ev(cid, **kw):
    return evaluar(M, cid, Senales(**kw))


class ReglasDelMotorTest(unittest.TestCase):
    # ---- C01: control automático que puede demostrar cumplimiento
    def test_c01_cumple_con_evidencia_positiva(self):
        r = ev("CRIBA-C01", precondiciones=pre("CRIBA-C01"), evidencia_positiva=True)
        self.assertEqual((r.estado, r.regla), (Estado.CUMPLE, "3"))

    def test_c01_incumplimiento_gana_aunque_el_escaneo_sea_parcial(self):
        p = pre("CRIBA-C01", falla=("PRE-ESCANEO-TCP-COMPLETO",))
        r = ev("CRIBA-C01", precondiciones=p, incumplimiento=True)
        self.assertEqual((r.estado, r.regla), (Estado.NO_CUMPLE, "1"))
        self.assertEqual(r.precondiciones_fallidas, ("PRE-ESCANEO-TCP-COMPLETO",))

    def test_c01_precondicion_fallida_sin_incumplimiento_es_sin_evidencia(self):
        p = pre("CRIBA-C01", falla=("PRE-ESCANEO-SERVICIOS-IDENTIFICADOS",))
        r = ev("CRIBA-C01", precondiciones=p, evidencia_positiva=True)
        self.assertEqual((r.estado, r.regla), (Estado.SIN_EVIDENCIA_SUFICIENTE, "2"))

    def test_precondicion_que_falta_cuenta_como_no_cumplida(self):
        r = ev("CRIBA-C01", precondiciones={}, evidencia_positiva=True)
        self.assertEqual(r.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)

    # ---- servicio ausente (regla 0)
    def test_c04_sin_interfaz_web_y_escaneo_valido_cumple(self):
        p = {i: True for i in M.ids_comunes_de(M.controles["CRIBA-C04"])}
        r = ev("CRIBA-C04", precondiciones=p, servicio_presente=False)
        self.assertEqual((r.estado, r.regla), (Estado.CUMPLE, "0"))

    def test_c04_sin_interfaz_web_con_escaneo_parcial_no_cumple_por_ausencia(self):
        p = {i: True for i in M.ids_comunes_de(M.controles["CRIBA-C04"])}
        p["PRE-ESCANEO-TCP-COMPLETO"] = False
        r = ev("CRIBA-C04", precondiciones=p, servicio_presente=False)
        self.assertEqual(r.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)
        self.assertNotEqual(r.regla, "0")

    # ---- C03: solo detecta incumplimiento
    def test_c03_acepta_un_par_no_cumple(self):
        r = ev("CRIBA-C03", precondiciones=pre("CRIBA-C03"), incumplimiento=True)
        self.assertEqual(r.estado, Estado.NO_CUMPLE)

    def test_c03_rechaza_todos_los_pares_es_sin_evidencia_nunca_cumple(self):
        for positiva in (False, True):
            r = ev("CRIBA-C03", precondiciones=pre("CRIBA-C03"), evidencia_positiva=positiva)
            self.assertEqual((r.estado, r.regla), (Estado.SIN_EVIDENCIA_SUFICIENTE, "4"))

    def test_c03_servicio_ausente_es_sin_evidencia(self):
        p = {i: True for i in M.ids_comunes_de(M.controles["CRIBA-C03"])}
        r = ev("CRIBA-C03", precondiciones=p, servicio_presente=False)
        self.assertEqual((r.estado, r.regla), (Estado.SIN_EVIDENCIA_SUFICIENTE, "0"))

    # ---- reglas de entrada (E)
    def test_c02_sin_lista_declarada_solo_emite_inventario(self):
        r = ev("CRIBA-C02", precondiciones=pre("CRIBA-C02"), evidencia_positiva=True)
        self.assertEqual((r.estado, r.regla), (Estado.REQUIERE_EVIDENCIA_DOCUMENTAL, "E"))

    def test_c02_con_lista_y_servicio_no_declarado_no_cumple(self):
        r = ev(
            "CRIBA-C02",
            precondiciones=pre("CRIBA-C02"),
            incumplimiento=True,
            entradas={"lista_servicios_declarados": ["https"]},
        )
        self.assertEqual((r.estado, r.regla), (Estado.NO_CUMPLE, "1"))

    def test_c02_con_lista_y_todo_declarado_cumple(self):
        r = ev(
            "CRIBA-C02",
            precondiciones=pre("CRIBA-C02"),
            evidencia_positiva=True,
            entradas={"lista_servicios_declarados": ["https"]},
        )
        self.assertEqual(r.estado, Estado.CUMPLE)

    def test_c13_declaracion_de_sin_mecanismo_de_actualizacion(self):
        r = ev("CRIBA-C13", precondiciones=pre("CRIBA-C13", ok=False), entradas={"sin_mecanismo_de_actualizacion": True})
        self.assertEqual((r.estado, r.regla), (Estado.REQUIERE_EVIDENCIA_DOCUMENTAL, "E"))

    def test_c13_ventana_sin_trafico_de_actualizacion_es_sin_evidencia(self):
        p = pre("CRIBA-C13", falla=("PRE-TRAFICO-ACTUALIZACION-OBSERVADO",))
        r = ev("CRIBA-C13", precondiciones=p)
        self.assertEqual((r.estado, r.regla), (Estado.SIN_EVIDENCIA_SUFICIENTE, "2"))

    def test_c13_todo_cifrado_cumple_y_http_no_cumple(self):
        self.assertEqual(ev("CRIBA-C13", precondiciones=pre("CRIBA-C13"), evidencia_positiva=True).estado, Estado.CUMPLE)
        self.assertEqual(ev("CRIBA-C13", precondiciones=pre("CRIBA-C13"), incumplimiento=True).estado, Estado.NO_CUMPLE)

    # ---- controles manuales, documentales y de observación
    def test_documentales_devuelven_su_estado_habitual(self):
        for cid in ("CRIBA-C14", "CRIBA-C17", "CRIBA-C19", "CRIBA-C20", "CRIBA-C21", "CRIBA-C22", "CRIBA-C18", "CRIBA-C08"):
            r = ev(cid, precondiciones=pre(cid))
            self.assertEqual((r.estado, r.regla), (Estado.REQUIERE_EVIDENCIA_DOCUMENTAL, "4"), cid)

    def test_documentales_sin_documento_son_sin_evidencia(self):
        for cid in ("CRIBA-C14", "CRIBA-C19", "CRIBA-C08"):
            r = ev(cid, precondiciones=pre(cid, ok=False))
            self.assertEqual(r.estado, Estado.SIN_EVIDENCIA_SUFICIENTE, cid)

    def test_c16_manual_con_datos_accesibles_tras_el_restablecimiento_no_cumple(self):
        self.assertEqual(ev("CRIBA-C16", precondiciones=pre("CRIBA-C16"), incumplimiento=True).estado, Estado.NO_CUMPLE)
        self.assertEqual(ev("CRIBA-C16", precondiciones=pre("CRIBA-C16")).estado, Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_servicio_ausente_sin_valor_declarado_no_cumple_si_el_control_no_puede_demostrar_cumplimiento(self):
        # Con la matriz real todos los controles que no demuestran cumplimiento declaran si_servicio_ausente,
        # así que se quita ese campo de C07 en una copia para ejercitar la protección del motor.
        import copy

        import yaml

        from criba.matriz import construir

        with open(RUTA, encoding="utf-8") as f:
            raw = copy.deepcopy(yaml.safe_load(f))
        c07 = next(c for c in raw["controles"] if c["id"] == "CRIBA-C07")
        del c07["si_servicio_ausente"]
        m = construir(raw)
        p = {i: True for i in m.ids_comunes_de(m.controles["CRIBA-C07"])}
        r = evaluar(m, "CRIBA-C07", Senales(precondiciones=p, servicio_presente=False))
        self.assertEqual((r.estado, r.regla), (Estado.SIN_EVIDENCIA_SUFICIENTE, "0"))

    def test_precondicion_desconocida_es_un_error(self):
        with self.assertRaises(ValueError):
            ev("CRIBA-C01", precondiciones={"PRE-NO-EXISTE": True})


class InvariantesTest(unittest.TestCase):
    """Propiedades que deben cumplirse para los 22 controles con cualquier combinación de señales."""

    def combinaciones(self, cid):
        c = M.controles[cid]
        ids = M.ids_precondiciones_de(c)
        patrones = [{i: True for i in ids}, {i: False for i in ids}]
        patrones += [{i: (i != caido) for i in ids} for caido in ids]
        for p, sp, inc, pos in itertools.product(patrones, (None, True, False), (False, True), (False, True)):
            yield Senales(precondiciones=p, servicio_presente=sp, incumplimiento=inc, evidencia_positiva=pos)

    def test_un_control_que_no_puede_demostrar_cumplimiento_nunca_cumple(self):
        for cid, c in M.controles.items():
            if c.puede_demostrar_cumplimiento:
                continue
            for s in self.combinaciones(cid):
                self.assertNotEqual(evaluar(M, cid, s).estado, Estado.CUMPLE, f"{cid} {s}")

    def test_cumple_exige_precondiciones_comunes_y_propias_superadas_salvo_servicio_ausente(self):
        for cid in M.controles:
            for s in self.combinaciones(cid):
                r = evaluar(M, cid, s)
                if r.estado is Estado.CUMPLE and r.regla == "3":
                    self.assertEqual(r.precondiciones_fallidas, (), f"{cid} {s}")

    def test_incumplimiento_siempre_es_no_cumple_si_no_hay_regla_de_entrada_ni_servicio_ausente(self):
        for cid, c in M.controles.items():
            entradas = {}
            if c.si_entrada_ausente:
                entradas[c.si_entrada_ausente.entrada] = "aportada"
            for s in self.combinaciones(cid):
                if s.servicio_presente is False or not s.incumplimiento:
                    continue
                s2 = Senales(s.precondiciones, s.servicio_presente, True, s.evidencia_positiva, entradas)
                self.assertEqual(evaluar(M, cid, s2).estado, Estado.NO_CUMPLE, f"{cid} {s}")

    def test_es_determinista(self):
        for cid in M.controles:
            for s in self.combinaciones(cid):
                self.assertEqual(evaluar(M, cid, s), evaluar(M, cid, s))


if __name__ == "__main__":
    unittest.main()
