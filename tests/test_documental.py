import unittest
from pathlib import Path

from criba.estados import Estado
from criba.evaluadores import Contexto, evaluar_control
from criba.matriz import cargar_matriz

RAIZ = Path(__file__).resolve().parents[1]
M = cargar_matriz(RAIZ / "matriz" / "criba_matriz_v0.3.yaml")


def est(cid, aportaciones):
    return evaluar_control(M, cid, Contexto(aportaciones=aportaciones)).resultado.estado


DOC_OK = {"aportado": True, "referencia": "https://fabricante.example/ficha"}


class DocumentalesTest(unittest.TestCase):
    def test_sin_aportacion_es_sin_evidencia(self):
        for cid in ("CRIBA-C17", "CRIBA-C19", "CRIBA-C20", "CRIBA-C21", "CRIBA-C22", "CRIBA-C14"):
            self.assertEqual(est(cid, {}), Estado.SIN_EVIDENCIA_SUFICIENTE, cid)

    def test_aportado_nunca_da_cumple(self):
        for cid in ("CRIBA-C17", "CRIBA-C19", "CRIBA-C20", "CRIBA-C21", "CRIBA-C22"):
            self.assertEqual(est(cid, {cid: DOC_OK}), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL, cid)

    def test_c14_exige_el_periodo(self):
        self.assertEqual(est("CRIBA-C14", {"CRIBA-C14": DOC_OK}), Estado.SIN_EVIDENCIA_SUFICIENTE)
        ok = dict(DOC_OK, periodo_declarado="5 años")
        self.assertEqual(est("CRIBA-C14", {"CRIBA-C14": ok}), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_solo_el_booleano_true_cuenta(self):
        for valor in ("true", "sí", 1, None, False):
            self.assertEqual(est("CRIBA-C17", {"CRIBA-C17": dict(DOC_OK, aportado=valor)}),
                             Estado.SIN_EVIDENCIA_SUFICIENTE, repr(valor))

    def test_referencia_vacia(self):
        self.assertEqual(est("CRIBA-C19", {"CRIBA-C19": {"aportado": True, "referencia": "  "}}),
                         Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_entrada_mal_formada_no_rompe(self):
        self.assertEqual(est("CRIBA-C17", {"CRIBA-C17": "texto"}), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_evidencia_aportada_se_registra(self):
        r = evaluar_control(M, "CRIBA-C17", Contexto(aportaciones={"CRIBA-C17": DOC_OK}))
        self.assertEqual(r.evidencia["evidencia_aportada"]["referencia"], DOC_OK["referencia"])


class ManualesTest(unittest.TestCase):
    def test_c15_sin_acceso(self):
        self.assertEqual(est("CRIBA-C15", {}), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_c15_con_acceso_es_documental(self):
        self.assertEqual(est("CRIBA-C15", {"CRIBA-C15": {"acceso": True}}), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_c16_habitual(self):
        a = {"CRIBA-C16": {"instrucciones_disponibles": True, "restablecimiento_completado": True,
                           "datos_accesibles_tras_restablecer": False}}
        self.assertEqual(est("CRIBA-C16", a), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_c16_datos_accesibles_es_no_cumple(self):
        a = {"CRIBA-C16": {"instrucciones_disponibles": True, "restablecimiento_completado": True,
                           "datos_accesibles_tras_restablecer": True}}
        self.assertEqual(est("CRIBA-C16", a), Estado.NO_CUMPLE)

    def test_c16_no_completado_es_sin_evidencia(self):
        a = {"CRIBA-C16": {"instrucciones_disponibles": True, "restablecimiento_completado": False,
                           "datos_accesibles_tras_restablecer": True}}
        self.assertEqual(est("CRIBA-C16", a), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_c16_resultado_no_anotado(self):
        a = {"CRIBA-C16": {"instrucciones_disponibles": True, "restablecimiento_completado": True}}
        self.assertEqual(est("CRIBA-C16", a), Estado.SIN_EVIDENCIA_SUFICIENTE)


if __name__ == "__main__":
    unittest.main()
