import copy
import unittest
from pathlib import Path

import yaml

from criba.matriz import MatrizInvalida, cargar_matriz, validar

RUTA = Path(__file__).resolve().parents[1] / "matriz" / "criba_matriz_v0.3.yaml"


def cargar_raw():
    with open(RUTA, encoding="utf-8") as f:
        return yaml.safe_load(f)


def control(raw, cid):
    return next(c for c in raw["controles"] if c["id"] == cid)


class MatrizRealTest(unittest.TestCase):
    def test_carga_y_cuenta(self):
        m = cargar_matriz(RUTA)
        self.assertEqual(len(m.controles), 22)
        self.assertEqual(len(m.todas_las_precondiciones), 33)
        self.assertTrue(m.version.startswith("0.3"))

    def test_sin_errores_de_validacion(self):
        self.assertEqual(validar(cargar_raw()), [])

    def test_cada_control_tiene_los_tres_casos(self):
        for c in cargar_raw()["controles"]:
            self.assertEqual(
                set(c["casos_validacion"]), {"conforme", "no_conforme", "inconcluso"}, c["id"]
            )

    def test_prioridad_de_c14_se_lee_como_bloque(self):
        # En la v0.2 la coma del criterio rompía este campo.
        c14 = control(cargar_raw(), "CRIBA-C14")
        self.assertEqual(set(c14["prioridad_brecha"]), {"nivel", "criterio"})
        self.assertIn("Sin periodo declarado, el usuario", c14["prioridad_brecha"]["criterio"])

    def test_reglas_de_entrada_de_c02_y_c13(self):
        m = cargar_matriz(RUTA)
        self.assertEqual(m.controles["CRIBA-C02"].si_entrada_ausente.entrada, "lista_servicios_declarados")
        self.assertEqual(m.controles["CRIBA-C13"].si_entrada_declarada.entrada, "sin_mecanismo_de_actualizacion")


class NoVerificablesTest(unittest.TestCase):
    def test_la_matriz_carga_los_once_aspectos(self):
        m = cargar_matriz(RUTA)
        self.assertEqual(len(m.no_verificables), 11)
        refs = {n.ref for n in m.no_verificables}
        self.assertIn("CRA-I.2i", refs)
        self.assertIn("Alcance", refs)
        self.assertTrue(all(n.aspecto and n.motivo for n in m.no_verificables))

    def test_los_motivos_no_conservan_notas_internas(self):
        m = cargar_matriz(RUTA)
        textos = " ".join(n.motivo for n in m.no_verificables)
        self.assertNotIn("pendiente de confirmar", textos)
        self.assertNotIn("red de pruebas", textos)

    def test_aspecto_sin_motivo_es_un_error(self):
        raw = copy.deepcopy(cargar_raw())
        del raw["requisitos_no_verificables"][0]["motivo"]
        self.assertTrue(any("requisitos_no_verificables[0]" in e for e in validar(raw)))

    def test_lista_mal_formada_es_un_error(self):
        raw = copy.deepcopy(cargar_raw())
        raw["requisitos_no_verificables"] = "texto"
        self.assertTrue(any("debe ser una lista" in e for e in validar(raw)))


class MatrizInvalidaTest(unittest.TestCase):
    def errores_tras(self, mutar):
        raw = copy.deepcopy(cargar_raw())
        mutar(raw)
        return validar(raw)

    def assertHayError(self, errores, fragmento):
        self.assertTrue(any(fragmento in e for e in errores), f"{fragmento!r} no está en {errores}")

    def test_precondicion_en_formato_v02(self):
        e = self.errores_tras(lambda r: control(r, "CRIBA-C04").__setitem__("precondiciones", ["Texto libre"]))
        self.assertHayError(e, "formato v0.2")

    def test_esquema_v02(self):
        e = self.errores_tras(lambda r: r.__setitem__("esquema_version", "0.2-borrador"))
        self.assertHayError(e, "esquema_version")

    def test_control_duplicado(self):
        e = self.errores_tras(lambda r: control(r, "CRIBA-C05").__setitem__("id", "CRIBA-C04"))
        self.assertHayError(e, "duplicado")

    def test_comprobacion_inexistente(self):
        e = self.errores_tras(lambda r: control(r, "CRIBA-C04").__setitem__("comprobacion", ["CHK-NO-EXISTE"]))
        self.assertHayError(e, "CHK-NO-EXISTE")

    def test_estado_invalido_en_resultados(self):
        e = self.errores_tras(lambda r: control(r, "CRIBA-C01")["resultados"].__setitem__("aprobado", "x"))
        self.assertHayError(e, "no es un estado válido")

    def test_falta_caso_de_validacion(self):
        e = self.errores_tras(lambda r: control(r, "CRIBA-C01")["casos_validacion"].pop("inconcluso"))
        self.assertHayError(e, "casos_validacion")

    def test_precondicion_duplicada(self):
        def mutar(r):
            control(r, "CRIBA-C05")["precondiciones"][0]["id"] = "PRE-TLS-NEGOCIADO"

        self.assertHayError(self.errores_tras(mutar), "duplicado")

    def test_regla_de_entrada_con_resultado_que_el_control_no_declara(self):
        def mutar(r):
            control(r, "CRIBA-C02")["si_entrada_ausente"]["resultado"] = "no_verificable"

        self.assertHayError(self.errores_tras(mutar), "no figura en 'resultados'")

    def test_si_servicio_ausente_invalido(self):
        e = self.errores_tras(lambda r: control(r, "CRIBA-C04").__setitem__("si_servicio_ausente", "ok"))
        self.assertHayError(e, "si_servicio_ausente")

    def test_cargar_matriz_lanza_con_todos_los_errores(self):
        import tempfile

        raw = copy.deepcopy(cargar_raw())
        raw["esquema_version"] = "0.2"
        control(raw, "CRIBA-C01")["interfaz"] = "wifi"
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", encoding="utf-8", delete=False) as f:
            yaml.safe_dump(raw, f, allow_unicode=True)
            ruta = f.name
        with self.assertRaises(MatrizInvalida) as cm:
            cargar_matriz(ruta)
        self.assertGreaterEqual(len(cm.exception.errores), 2)


if __name__ == "__main__":
    unittest.main()
