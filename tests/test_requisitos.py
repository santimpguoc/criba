import aislar  # noqa: F401
import tempfile
import unittest
from pathlib import Path

from criba.matriz import cargar_matriz
from criba.requisitos import cargar_requisitos

RAIZ = Path(__file__).resolve().parents[1]
M = cargar_matriz(RAIZ / "matriz" / "criba_matriz_v0.3.yaml")
RUTA = RAIZ / "matriz" / "requisitos_cra.yaml"


class RequisitosTest(unittest.TestCase):
    def test_todos_los_requisitos_de_la_matriz_tienen_resumen(self):
        usados = {r for c in M.controles.values() for r in c.requisitos_cra}
        self.assertGreater(len(usados), 10)
        self.assertEqual(sorted(usados - set(cargar_requisitos(RUTA))), [])

    def test_la_matriz_carga_requisitos_etsi_isvs_y_alcance(self):
        c = M.controles["CRIBA-C02"]
        self.assertEqual(c.requisitos_cra, ("CRA-I.2j",))
        self.assertEqual(c.etsi, ("5.6-1", "5.6-5"))
        self.assertEqual(c.isvs, ("3.2.2",))
        self.assertIn("declarados", c.no_demuestra)

    def test_fichero_ausente_es_vacio(self):
        self.assertEqual(cargar_requisitos(RAIZ / "no-existe.yaml"), {})

    def test_formatos_no_validos(self):
        with tempfile.TemporaryDirectory() as d:
            for contenido in ("- a\n- b\n", "CRA-I.2a: [1, 2]\n", "{: x"):
                f = Path(d) / "r.yaml"
                f.write_text(contenido, encoding="utf-8")
                with self.assertRaises(ValueError, msg=contenido):
                    cargar_requisitos(f)
            f.write_text("", encoding="utf-8")
            self.assertEqual(cargar_requisitos(f), {})
