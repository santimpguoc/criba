import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import aislar  # noqa: F401
import criba.__main__ as cli
from criba import config as cfg
from criba.i18n import fijar_idioma


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ruta = Path(self.tmp.name) / "sub" / "config.yaml"
        p = mock.patch.dict(os.environ, {"CRIBA_CONFIG": str(self.ruta)})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("CRIBA_LANG", None)
        self.addCleanup(fijar_idioma, "es")

    def main(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):  # argparse escribe sus rechazos en stderr
            rc = cli.main(list(args))
        return rc, buf.getvalue()

    def test_por_defecto_castellano_y_sin_fichero(self):
        self.assertEqual(cfg.cargar()["language"], "es")
        rc, salida = self.main("help")
        self.assertEqual(rc, 0)
        self.assertIn("REQUISITOS", salida)
        self.assertFalse(self.ruta.exists())

    def test_set_guarda_y_se_mantiene_en_la_siguiente_ejecucion(self):
        rc, salida = self.main("config", "set", "language", "en")
        self.assertEqual(rc, 0)
        self.assertTrue(self.ruta.is_file())
        self.assertIn(str(self.ruta), salida)
        fijar_idioma("es")  # simula una ejecución nueva: el idioma debe venir del fichero
        _, salida = self.main("help")
        self.assertIn("REQUIREMENTS", salida)
        self.assertEqual(self.main("config", "get", "language")[1].strip(), "en")
        self.main("config", "set", "language", "es")
        self.assertIn("REQUISITOS", self.main("help")[1])

    def test_valor_no_valido(self):
        rc, salida = self.main("config", "set", "language", "fr")
        self.assertEqual(rc, 1)
        self.assertIn("es, en", salida)
        self.assertFalse(self.ruta.exists())

    def test_clave_desconocida(self):
        for accion in (("get", "idioma"), ("set", "idioma", "es")):
            rc, salida = self.main("config", *accion)
            self.assertEqual(rc, 1)
            self.assertIn("language", salida)

    def test_list_y_path(self):
        rc, salida = self.main("config", "list")
        self.assertEqual(rc, 0)
        self.assertIn("language = es", salida)
        self.assertIn(str(self.ruta), salida)
        self.assertIn(str(self.ruta), self.main("config", "path")[1])
        self.assertIn("language", self.main("config")[1])  # sin acción = list

    def test_el_mensaje_sale_en_el_idioma_nuevo(self):
        _, salida = self.main("config", "set", "language", "en")
        self.assertIn("saved in", salida)
        self.assertIn("Configuration file", self.main("config", "path")[1])

    def test_fichero_roto_avisa_y_usa_los_valores_por_defecto(self):
        self.ruta.parent.mkdir(parents=True)
        self.ruta.write_text("language: [\n", encoding="utf-8")
        rc, salida = self.main("help")
        self.assertEqual(rc, 0)
        self.assertIn("Aviso", salida)
        self.assertIn("REQUISITOS", salida)

    def test_valores_no_validos_o_desconocidos_en_el_fichero_se_ignoran(self):
        self.ruta.parent.mkdir(parents=True)
        self.ruta.write_text("language: fr\notra_cosa: 3\n", encoding="utf-8")
        self.assertEqual(cfg.cargar(), {"language": "es"})

    def test_set_conserva_otras_claves_del_fichero(self):
        self.ruta.parent.mkdir(parents=True)
        self.ruta.write_text("futura: 1\n", encoding="utf-8")
        self.main("config", "set", "language", "en")
        self.assertIn("futura: 1", self.ruta.read_text(encoding="utf-8"))

    def test_no_deja_ficheros_temporales(self):
        self.main("config", "set", "language", "en")
        self.assertEqual([p.name for p in self.ruta.parent.iterdir()], ["config.yaml"])

    def test_la_variable_de_entorno_manda_sobre_el_fichero(self):
        self.main("config", "set", "language", "en")
        with mock.patch.dict(os.environ, {"CRIBA_LANG": "es"}):
            self.assertEqual(cfg.cargar()["language"], "es")
        with mock.patch.dict(os.environ, {"CRIBA_LANG": "xx"}):
            self.assertEqual(cfg.cargar()["language"], "en")

    def test_las_ordenes_en_castellano_ya_no_existen(self):
        for viejo in ("ayuda", "escanear", "analizar", "informe", "comandos", "nuevo-dispositivo", "validar", "evaluar"):
            rc, salida = self.main(viejo)
            self.assertNotEqual(rc, 0, viejo)


if __name__ == "__main__":
    unittest.main()
