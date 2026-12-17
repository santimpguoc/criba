import io
import re
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import aislar  # noqa: F401
import criba.__main__ as cli
import criba.i18n as i18n
from criba.estados import ESTADOS_VALIDOS
from criba.i18n import IDIOMAS, fijar_idioma, idioma_actual, t, textos

SRC = Path(__file__).resolve().parents[1] / "src" / "criba"
MARCADOR = re.compile(r"\{(\w+)\}")
COMANDOS = ("help", "validate", "evaluate", "commands", "scan", "analyze", "report", "capture", "new-device", "device", "vulns", "config")


def codigo_fuente() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(SRC.glob("*.py")))


class Base(unittest.TestCase):
    def setUp(self):
        self.addCleanup(fijar_idioma, "es")
        fijar_idioma("es")


class CatalogoTest(Base):
    def test_todas_las_claves_tienen_todos_los_idiomas(self):
        for clave, tr in textos().items():
            for idioma in IDIOMAS:
                self.assertTrue(isinstance(tr.get(idioma), str) and tr[idioma].strip(), f"{clave} [{idioma}]")

    def test_no_hay_idiomas_de_mas(self):
        for clave, tr in textos().items():
            self.assertEqual(set(tr), set(IDIOMAS), clave)

    def test_mismos_marcadores_en_todos_los_idiomas(self):
        for clave, tr in textos().items():
            conjuntos = {i: set(MARCADOR.findall(tr[i])) for i in IDIOMAS}
            self.assertEqual(len({frozenset(v) for v in conjuntos.values()}), 1, f"{clave}: {conjuntos}")

    def test_toda_clave_usada_en_el_codigo_existe(self):
        usadas = set(re.findall(r"""\bt\(\s*["']([\w.]+)["']""", codigo_fuente()))
        usadas |= set(re.findall(r"""["'](motor\.\w+)["']""", (SRC / "motor.py").read_text(encoding="utf-8")))
        usadas |= {f"report.state.{e}" for e in ESTADOS_VALIDOS}
        faltan = sorted(k for k in usadas if not k.endswith(".") and k not in textos())  # "report.state." es dinámica
        self.assertEqual(faltan, [])
        self.assertGreater(len(usadas), 50)

    def test_no_hay_textos_sin_usar(self):
        codigo = codigo_fuente()
        sin_usar = [k for k in textos() if f'"{k}"' not in codigo and f"'{k}'" not in codigo and not k.startswith(("report.state.", "dev.field."))]
        self.assertEqual(sin_usar, [])

    def test_los_estados_del_informe_estan_todos_traducidos(self):
        for e in ESTADOS_VALIDOS:
            self.assertIn(f"report.state.{e}", textos())


class FuncionTTest(Base):
    def test_cambia_con_el_idioma(self):
        fijar_idioma("en")
        self.assertEqual(idioma_actual(), "en")
        self.assertEqual(t("cli.cancelled"), "Cancelled.")
        fijar_idioma("es")
        self.assertEqual(t("cli.cancelled"), "Cancelado.")

    def test_parametros(self):
        self.assertIn("3/22", t("cli.report_done", ruta="x", n=3, total=22))
        self.assertIn("a/b", t("cli.saved", ruta="a/b"))

    def test_clave_desconocida_devuelve_la_clave(self):
        self.assertEqual(t("no.existe"), "no.existe")

    def test_idioma_no_disponible(self):
        with self.assertRaises(ValueError):
            fijar_idioma("fr")
        self.assertEqual(idioma_actual(), "es")

    def test_si_falta_la_traduccion_se_usa_el_castellano(self):
        falso = {"x.y": {"es": "hola"}}
        with mock.patch.object(i18n, "_textos", falso):
            fijar_idioma("en")
            self.assertEqual(t("x.y"), "hola")

    def test_marcador_con_el_nombre_clave_no_choca(self):
        self.assertIn("language", t("cli.config_set", clave="language", valor="en", ruta="r"))


class AyudaTest(Base):
    def ayuda(self, idioma):
        fijar_idioma(idioma)
        return t("help.text")

    def test_la_ayuda_explica_cada_orden_en_cada_idioma(self):
        for idioma in IDIOMAS:
            texto = self.ayuda(idioma)
            for c in COMANDOS:
                self.assertIn(c, texto, f"{c} [{idioma}]")

    def test_la_ayuda_avisa_de_que_nmap_es_necesario(self):
        self.assertIn("Nmap instalado", self.ayuda("es"))
        self.assertIn("Nmap installed", self.ayuda("en"))

    def test_la_ayuda_cubre_las_opciones_de_escaneo(self):
        parser = cli._construir_parser()
        sub = next(a for a in parser._actions if a.dest == "orden").choices["analyze"]
        opciones = {o for a in sub._actions for o in a.option_strings if o.startswith("--") and o != "--help"}
        for idioma in IDIOMAS:
            texto = self.ayuda(idioma)
            for o in opciones:
                self.assertIn(o, texto, f"{o} [{idioma}]")

    def test_la_ayuda_cubre_las_ordenes_reales(self):
        parser = cli._construir_parser()
        reales = set(next(a for a in parser._actions if a.dest == "orden").choices)
        self.assertEqual(reales, set(COMANDOS))

    def test_la_ayuda_dice_como_cambiar_el_idioma(self):
        for idioma in IDIOMAS:
            self.assertIn("config set language", self.ayuda(idioma))


class InformeEnInglesTest(Base):
    def test_informe_html_en_ingles(self):
        from criba.catalogos import cargar_catalogos
        from criba.dispositivo import Dispositivo
        from criba.evaluadores import Contexto
        from criba.informe import a_html, construir_informe
        from criba.matriz import cargar_matriz

        raiz = Path(__file__).resolve().parents[1]
        m = cargar_matriz(raiz / "matriz" / "criba_matriz_v0.3.yaml")
        dis = Dispositivo("x1", "Cam", "192.168.1.2", "", "", Path("."))
        ctx = Contexto(catalogos=cargar_catalogos(raiz / "catalogos"))
        fijar_idioma("en")
        inf = construir_informe(m, dis, ctx)
        h = a_html(inf)
        self.assertIn('lang="en"', h)
        self.assertEqual(inf["idioma"], "en")
        self.assertIn("Insufficient evidence", h)
        self.assertIn("CRIBA report", h)
        self.assertNotIn("Sin evidencia suficiente", h)
        self.assertTrue(inf["aviso"].startswith("Preliminary"))
        self.assertIn("“Compliant”", inf["aviso"])
        fijar_idioma("es")
        self.assertIn("Sin evidencia suficiente", a_html(construir_informe(m, dis, ctx)))


class MotivoEnMotorTest(Base):
    def test_el_motor_devuelve_claves_no_texto(self):
        from criba.matriz import cargar_matriz
        from criba.motor import Senales, evaluar

        m = cargar_matriz(Path(__file__).resolve().parents[1] / "matriz" / "criba_matriz_v0.3.yaml")
        r = evaluar(m, "CRIBA-C01", Senales(incumplimiento=True))
        self.assertEqual(r.motivo, "motor.rule1")
        fijar_idioma("en")
        self.assertEqual(t(r.motivo, **r.motivo_params), "There is evidence of non-compliance")
        r2 = evaluar(m, "CRIBA-C02", Senales())
        self.assertEqual(r2.motivo, "motor.input_absent")
        self.assertIn("lista_servicios_declarados", t(r2.motivo, **r2.motivo_params))


if __name__ == "__main__":
    unittest.main()
