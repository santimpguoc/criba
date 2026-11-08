import io
import aislar  # noqa: F401  (aísla la configuración del usuario)
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from criba.__main__ import main
from criba.catalogos import cargar_catalogos
from criba.dispositivo import (
    DispositivoInvalido, cargar_dispositivo, contexto_de, crear_dispositivo, validar_ip_privada,
)
from criba.informe import a_html, construir_informe
from criba.matriz import cargar_matriz

RAIZ = Path(__file__).resolve().parents[1]
RUTA_M = RAIZ / "matriz" / "criba_matriz_v0.3.yaml"
M = cargar_matriz(RUTA_M)
CATS = cargar_catalogos(RAIZ / "catalogos")


class DispositivoTest(unittest.TestCase):
    def test_ip_publica_rechazada(self):
        for ip in ("8.8.8.8", "no-es-ip", "0.0.0.0"):
            with self.assertRaises(DispositivoInvalido):
                validar_ip_privada(ip)

    def test_ip_privada_aceptada(self):
        for ip in ("192.168.1.20", "10.0.4.7", "172.16.0.9"):
            self.assertEqual(validar_ip_privada(ip), ip)

    def test_id_con_ruta_se_rechaza(self):
        with tempfile.TemporaryDirectory() as d:
            for malo in ("../x", "a/b", "A", "", "con espacio"):
                with self.assertRaises(DispositivoInvalido):
                    crear_dispositivo(d, malo, "192.168.1.2", "x")

    def test_crear_y_cargar(self):
        with tempfile.TemporaryDirectory() as d:
            crear_dispositivo(d, "camara-01", "192.168.1.20", "Cámara IP", "videovigilancia")
            dis = cargar_dispositivo(Path(d) / "camara-01")
            self.assertEqual((dis.id, dis.ip, dis.nombre), ("camara-01", "192.168.1.20", "Cámara IP"))
            with self.assertRaises(DispositivoInvalido):
                crear_dispositivo(d, "camara-01", "192.168.1.20", "otra")

    def test_se_puede_añadir_contenido_debajo_de_la_plantilla(self):
        from criba.dispositivo import cargar_aportaciones
        from criba.i18n import t
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "aportaciones.yaml").write_text(t("dev.template") + "\nCRIBA-C22:\n  aportado: true\n", encoding="utf-8")
            self.assertEqual(cargar_aportaciones(d), {"CRIBA-C22": {"aportado": True}})

    def test_yaml_roto_da_error_claro(self):
        from criba.dispositivo import cargar_aportaciones
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "aportaciones.yaml").write_text("a: [\n", encoding="utf-8")
            with self.assertRaises(DispositivoInvalido):
                cargar_aportaciones(d)

    def test_plantilla_de_aportaciones_no_aporta_nada(self):
        with tempfile.TemporaryDirectory() as d:
            dis = crear_dispositivo(d, "x1", "192.168.1.2", "x")
            self.assertEqual(contexto_de(dis, CATS).aportaciones, {})


class InformeTest(unittest.TestCase):
    def informe(self, **aport):
        with tempfile.TemporaryDirectory() as d:
            dis = crear_dispositivo(d, "x1", "192.168.1.2", "<b>Cám</b> & co")
            ctx = contexto_de(dis, CATS)
            from criba.evaluadores import Contexto
            ctx = Contexto(ctx.tcp, ctx.udp, ctx.catalogos, aport)
            return construir_informe(M, dis, ctx, datetime(2026, 11, 8, tzinfo=timezone.utc))

    def test_sin_datos_todo_es_sin_evidencia(self):
        inf = self.informe()
        self.assertEqual(inf["cobertura"], {"evaluados": 11, "total": 22})
        self.assertEqual(inf["resumen"]["cumple"], 0)
        self.assertEqual(len(inf["sin_evaluador"]), 11)
        self.assertEqual(inf["generado_utc"], "2026-11-08T00:00:00+00:00")

    def test_controles_sin_evaluador_no_tienen_estado(self):
        inf = self.informe()
        ids_eval = {c["control"] for c in inf["controles"]}
        ids_pend = {c["control"] for c in inf["sin_evaluador"]}
        self.assertFalse(ids_eval & ids_pend)
        self.assertEqual(len(ids_eval | ids_pend), 22)
        self.assertEqual(sum(inf["resumen"].values()), 11)

    def test_json_serializable(self):
        json.dumps(self.informe(), ensure_ascii=False)

    def test_html_escapa_datos_del_dispositivo(self):
        h = a_html(self.informe())
        self.assertNotIn("<b>Cám</b>", h)
        self.assertIn("&lt;b&gt;Cám&lt;/b&gt; &amp; co", h)
        self.assertNotIn("http://", h.replace("https://", ""))

    def test_cli_flujo_completo(self):
        with tempfile.TemporaryDirectory() as d:
            raiz = str(Path(d) / "dispositivos")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["new-device", "cam1", "--ip", "192.168.1.20", "--name", "Cámara", "--root", raiz]), 0)
                self.assertEqual(main(["commands", f"{raiz}/cam1", "--catalogs", str(RAIZ / "catalogos"),
                                       "--nmap", r"C:\\Program Files (x86)\\Nmap\\nmap.exe"]), 0)
                self.assertEqual(main(["report", f"{raiz}/cam1", "--matrix", str(RUTA_M), "--catalogs", str(RAIZ / "catalogos")]), 0)
            salida = buf.getvalue()
            self.assertIn("192.168.1.20", salida)
            self.assertIn('"C:\\\\Program Files (x86)\\\\Nmap\\\\nmap.exe"', salida)
            self.assertTrue((Path(raiz) / "cam1" / "informe.json").is_file())
            self.assertTrue((Path(raiz) / "cam1" / "informe.html").is_file())

    def test_cli_no_acepta_ips_sueltas(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["commands", "8.8.8.8", "--catalogs", str(RAIZ / "catalogos")])
        self.assertEqual(rc, 1)
        self.assertIn("new-device", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
