import aislar  # noqa: F401
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from criba.__main__ import main
from criba.dispositivo import (
    DispositivoInvalido, actualizar_dispositivo, cargar_dispositivo, crear_dispositivo,
    eliminar_dispositivo, listar_dispositivos,
)


def ejecutar(args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(args)
    return code, buf.getvalue()


class GestionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.raiz = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_crear_con_todos_los_campos(self):
        crear_dispositivo(self.raiz, "c1", "192.168.1.5", "Cam", "camara", "nota", "Xiaomi", "MJ", "4.5")
        d = cargar_dispositivo(self.raiz / "c1")
        self.assertEqual((d.fabricante, d.modelo, d.firmware, d.notas, d.tipo), ("Xiaomi", "MJ", "4.5", "nota", "camara"))

    def test_editar_cada_campo(self):
        crear_dispositivo(self.raiz, "c1", "192.168.1.5", "Cam")
        for campo, atr in (("name", "nombre"), ("type", "tipo"), ("manufacturer", "fabricante"),
                           ("model", "modelo"), ("firmware", "firmware"), ("notes", "notas")):
            d, ip_cambiada = actualizar_dispositivo(self.raiz / "c1", campo, "valor-" + campo)
            self.assertEqual(getattr(cargar_dispositivo(self.raiz / "c1"), atr), "valor-" + campo)
            self.assertFalse(ip_cambiada)

    def test_cambio_de_ip_avisa_y_valida(self):
        crear_dispositivo(self.raiz, "c1", "192.168.1.5", "Cam")
        _, cambiada = actualizar_dispositivo(self.raiz / "c1", "ip", "192.168.1.6")
        self.assertTrue(cambiada)
        _, cambiada = actualizar_dispositivo(self.raiz / "c1", "ip", "192.168.1.6")
        self.assertFalse(cambiada)
        with self.assertRaises(DispositivoInvalido):
            actualizar_dispositivo(self.raiz / "c1", "ip", "8.8.8.8")
        self.assertEqual(cargar_dispositivo(self.raiz / "c1").ip, "192.168.1.6")

    def test_id_y_campos_desconocidos_no_se_editan(self):
        crear_dispositivo(self.raiz, "c1", "192.168.1.5", "Cam")
        for campo in ("id", "ruta", "x"):
            with self.assertRaises(DispositivoInvalido):
                actualizar_dispositivo(self.raiz / "c1", campo, "otro")
        self.assertEqual(cargar_dispositivo(self.raiz / "c1").id, "c1")

    def test_listar_omite_carpetas_ajenas_y_rotas(self):
        crear_dispositivo(self.raiz, "b", "192.168.1.6", "B")
        crear_dispositivo(self.raiz, "a", "192.168.1.5", "A")
        (self.raiz / "otra").mkdir()
        (self.raiz / "rota").mkdir()
        (self.raiz / "rota" / "dispositivo.yaml").write_text("{: x", encoding="utf-8")
        ok, errores = listar_dispositivos(self.raiz)
        self.assertEqual([d.id for d in ok], ["a", "b"])
        self.assertEqual(len(errores), 1)
        self.assertEqual(listar_dispositivos(self.raiz / "no-existe"), ([], []))

    def test_eliminar_solo_dispositivos_validos(self):
        crear_dispositivo(self.raiz, "c1", "192.168.1.5", "Cam")
        (self.raiz / "otra").mkdir()
        (self.raiz / "otra" / "importante.txt").write_text("x")
        with self.assertRaises(DispositivoInvalido):
            eliminar_dispositivo(self.raiz / "otra")
        self.assertTrue((self.raiz / "otra" / "importante.txt").exists())
        eliminar_dispositivo(self.raiz / "c1")
        self.assertFalse((self.raiz / "c1").exists())


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.raiz = self.tmp.name
        self.addCleanup(self.tmp.cleanup)
        self.assertEqual(ejecutar(["new-device", "c1", "--ip", "192.168.1.5", "--name", "Cam", "--manufacturer", "Xiaomi",
                                   "--model", "MJ", "--firmware", "4.5", "--notes", "n", "--root", self.raiz])[0], 0)

    def test_list_show_set(self):
        code, out = ejecutar(["device", "list", "--root", self.raiz])
        self.assertEqual(code, 0)
        self.assertIn("c1", out)
        self.assertIn("MJ", out)
        code, out = ejecutar(["device", "show", str(Path(self.raiz) / "c1")])
        self.assertEqual(code, 0)
        self.assertIn("4.5", out)
        code, out = ejecutar(["device", "set", str(Path(self.raiz) / "c1"), "firmware", "5.0"])
        self.assertEqual(code, 0)
        self.assertEqual(cargar_dispositivo(Path(self.raiz) / "c1").firmware, "5.0")
        code, out = ejecutar(["device", "set", str(Path(self.raiz) / "c1"), "ip", "192.168.1.9"])
        self.assertEqual(code, 0)
        self.assertIn("192.168.1.9", out)

    def test_set_ip_publica_falla(self):
        code, _ = ejecutar(["device", "set", str(Path(self.raiz) / "c1"), "ip", "8.8.8.8"])
        self.assertNotEqual(code, 0)

    def test_remove_pide_confirmacion(self):
        ruta = Path(self.raiz) / "c1"
        with mock.patch("builtins.input", return_value="n"):
            code, _ = ejecutar(["device", "remove", str(ruta)])
        self.assertNotEqual(code, 0)
        self.assertTrue(ruta.exists())
        with mock.patch("builtins.input", return_value="s"):
            code, _ = ejecutar(["device", "remove", str(ruta)])
        self.assertEqual(code, 0)
        self.assertFalse(ruta.exists())

    def test_remove_con_yes(self):
        ruta = Path(self.raiz) / "c1"
        self.assertEqual(ejecutar(["device", "remove", str(ruta), "--yes"])[0], 0)
        self.assertFalse(ruta.exists())

    def test_list_vacio(self):
        with tempfile.TemporaryDirectory() as vacio:
            code, out = ejecutar(["device", "list", "--root", vacio])
        self.assertEqual(code, 0)
        self.assertIn("new-device", out)


if __name__ == "__main__":
    unittest.main()
