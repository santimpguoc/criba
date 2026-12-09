"""Formato de los mensajes de consola."""

import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from criba import consola


class Tty(io.StringIO):
    def isatty(self):
        return True


def capturar(funcion, *args, tty=True, columnas=60):
    buf = Tty() if tty else io.StringIO()
    with redirect_stdout(buf), mock.patch.object(consola.shutil, "get_terminal_size",
                                                 return_value=mock.Mock(columns=columnas)):
        funcion(*args)
    return buf.getvalue()


LARGO = "palabra " * 30


class ConsolaTest(unittest.TestCase):
    def test_en_consola_se_ajusta_al_ancho_y_fuera_no(self):
        con = capturar(consola.decir, LARGO.strip())
        self.assertGreater(con.count("\n"), 3)
        self.assertTrue(all(len(l) <= 59 for l in con.splitlines()))
        self.assertEqual(capturar(consola.decir, LARGO.strip(), tty=False).count("\n"), 1)  # a un fichero, sin partir

    def test_respeta_la_sangria(self):
        lineas = capturar(consola.decir, "    " + LARGO.strip()).splitlines()
        self.assertTrue(lineas[0].startswith("    palabra"))
        self.assertTrue(all(l.startswith("      palabra") for l in lineas[1:]))  # la continuación, más adentro
        lineas = capturar(consola.decir, LARGO.strip()).splitlines()
        self.assertTrue(lineas[0].startswith("palabra") and all(l.startswith("  palabra") for l in lineas[1:]))

    def test_ancho_maximo(self):
        con = capturar(consola.decir, LARGO.strip(), columnas=300)
        self.assertTrue(all(len(l) <= consola.ANCHO_MAXIMO for l in con.splitlines()))

    def test_cabecera(self):
        lineas = capturar(consola.cabecera, "Análisis de vm", "VM - IP 1.2.3.4", tty=False).splitlines()
        self.assertEqual(lineas[0], "")
        self.assertEqual(lineas[1], "=" * consola.ANCHO_ADORNOS)
        self.assertEqual(lineas[2:4], ["  CRIBA - Análisis de vm", "  VM - IP 1.2.3.4"])
        self.assertEqual(lineas[4], lineas[1])

    def test_seccion(self):
        linea = capturar(consola.seccion, "Escaneo TCP", tty=False).splitlines()[1]
        self.assertTrue(linea.startswith("-- Escaneo TCP ---"))
        self.assertEqual(len(linea), consola.ANCHO_ADORNOS)

    def test_lista_y_aviso_con_sangria_colgante(self):
        lineas = capturar(consola.lista, "Plan:", ["corto", LARGO.strip()]).splitlines()
        self.assertEqual(lineas[1:3], ["Plan:", "  - corto"])
        self.assertTrue(lineas[3].startswith("  - palabra") and lineas[4].startswith("    palabra"))
        lineas = capturar(consola.aviso, "Aviso: " + LARGO.strip() + "\nsegunda").splitlines()
        self.assertTrue(lineas[1].startswith("  ! Aviso:") and lineas[2].startswith("    palabra"))
        self.assertEqual(lineas[-1], "    segunda")  # el signo solo en el primer párrafo

    def test_confirmar(self):
        for respuesta, esperado in (("s", True), ("SI", True), ("sí", True), (" y ", True), ("yes", True),
                                    ("", False), ("n", False), ("no", False), ("ok", False), ("sss", False)):
            with mock.patch("builtins.input", return_value=respuesta) as entrada, redirect_stdout(io.StringIO()):
                self.assertIs(consola.confirmar("¿Seguro? [s/N] "), esperado, respuesta)
            entrada.assert_called_once_with("  > ¿Seguro? [s/N] ")

    def test_sin_consola_no_falla(self):
        sin = mock.Mock(spec=[])  # sin isatty
        with mock.patch.object(consola.sys, "stdout", sin):
            self.assertEqual(consola.ancho(), 0)


if __name__ == "__main__":
    unittest.main()
