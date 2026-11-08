import io
import aislar  # noqa: F401  (aísla la configuración del usuario)
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import criba.__main__ as cli
from criba.dispositivo import crear_dispositivo
from criba.ejecucion import NmapNoEncontrado, ejecutar_escaneo, localizar_nmap, ordenes

from test_evaluadores import xml  # XML de Nmap sintético

RAIZ = Path(__file__).resolve().parents[1]
CATS = str(RAIZ / "catalogos")
MATRIZ = str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml")


def nmap_falso(contenidos=None, codigo=0, lanzadas=None):
    """Sustituye a subprocess.run: escribe el XML sintético donde la orden dice -oX."""
    contenidos = contenidos or {"tcp": xml(), "udp": xml("udp", "161,5683")}

    def ejecutor(orden, shell=False, timeout=None):
        assert shell is False
        if lanzadas is not None:
            lanzadas.append(orden)
        salida = orden[orden.index("-oX") + 1]
        proto = "udp" if "-sU" in orden else "tcp"
        if codigo == 0:
            Path(salida).write_text(contenidos[proto], encoding="utf-8")
        return subprocess.CompletedProcess(orden, codigo)

    return ejecutor


class LocalizarNmapTest(unittest.TestCase):
    def test_en_el_path(self):
        self.assertEqual(localizar_nmap(buscar=lambda _: "/usr/bin/nmap"), "/usr/bin/nmap")

    def test_ruta_de_windows_si_no_esta_en_el_path(self):
        r = localizar_nmap(buscar=lambda _: None, existe=lambda p: p.endswith(r"(x86)\Nmap\nmap.exe"))
        self.assertIn("Nmap", r)

    def test_no_encontrado_explica_que_instalar(self):
        with self.assertRaises(NmapNoEncontrado) as cm:
            localizar_nmap(buscar=lambda _: None, existe=lambda _: False)
        self.assertIn("nmap.org", str(cm.exception))

    def test_ruta_indicada_inexistente(self):
        with self.assertRaises(NmapNoEncontrado):
            localizar_nmap("/no/existe/nmap", existe=lambda _: False)


class EjecutarEscaneoTest(unittest.TestCase):
    def preparar(self, d, **kw):
        destino = Path(d) / "tcp.xml"
        orden = ["nmap", "-sT", "-oX", str(destino) + ".tmp", "10.0.0.2"]
        return orden, destino

    def test_guarda_solo_si_todo_va_bien(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, _, esc = ejecutar_escaneo(orden, destino, "tcp", ejecutor=nmap_falso())
            self.assertTrue(ok and destino.is_file() and esc.terminado)
            self.assertFalse(Path(str(destino) + ".tmp").exists())

    def test_error_de_nmap_no_deja_xml(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, msg, _ = ejecutar_escaneo(orden, destino, "tcp", ejecutor=nmap_falso(codigo=1))
            self.assertFalse(ok)
            self.assertFalse(destino.exists())

    def test_escaneo_incompleto_no_sustituye_al_bueno(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            destino.write_text("BUENO", encoding="utf-8")
            malo = nmap_falso({"tcp": xml(exit_="error")})
            ok, _, _ = ejecutar_escaneo(orden, destino, "tcp", ejecutor=malo)
            self.assertFalse(ok)
            self.assertEqual(destino.read_text(encoding="utf-8"), "BUENO")

    def test_xml_invalido(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, _, _ = ejecutar_escaneo(orden, destino, "tcp", ejecutor=nmap_falso({"tcp": "<roto"}))
            self.assertFalse(ok)
            self.assertFalse(destino.exists())

    def test_tiempo_maximo(self):
        def lento(orden, shell=False, timeout=None):
            raise subprocess.TimeoutExpired(orden, timeout)
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, msg, _ = ejecutar_escaneo(orden, destino, "tcp", ejecutor=lento, tiempo_maximo=5)
            self.assertFalse(ok)
            self.assertIn("tiempo", msg)

    def test_protocolo_distinto_se_rechaza(self):
        with tempfile.TemporaryDirectory() as d:
            orden, destino = self.preparar(d)
            ok, _, _ = ejecutar_escaneo(orden, destino, "udp", ejecutor=nmap_falso())
            self.assertFalse(ok)


class CliEscanearTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.raiz = Path(self.tmp.name)
        self.dis = crear_dispositivo(self.raiz / "dispositivos", "cam1", "192.168.1.20", "Cámara").ruta
        self.nmap = mock.patch.object(cli, "localizar_nmap", return_value="nmap")
        self.nmap.start()
        self.addCleanup(self.nmap.stop)

    def correr(self, args, ejecutor=None, respuesta="s"):
        buf = io.StringIO()
        lanzadas: list = []
        ej = ejecutor or nmap_falso(lanzadas=lanzadas)
        orig = cli.ejecutar_escaneo
        with mock.patch.object(cli, "ejecutar_escaneo", lambda *a, **k: orig(*a, ejecutor=ej, **k)), \
             mock.patch("builtins.input", return_value=respuesta), redirect_stdout(buf):
            rc = cli.main(args + ["--catalogs", CATS, "--matrix", MATRIZ])
        return rc, buf.getvalue(), lanzadas

    def test_analizar_hace_todo(self):
        rc, salida, lanzadas = self.correr(["analyze", str(self.dis)])
        self.assertEqual(rc, 0)
        self.assertEqual(len(lanzadas), 2)
        for f in ("tcp.xml", "udp.xml", "informe.json", "informe.html"):
            self.assertTrue((self.dis / f).is_file(), f)
        self.assertIn("informe.html", salida)

    def test_sin_confirmacion_no_lanza_nada(self):
        rc, _, lanzadas = self.correr(["scan", str(self.dis)], respuesta="n")
        self.assertEqual((rc, lanzadas), (1, []))

    def test_si_omite_la_confirmacion(self):
        with mock.patch("builtins.input", side_effect=AssertionError("no debe preguntar")):
            buf = io.StringIO()
            lanzadas: list = []
            orig = cli.ejecutar_escaneo
            ej = nmap_falso(lanzadas=lanzadas)
            with mock.patch.object(cli, "ejecutar_escaneo", lambda *a, **k: orig(*a, ejecutor=ej, **k)), redirect_stdout(buf):
                rc = cli.main(["scan", str(self.dis), "--yes", "--catalogs", CATS])
        self.assertEqual((rc, len(lanzadas)), (0, 2))

    def test_solo_tcp(self):
        rc, _, lanzadas = self.correr(["scan", str(self.dis), "--yes", "--tcp-only"])
        self.assertEqual((rc, len(lanzadas)), (0, 1))
        self.assertIn("-sT", lanzadas[0])

    def test_tcp_sin_paquetes_crudos(self):
        # Probado en Windows con una VM en adaptador puente: sin --unprivileged Nmap daba el host por caído.
        _, _, lanzadas = self.correr(["scan", str(self.dis), "--yes", "--tcp-only"])
        self.assertIn("--unprivileged", lanzadas[0])
        self.assertNotIn("-sS", lanzadas[0])

    def test_host_caido_se_avisa(self):
        caido = {"tcp": xml(host="down"), "udp": xml("udp", "161,5683", host="down")}
        _, salida, _ = self.correr(["scan", str(self.dis), "--yes"], ejecutor=nmap_falso(contenidos=caido))
        self.assertEqual(salida.count("host caído"), 2)

    def test_host_vivo_no_avisa(self):
        _, salida, _ = self.correr(["scan", str(self.dis), "--yes"])
        self.assertNotIn("host caído", salida)

    def test_orden_con_ip_del_dispositivo_y_sin_shell(self):
        _, _, lanzadas = self.correr(["scan", str(self.dis), "--yes"])
        for o in lanzadas:
            self.assertEqual(o[-1], "192.168.1.20")
            self.assertIsInstance(o, list)

    def test_fallo_de_nmap_no_genera_informe(self):
        rc, salida, _ = self.correr(["analyze", str(self.dis), "--yes"], ejecutor=nmap_falso(codigo=1))
        self.assertEqual(rc, 1)
        self.assertFalse((self.dis / "informe.html").exists())
        self.assertIn("No se genera el informe", salida)

    def test_acepta_solo_el_id(self):
        cwd = os.getcwd()
        os.chdir(self.raiz)
        self.addCleanup(os.chdir, cwd)
        rc, _, lanzadas = self.correr(["scan", "cam1", "--yes", "--tcp-only"])
        self.assertEqual((rc, len(lanzadas)), (0, 1))

    def test_id_con_ruta_peligrosa(self):
        rc, salida, _ = self.correr(["scan", "../../etc", "--yes"])
        self.assertEqual(rc, 1)

    def test_nmap_no_instalado(self):
        self.nmap.stop()
        with mock.patch.object(cli, "localizar_nmap", side_effect=NmapNoEncontrado("No se encuentra Nmap. nmap.org")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["scan", str(self.dis), "--yes", "--catalogs", CATS])
        self.assertEqual(rc, 1)
        self.assertIn("Nmap", buf.getvalue())
        self.nmap.start()


class AyudaTest(unittest.TestCase):
    """El contenido de la ayuda en cada idioma se prueba en test_i18n.py; aquí, solo el comportamiento de la orden."""

    def test_help_y_sin_argumentos_muestran_lo_mismo(self):
        a, b = io.StringIO(), io.StringIO()
        with redirect_stdout(a):
            self.assertEqual(cli.main(["help"]), 0)
        with redirect_stdout(b):
            self.assertEqual(cli.main([]), 0)
        self.assertEqual(a.getvalue(), b.getvalue())
        self.assertIn("REQUISITOS", a.getvalue())

    def test_orden_desconocida_remite_a_la_ayuda(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["haceralgo"])
        self.assertNotEqual(rc, 0)
        self.assertIn("python -m criba help", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
