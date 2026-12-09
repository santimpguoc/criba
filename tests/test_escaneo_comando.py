import unittest

from criba.escaneo import comando_tcp


class ComandoTcpTest(unittest.TestCase):
    def test_por_defecto_usa_temporizacion_prudente(self):
        o = comando_tcp("10.0.0.5", "t.xml")
        self.assertEqual(o[:2], ["nmap", "-sT"])
        self.assertIn("-T3", o)
        self.assertNotIn("--min-rate", o)
        self.assertEqual(o[-3:], ["-oX", "t.xml", "10.0.0.5"])

    def test_rapido_fuerza_ritmo_minimo_y_t4(self):
        o = comando_tcp("10.0.0.5", "t.xml", rapido=True)
        self.assertIn("-T4", o)
        self.assertNotIn("-T3", o)
        self.assertIn("-Pn", o)
        i = o.index("--min-rate")
        self.assertEqual(o[i + 1], "1000")
        j = o.index("--max-retries")
        self.assertEqual(o[j + 1], "2")
        # Sigue cubriendo todos los puertos y con detección de versión.
        self.assertIn("-p-", o)
        self.assertIn("-sV", o)

    def test_syn_scan_cuando_hay_privilegios(self):
        # Para equipos que filtran: SYN scan (requiere administrador), sin --unprivileged.
        o = comando_tcp("10.0.0.5", "t.xml", sin_privilegios=False, rapido=True)
        self.assertEqual(o[:2], ["nmap", "-sS"])
        self.assertNotIn("--unprivileged", o)
        self.assertNotIn("-sT", o)


if __name__ == "__main__":
    unittest.main()
