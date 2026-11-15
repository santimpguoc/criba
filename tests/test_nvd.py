"""Copia local de la NVD. La API de las pruebas es SINTÉTICA (respuestas inventadas con la estructura documentada
de la API 2.0); hay que contrastarla con una descarga real. Ninguna prueba abre conexiones."""

import io
import json
import sqlite3
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import aislar  # noqa: F401
from criba import __main__ as cli
from criba import nvd
from criba.i18n import fijar_idioma

T0 = datetime(2026, 11, 14, 8, 0, 0, tzinfo=timezone.utc)


def cpe(vendedor="openbsd", producto="openssh", version="*", parte="a", actualizacion="*"):
    return f"cpe:2.3:{parte}:{vendedor}:{producto}:{version}:{actualizacion}:*:*:*:*:*:*"


def criterio(c=None, vulnerable=True, **rango):
    return {"vulnerable": vulnerable, "criteria": c or cpe(), "matchCriteriaId": "X", **rango}


def vuln(cid="CVE-2024-0001", criterios=None, operador_conf=None, nodos=None, metricas=None, estado="Analyzed"):
    nodos = nodos if nodos is not None else [{"operator": "OR", "negate": False,
                                              "cpeMatch": criterios if criterios is not None else [criterio()]}]
    conf = {"nodes": nodos, **({"operator": operador_conf} if operador_conf else {})}
    return {"cve": {
        "id": cid, "published": "2024-01-02T10:00:00.000", "lastModified": "2024-02-03T11:00:00.000", "vulnStatus": estado,
        "descriptions": [{"lang": "en", "value": "texto que no se guarda"}],
        "metrics": metricas if metricas is not None else {
            "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
        "configurations": [conf],
    }}


class Api:
    """NVD de mentira: sirve `entradas` paginadas y anota cada petición. `fallos` es una lista de excepciones que
    se lanzan (una por petición) antes de empezar a responder bien."""

    def __init__(self, entradas, fallos=(), por_pagina=None):
        self.entradas, self.fallos, self.por_pagina = list(entradas), list(fallos), por_pagina
        self.peticiones, self.cabeceras, self.pausas = [], [], []

    def abrir(self, url, cabeceras):
        assert url.startswith(nvd.URL_API + "?"), url
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        self.peticiones.append(q)
        self.cabeceras.append(cabeceras)
        if self.fallos:
            f = self.fallos.pop(0)
            if isinstance(f, Exception):
                raise f
            return f
        ini = int(q["startIndex"])
        n = min(int(q["resultsPerPage"]), self.por_pagina or 10 ** 9)
        return json.dumps({"resultsPerPage": n, "startIndex": ini, "totalResults": len(self.entradas),
                           "vulnerabilities": self.entradas[ini:ini + n]}).encode()

    def actualizar(self, con, ahora=T0, **kw):
        return nvd.actualizar(con, abrir=self.abrir, dormir=self.pausas.append, ahora=lambda: ahora, **kw)


_ABIERTAS: list = []


def tearDownModule():
    for con in _ABIERTAS:
        con.close()


def _mem():
    con = sqlite3.connect(":memory:")
    _ABIERTAS.append(con)
    con.executescript(nvd.TABLAS)
    nvd._poner_meta(con, "esquema", nvd.ESQUEMA)
    con.commit()
    return con


def filas(con, cid=None):
    sql = "SELECT cve_id, parte, vendedor, producto, version, actualizacion, desde_inc, desde_exc, hasta_inc, hasta_exc, condicional FROM afecta"
    return sorted(con.execute(sql + (" WHERE cve_id = ?" if cid else ""), (cid,) if cid else ()).fetchall(), key=repr)


class CpeTest(unittest.TestCase):
    def test_partir(self):
        self.assertEqual(nvd.partir_cpe(cpe(version="9.6", actualizacion="p1")), ("a", "openbsd", "openssh", "9.6", "p1"))
        self.assertEqual(nvd.partir_cpe("cpe:2.3:o:Linux:Linux_Kernel:-:*:*:*:*:*:*:*"), ("o", "linux", "linux_kernel", "-", "*"))
        self.assertEqual(nvd.partir_cpe(r"cpe:2.3:a:foo\:bar:my\.app:1.0:*:*:*:*:*:*:*"), ("a", "foo:bar", "my.app", "1.0", "*"))
        self.assertEqual(nvd.partir_cpe(cpe(parte="h")), ("h", "openbsd", "openssh", "*", "*"))

    def test_no_validos(self):
        for malo in (None, 3, "", "cpe:/a:openbsd:openssh:9.6", "cpe:2.3:a:openbsd:openssh:9.6", cpe(parte="x"),
                     cpe() + ":extra", "cpe:2.3:a::openssh:1:*:*:*:*:*:*:*", "cpe:2.3:a:v::1:*:*:*:*:*:*:*",
                     cpe(producto="x" * 2000)):
            self.assertIsNone(nvd.partir_cpe(malo), malo)


class ExtraerTest(unittest.TestCase):
    def test_entrada_normal(self):
        fila, crit = nvd.extraer(vuln(criterios=[criterio(versionStartIncluding="8.0", versionEndExcluding="9.8"),
                                                 criterio(cpe(version="7.4", actualizacion="p1"))]))
        self.assertEqual(fila, ("CVE-2024-0001", "2024-01-02T10:00:00.000", "2024-02-03T11:00:00.000", "Analyzed", "HIGH", 7.5))
        self.assertEqual(crit, [
            ("CVE-2024-0001", "a", "openbsd", "openssh", "*", "*", "8.0", None, None, "9.8", 0),
            ("CVE-2024-0001", "a", "openbsd", "openssh", "7.4", "p1", None, None, None, None, 0),
        ])

    def test_solo_criterios_vulnerables_y_sin_duplicados(self):
        _, crit = nvd.extraer(vuln(criterios=[criterio(), criterio(), criterio(cpe("canonical", "ubuntu_linux", parte="o"), vulnerable=False)]))
        self.assertEqual(len(crit), 1)

    def test_configuracion_condicional(self):
        nodos = [{"operator": "OR", "cpeMatch": [criterio()]},
                 {"operator": "OR", "cpeMatch": [criterio(cpe("microsoft", "windows", parte="o"), vulnerable=False)]}]
        _, crit = nvd.extraer(vuln(nodos=nodos, operador_conf="AND"))
        self.assertEqual([c[-1] for c in crit], [1])
        _, crit = nvd.extraer(vuln(nodos=nodos[:1], operador_conf="AND"))  # un solo nodo: no hay condición
        self.assertEqual([c[-1] for c in crit], [0])

    def test_nodos_negados_o_mal_formados_se_ignoran(self):
        nodos = [{"operator": "OR", "negate": True, "cpeMatch": [criterio(cpe(producto="apache"))]}, "x", {"cpeMatch": "x"},
                 {"cpeMatch": [None, {"vulnerable": True}, {"vulnerable": "true", "criteria": cpe()},
                               criterio("cpe:2.3:a:mal"), criterio(versionEndExcluding=5), criterio(cpe(producto="nginx"))]}]
        _, crit = nvd.extraer(vuln(nodos=nodos))
        self.assertEqual([(c[3], c[9]) for c in crit], [("nginx", None), ("openssh", None)])

    def test_gravedad(self):
        g = lambda m: nvd.extraer(vuln(metricas=m))[0][4:]  # noqa: E731
        self.assertEqual(g({}), (None, None))
        self.assertEqual(g("x"), (None, None))
        self.assertEqual(g({"cvssMetricV2": [{"baseSeverity": "medium", "cvssData": {"baseScore": 5}}]}), ("MEDIUM", 5.0))
        v31 = {"type": "Secondary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
        pri = {"type": "Primary", "cvssData": {"baseScore": 6.1, "baseSeverity": "MEDIUM"}}
        self.assertEqual(g({"cvssMetricV31": [v31, pri]}), ("MEDIUM", 6.1))  # se prefiere la principal
        self.assertEqual(g({"cvssMetricV2": [pri], "cvssMetricV40": [v31]}), ("CRITICAL", 9.8))  # y la versión más reciente
        self.assertEqual(g({"cvssMetricV31": [{"cvssData": {"baseScore": 99, "baseSeverity": "X"}}, "y"]}), (None, None))
        self.assertEqual(g({"cvssMetricV31": [{"cvssData": {"baseScore": True}}]}), (None, None))

    def test_entradas_no_validas(self):
        for malo in (None, "x", {}, {"cve": None}, {"cve": {}}, {"cve": {"id": 5}}, {"cve": {"id": "CVE-24-1"}},
                     {"cve": {"id": "CVE-2024-0001; DROP TABLE cve"}}):
            self.assertIsNone(nvd.extraer(malo), malo)
        fila, crit = nvd.extraer({"cve": {"id": "CVE-2024-12345", "published": 3, "configurations": "x"}})
        self.assertEqual((fila, crit), (("CVE-2024-12345", None, None, None, None, None), []))

    def test_no_se_guardan_descripciones(self):
        con = _mem()
        nvd.guardar(con, [vuln()])
        self.assertNotIn("texto que no se guarda", "\n".join(con.iterdump()))


class ActualizarTest(unittest.TestCase):
    def test_descarga_completa_paginada(self):
        entradas = [vuln(f"CVE-2024-{i:04d}") for i in range(5)] + [{"cve": {"id": "mala"}}]
        api, con = Api(entradas, por_pagina=2), _mem()
        vistos = []
        r = api.actualizar(con, progreso=lambda h, t: vistos.append((h, t)))
        self.assertEqual((r.modo, r.peticiones, r.vulnerabilidades, r.hasta), ("completa", 3, 5, "2026-11-14T08:00:00+00:00"))
        self.assertEqual([p["startIndex"] for p in api.peticiones], ["0", "2", "4"])
        self.assertTrue(all(p["resultsPerPage"] == "2000" and "lastModStartDate" not in p for p in api.peticiones))
        self.assertEqual(api.pausas, [6.0, 6.0])  # pausa entre peticiones, no antes de la primera
        self.assertEqual(vistos, [(2, 6), (4, 6), (6, 6)])
        e = nvd.estado(con)
        self.assertEqual((e.ultima_actualizacion, e.total_cves, e.total_criterios, e.descarga_a_medias),
                         ("2026-11-14T08:00:00+00:00", 5, 5, False))
        self.assertEqual(e.dias(T0 + timedelta(days=3, hours=5)), 3)

    def test_la_fecha_es_la_del_comienzo_de_la_descarga(self):
        api, con = Api([vuln()]), _mem()
        reloj = iter([T0, T0 + timedelta(hours=1)])
        nvd.actualizar(con, abrir=api.abrir, dormir=lambda s: None, ahora=lambda: next(reloj))
        self.assertEqual(nvd.estado(con).ultima_actualizacion, "2026-11-14T08:00:00+00:00")

    def test_descarga_cortada_se_reanuda_donde_quedo(self):
        entradas = [vuln(f"CVE-2024-{i:04d}") for i in range(5)]
        con = _mem()
        api = Api(entradas, por_pagina=2)
        respuestas = iter([None, None] + [OSError("sin red")] * nvd.REINTENTOS)

        def abrir(url, cab):
            r = next(respuestas)
            if r is not None:
                api.peticiones.append("fallo")
                raise r
            return api.abrir(url, cab)

        with self.assertRaises(nvd.ErrorNvd):
            nvd.actualizar(con, abrir=abrir, dormir=lambda s: None, ahora=lambda: T0)
        e = nvd.estado(con)
        self.assertEqual((e.ultima_actualizacion, e.total_cves, e.descarga_a_medias), (None, 4, True))
        api2 = Api(entradas, por_pagina=2)
        r = api2.actualizar(con, ahora=T0 + timedelta(hours=2))
        self.assertEqual([p["startIndex"] for p in api2.peticiones], ["4"])  # no vuelve a empezar
        e = nvd.estado(con)
        # la fecha sigue siendo la del primer intento: lo cambiado desde entonces lo traerá la incremental
        self.assertEqual((r.modo, e.ultima_actualizacion, e.total_cves, e.descarga_a_medias),
                         ("completa", "2026-11-14T08:00:00+00:00", 5, False))

    def test_incremental_solo_pide_lo_modificado_y_sustituye(self):
        con = _mem()
        Api([vuln("CVE-2024-0001"), vuln("CVE-2024-0002")]).actualizar(con)
        nuevo = vuln("CVE-2024-0001", criterios=[criterio(cpe(producto="nginx"), versionEndExcluding="1.25.0")], estado="Modified")
        api = Api([nuevo, vuln("CVE-2025-0003")])
        r = api.actualizar(con, ahora=T0 + timedelta(days=10))
        self.assertEqual((r.modo, r.peticiones, r.vulnerabilidades, r.hasta), ("incremental", 1, 2, "2026-11-24T08:00:00+00:00"))
        self.assertEqual(api.peticiones[0]["lastModStartDate"], "2026-11-14T08:00:00.000+00:00")
        self.assertEqual(api.peticiones[0]["lastModEndDate"], "2026-11-24T08:00:00.000+00:00")
        self.assertEqual(nvd.estado(con).total_cves, 3)
        self.assertEqual([f[3] for f in filas(con, "CVE-2024-0001")], ["nginx"])  # los criterios antiguos se sustituyen
        self.assertEqual(con.execute("SELECT estado FROM cve WHERE id='CVE-2024-0001'").fetchone()[0], "Modified")
        self.assertEqual(nvd.estado(con).ultima_actualizacion, "2026-11-24T08:00:00+00:00")

    def test_incremental_en_ventanas_de_120_dias(self):
        con = _mem()
        Api([]).actualizar(con)
        api = Api([])
        api.actualizar(con, ahora=T0 + timedelta(days=300))
        rangos = [(p["lastModStartDate"][:10], p["lastModEndDate"][:10]) for p in api.peticiones]
        self.assertEqual(rangos, [("2026-11-14", "2027-03-14"), ("2027-03-14", "2027-07-12"), ("2027-07-12", "2027-09-10")])

    def test_incremental_cortada_no_adelanta_la_fecha(self):
        con = _mem()
        Api([vuln("CVE-2024-0001")]).actualizar(con)
        api = Api([vuln("CVE-2025-0001"), vuln("CVE-2025-0002")], por_pagina=1)
        respuestas = iter([None] + [OSError("x")] * nvd.REINTENTOS)

        def abrir(url, cab):
            r = next(respuestas)
            if r is not None:
                raise r
            return api.abrir(url, cab)

        with self.assertRaises(nvd.ErrorNvd):
            nvd.actualizar(con, abrir=abrir, dormir=lambda s: None, ahora=lambda: T0 + timedelta(days=5))
        con.rollback()
        e = nvd.estado(con)
        self.assertEqual((e.ultima_actualizacion, e.total_cves), ("2026-11-14T08:00:00+00:00", 1))

    def test_sin_cambios_no_pide_nada(self):
        con = _mem()
        Api([]).actualizar(con)
        api = Api([])
        r = api.actualizar(con)  # misma hora
        self.assertEqual((r.peticiones, len(api.peticiones)), (0, 0))

    def test_reintentos(self):
        http = lambda c: urllib.error.HTTPError("u", c, "x", {}, None)  # noqa: E731
        api, con = Api([vuln()], fallos=[http(403), TimeoutError(), b"no es json", b'{"vulnerabilities": 3}']), _mem()
        r = api.actualizar(con)
        self.assertEqual((r.peticiones, r.vulnerabilidades), (5, 1))
        self.assertEqual(api.pausas, [30.0, 60.0, 90.0, 120.0])

    def test_conexion_cortada_a_mitad_de_respuesta_se_reintenta(self):
        # Visto en la primera descarga real (14/11/2026): http.client.IncompleteRead no es un OSError.
        import http.client
        import zlib
        cortes = [http.client.IncompleteRead(b"x" * 10), http.client.RemoteDisconnected("x"), EOFError("gzip cortado"),
                  zlib.error("x")]
        api, con = Api([vuln()], fallos=cortes), _mem()
        r = api.actualizar(con)
        self.assertEqual((r.peticiones, r.vulnerabilidades), (5, 1))

    def test_se_rinde_tras_los_reintentos_y_no_insiste_con_un_400(self):
        api = Api([vuln()], fallos=[OSError("x")] * 10)
        with self.assertRaisesRegex(nvd.ErrorNvd, "no ha respondido"):
            api.actualizar(_mem())
        self.assertEqual(len(api.peticiones), nvd.REINTENTOS)
        api = Api([vuln()], fallos=[urllib.error.HTTPError("u", 400, "x", {}, None)])
        with self.assertRaisesRegex(nvd.ErrorNvd, "HTTP 400"):
            api.actualizar(_mem())
        self.assertEqual(len(api.peticiones), 1)

    def test_respuestas_con_formato_inesperado(self):
        for mala in (b"[]", b'{"totalResults": 1}', b'{"totalResults": "1", "vulnerabilities": []}',
                     b'{"totalResults": -1, "vulnerabilities": []}', b'{"totalResults": true, "vulnerabilities": []}'):
            api = Api([], fallos=[mala] * nvd.REINTENTOS)
            with self.assertRaises(nvd.ErrorNvd, msg=mala):
                api.actualizar(_mem())

    def test_clave_de_api(self):
        api = Api([vuln(f"CVE-2024-{i:04d}") for i in range(3)], por_pagina=2)
        api.actualizar(_mem(), clave_api="secreta")
        self.assertTrue(all(c.get("apiKey") == "secreta" for c in api.cabeceras))
        self.assertEqual(api.pausas, [0.7])
        self.assertTrue(all("secreta" not in json.dumps(p) for p in api.peticiones))  # nunca en la dirección
        api = Api([vuln()])
        api.actualizar(_mem())
        self.assertNotIn("apiKey", api.cabeceras[0])
        self.assertIn("CRIBA", api.cabeceras[0]["User-Agent"])

    def test_pagina_vacia_inesperada_no_entra_en_bucle(self):
        api = Api([], fallos=[b'{"totalResults": 50, "vulnerabilities": []}'])
        r = api.actualizar(_mem())
        self.assertEqual(r.peticiones, 1)

    def test_novedades(self):
        con = _mem()
        with self.assertRaises(nvd.ErrorNvd):
            nvd.novedades(con, abrir=Api([]).abrir, dormir=lambda s: None, ahora=lambda: T0)
        Api([vuln()]).actualizar(con)
        api = Api([vuln("CVE-2025-0001"), vuln("CVE-2025-0002")])
        n = nvd.novedades(con, abrir=api.abrir, dormir=api.pausas.append, ahora=lambda: T0 + timedelta(days=130))
        self.assertEqual(n, 4)  # dos ventanas, dos entradas en cada una (API de mentira)
        self.assertTrue(all(p["resultsPerPage"] == "1" for p in api.peticiones))
        self.assertEqual(nvd.estado(con).total_cves, 1)  # no descarga nada

    def test_direccion_no_permitida(self):
        with self.assertRaises(nvd.ErrorNvd):
            nvd._abrir_url("https://example.org/rest/json/cves/2.0?x=1", {})
        with self.assertRaises(nvd.ErrorNvd):
            nvd._abrir_url(nvd.URL_API + ".evil.example/?x=1", {})


class BaseTest(unittest.TestCase):
    def test_crear_y_reabrir(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / "sub" / "nvd.sqlite"
            with self.assertRaises(nvd.ErrorNvd):
                nvd.abrir_base(ruta, crear=False)
            con = nvd.abrir_base(ruta)
            Api([vuln()]).actualizar(con)
            con.close()
            con = nvd.abrir_base(ruta, crear=False)
            self.assertEqual(nvd.estado(con).total_cves, 1)
            con.close()

    def test_descarga_cortada_conserva_en_disco_las_paginas_completas(self):
        entradas = [vuln(f"CVE-2024-{i:04d}") for i in range(5)]
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / "nvd.sqlite"
            con = nvd.abrir_base(ruta)
            api = Api(entradas, por_pagina=2)
            respuestas = iter([None, None] + [OSError("sin red")] * nvd.REINTENTOS)

            def abrir(url, cab):
                r = next(respuestas)
                if r is not None:
                    raise r
                return api.abrir(url, cab)

            with self.assertRaises(nvd.ErrorNvd):
                nvd.actualizar(con, abrir=abrir, dormir=lambda s: None, ahora=lambda: T0)
            con.close()  # como si el programa terminara: lo no confirmado se pierde
            con = nvd.abrir_base(ruta, crear=False)
            e = nvd.estado(con)
            self.assertEqual((e.total_cves, e.descarga_a_medias), (4, True))
            self.assertEqual(nvd._meta(con, "completa_indice"), "4")
            con.close()

    def test_fichero_que_no_es_una_base_o_es_de_otro_esquema(self):
        with tempfile.TemporaryDirectory() as d:
            mala = Path(d) / "mala.sqlite"
            mala.write_text("esto no es sqlite, es un fichero de texto cualquiera" * 50, encoding="utf-8")
            with self.assertRaises(nvd.ErrorNvd):
                nvd.abrir_base(mala)
            otra = Path(d) / "otra.sqlite"
            con = nvd.abrir_base(otra)
            nvd._poner_meta(con, "esquema", "99")
            con.commit()
            con.close()
            with self.assertRaisesRegex(nvd.ErrorNvd, "esquema 99"):
                nvd.abrir_base(otra)


class CliTest(unittest.TestCase):
    def setUp(self):
        fijar_idioma("es")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "v" / "nvd.sqlite"

    def correr(self, args, api=None, respuesta="s", entorno=None):
        api = api or Api([vuln("CVE-2024-0001"), vuln("CVE-2024-0002")])

        def sin_teclado(_=""):
            raise AssertionError("no debía preguntar")

        buf = io.StringIO()
        with mock.patch.object(nvd, "_abrir_url", api.abrir), mock.patch.object(nvd.time, "sleep", api.pausas.append), \
             mock.patch("builtins.input", (lambda _="": respuesta) if respuesta is not None else sin_teclado), \
             mock.patch.dict("os.environ", entorno or {}, clear=False), redirect_stdout(buf):
            rc = cli.main(["vulns", *args, "--db", str(self.db)])
        return rc, buf.getvalue(), api

    def test_status_sin_base(self):
        rc, salida, api = self.correr(["status"], respuesta=None)
        self.assertEqual(rc, 0)
        self.assertIn("No hay copia local", salida)
        self.assertIn("vulns update", salida)
        self.assertFalse(self.db.exists())  # status no crea nada
        self.assertEqual(api.peticiones, [])

    def test_update_pide_confirmacion_y_avisa_de_lo_que_hace(self):
        rc, salida, api = self.correr(["update"], respuesta="n")
        self.assertEqual(rc, 1)
        self.assertIn("services.nvd.nist.gov", salida)
        self.assertIn("No envía ningún dato de tus dispositivos", salida)
        self.assertIn("Primera descarga", salida)
        self.assertIn("Cancelado", salida)
        self.assertEqual(api.peticiones, [])

    def test_update_descarga_y_status_muestra_la_fecha(self):
        rc, salida, api = self.correr(["update"])
        self.assertEqual(rc, 0)
        self.assertIn("2 de 2", salida)
        self.assertIn("2 entradas guardadas en 1 peticiones", salida)
        self.assertIn("Contenido: 2 vulnerabilidades, 2 criterios", salida)
        rc, salida, api = self.correr(["status"], respuesta=None)
        self.assertEqual(rc, 0)
        self.assertRegex(salida, r"Última actualización: 20\d\d-\d\d-\d\dT[\d:]+\+00:00 \(hace 0 días\)")
        self.assertIn(str(self.db), salida)
        self.assertEqual(api.peticiones, [])  # status sin --check no toca la red

    def test_segunda_vez_es_incremental(self):
        self.correr(["update", "--yes"], respuesta=None)
        rc, salida, api = self.correr(["update", "--yes"], respuesta=None)
        self.assertEqual(rc, 0)
        self.assertIn("solo lo añadido o modificado desde", salida)
        self.assertTrue(all("lastModStartDate" in p for p in api.peticiones))

    def test_fallo_de_red_se_explica_y_se_puede_reanudar(self):
        rc, salida, _ = self.correr(["update", "--yes"], api=Api([vuln()], fallos=[OSError("sin red")] * 9), respuesta=None)
        self.assertEqual(rc, 1)
        self.assertIn("Descarga interrumpida", salida)
        rc, salida, _ = self.correr(["status"], respuesta=None)
        self.assertIn("ninguna completa todavía", salida)
        self.assertIn("a medias", salida)
        rc, salida, _ = self.correr(["update"], respuesta="s")
        self.assertEqual(rc, 0)
        self.assertIn("Se reanudará", salida)

    def test_check_pide_confirmacion_y_cuenta_las_novedades(self):
        self.correr(["update", "--yes"], respuesta=None)
        rc, salida, api = self.correr(["status", "--check"], respuesta="n")
        self.assertEqual((rc, api.peticiones), (1, []))
        self.assertIn("services.nvd.nist.gov", salida)
        with mock.patch.object(nvd, "novedades", lambda con, **k: 7):
            rc, salida, _ = self.correr(["status", "--check", "--yes"], respuesta=None)
        self.assertIn("7 entradas nuevas o modificadas", salida)
        with mock.patch.object(nvd, "novedades", lambda con, **k: 0):
            rc, salida, _ = self.correr(["status", "--check", "--yes"], respuesta=None)
        self.assertIn("está al día", salida)

    def test_clave_de_api_del_entorno(self):
        rc, salida, api = self.correr(["update", "--yes"], respuesta=None, entorno={"CRIBA_NVD_API_KEY": "abc"})
        self.assertEqual(api.cabeceras[0].get("apiKey"), "abc")
        self.assertIn("CRIBA_NVD_API_KEY", salida)
        self.assertNotIn("abc", salida)

    def test_base_no_valida(self):
        self.db.parent.mkdir(parents=True)
        self.db.write_text("no soy sqlite " * 100, encoding="utf-8")
        for orden in (["status"], ["update", "--yes"]):
            rc, salida, api = self.correr(orden, respuesta=None)
            self.assertEqual((rc, api.peticiones), (1, []), orden)
            self.assertIn("Error", salida)

    def test_vulns_sin_accion_muestra_el_estado(self):
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch.object(nvd, "_abrir_url", lambda *a: self.fail("red")):
            import os
            anterior = os.getcwd()
            os.chdir(self.tmp.name)
            try:
                rc = cli.main(["vulns"])
            finally:
                os.chdir(anterior)
        self.assertEqual(rc, 0)
        self.assertIn("No hay copia local", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
