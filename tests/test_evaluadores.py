import io
import aislar  # noqa: F401  (aísla la configuración del usuario)
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from criba.__main__ import main
from criba.catalogos import cargar_catalogos
from criba.dispositivo import crear_dispositivo
from criba.escaneo import (
    expandir_puertos, leer_xml_nmap, precondiciones_tcp, precondiciones_udp, resumir_puertos,
)
from criba.estados import Estado
from criba.evaluadores import EVALUADORES, Contexto, evaluar_control
from criba import evaluadores as _ev
from criba.matriz import cargar_matriz

RAIZ = Path(__file__).resolve().parents[1]
M = cargar_matriz(RAIZ / "matriz" / "criba_matriz_v0.3.yaml")
CATS = cargar_catalogos(RAIZ / "catalogos")


def xml(protocolo="tcp", pedidos="1-65535", puertos=(), host="up", exit_="success", extra=""):
    """XML de Nmap SINTÉTICO (no procede de un escaneo real). puertos: (num, estado, servicio, producto, tunel)."""
    ps = ""
    for p in puertos:
        num, estado, serv, prod, tun, met = (list(p) + [None] * 6)[:6]
        sv = f'<service name="{serv}"' if serv else "<service"
        if prod:
            sv += f' product="{prod}"'
        if tun:
            sv += f' tunnel="{tun}"'
        sv += f' method="{met or "probed"}"'
        sv += "/>"
        ps += f'<port protocol="{protocolo}" portid="{num}"><state state="{estado}"/>{sv}</port>'
    return (
        f'<nmaprun scanner="nmap" args="nmap test" start="1762500000" version="7.95">'
        f'<scaninfo type="connect" protocol="{protocolo}" numservices="1" services="{pedidos}"/>'
        f'<host><status state="{host}"/><ports>{extra}{ps}</ports></host>'
        f'<runstats><finished exit="{exit_}"/></runstats></nmaprun>'
    )


def ctx(tcp=None, udp=None, cats=CATS):
    return Contexto(
        tcp=leer_xml_nmap(tcp) if tcp else None,
        udp=leer_xml_nmap(udp) if udp else None,
        catalogos=cats,
    )


def est(cid, c):
    return evaluar_control(M, cid, c).resultado.estado


UDP_OK = xml("udp", "161,5683")


class LecturaTest(unittest.TestCase):
    def test_puertos(self):
        self.assertEqual(expandir_puertos("1-3,22"), {1, 2, 3, 22})
        self.assertEqual(resumir_puertos(frozenset({1, 2, 3, 22})), "1-3,22")

    def test_xml_no_valido(self):
        for t in ("<a>", "<x/>", "<nmaprun/>"):
            with self.assertRaises(ValueError):
                leer_xml_nmap(t)

    def test_varios_hosts_se_rechazan(self):
        t = xml().replace("</nmaprun>", "<host><status state='up'/></host></nmaprun>")
        with self.assertRaises(ValueError):
            leer_xml_nmap(t)

    def test_precondiciones_tcp(self):
        p = precondiciones_tcp(leer_xml_nmap(xml(puertos=[(80, "open", "http")])))
        self.assertTrue(all(p.values()))
        self.assertFalse(precondiciones_tcp(leer_xml_nmap(xml(pedidos="1-1000")))["PRE-ESCANEO-TCP-COMPLETO"])
        self.assertFalse(precondiciones_tcp(leer_xml_nmap(xml(exit_="error")))["PRE-ESCANEO-TCP-COMPLETO"])
        self.assertFalse(precondiciones_tcp(leer_xml_nmap(xml(host="down")))["PRE-ESCANEO-HOST"])
        self.assertFalse(precondiciones_tcp(None)["PRE-ESCANEO-HOST"])

    def test_precondiciones_udp(self):
        l = frozenset({161, 5683})
        self.assertTrue(all(precondiciones_udp(leer_xml_nmap(UDP_OK), l).values()))
        self.assertFalse(precondiciones_udp(leer_xml_nmap(xml("udp", "161")), l)["PRE-UDP-COMPLETO"])
        self.assertFalse(precondiciones_udp(None, l)["PRE-UDP-COMPLETO"])


class C01Test(unittest.TestCase):
    def test_conforme(self):
        self.assertEqual(est("CRIBA-C01", ctx(xml(puertos=[(443, "open", "https")]))), Estado.CUMPLE)

    def test_telnet_en_puerto_no_estandar(self):
        self.assertEqual(est("CRIBA-C01", ctx(xml(puertos=[(2323, "open", "telnet")]))), Estado.NO_CUMPLE)

    def test_telnet_gana_aunque_el_escaneo_sea_parcial(self):
        c = ctx(xml(pedidos="1-1000", puertos=[(23, "open", "telnet")]))
        self.assertEqual(est("CRIBA-C01", c), Estado.NO_CUMPLE)

    def test_servicio_solo_por_tabla_no_cuenta_como_identificado(self):
        # Nmap asigna un nombre por el número de puerto sin confirmarlo: ni cumple ni no_cumple
        c = ctx(xml(puertos=[(2323, "open", "3d-nfsd", None, None, "table")]))
        self.assertEqual(est("CRIBA-C01", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_telnet_solo_por_tabla_no_es_incumplimiento(self):
        c = ctx(xml(puertos=[(23, "open", "telnet", None, None, "table")]))
        self.assertEqual(est("CRIBA-C01", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_puerto_cerrado_con_nombre_de_servicio_no_cuenta(self):
        c = ctx(xml(puertos=[(23, "closed", "telnet")]))
        self.assertEqual(est("CRIBA-C01", c), Estado.CUMPLE)

    def test_puerto_filtrado_es_inconcluso(self):
        c = ctx(xml(puertos=[(22, "filtered", "ssh")]))
        self.assertEqual(est("CRIBA-C01", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_filtrados_en_extraports_son_inconclusos(self):
        extra = '<extraports state="filtered" count="65000"/>'
        self.assertEqual(est("CRIBA-C01", ctx(xml(extra=extra))), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_escaneo_interrumpido(self):
        self.assertEqual(est("CRIBA-C01", ctx(xml(exit_="error"))), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_servicio_sin_identificar(self):
        c = ctx(xml(puertos=[(9000, "open", "unknown")]))
        self.assertEqual(est("CRIBA-C01", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_host_caido(self):
        self.assertEqual(est("CRIBA-C01", ctx(xml(host="down"))), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_sin_escaneo(self):
        self.assertEqual(est("CRIBA-C01", ctx()), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_catalogo_ausente_no_da_cumple(self):
        c = ctx(xml(puertos=[(443, "open", "https")]), cats={})
        self.assertEqual(est("CRIBA-C01", c), Estado.SIN_EVIDENCIA_SUFICIENTE)


class C10Test(unittest.TestCase):
    def test_conforme(self):
        self.assertEqual(est("CRIBA-C10", ctx(xml(puertos=[(443, "open", "https")]), UDP_OK)), Estado.CUMPLE)

    def test_mqtt_sin_tls(self):
        c = ctx(xml(puertos=[(1883, "open", "mqtt")]), UDP_OK)
        self.assertEqual(est("CRIBA-C10", c), Estado.NO_CUMPLE)

    def test_mosquitto_con_su_nombre_real_sin_tls(self):
        # Nmap 7.993 contra mosquitto 2.0.18 (12/11/2026): name="mosquitto version 2.0.18"
        c = ctx(xml(puertos=[(1883, "open", "mosquitto version 2.0.18")]), UDP_OK)
        self.assertEqual(est("CRIBA-C10", c), Estado.NO_CUMPLE)
        c = ctx(xml(puertos=[(8883, "open", "mosquitto version 2.0.18", None, "ssl")]), UDP_OK)
        self.assertEqual(est("CRIBA-C10", c), Estado.CUMPLE)

    def test_el_patron_no_casa_con_nombres_parecidos(self):
        c = ctx(xml(puertos=[(1883, "open", "no-mosquitto"), (80, "open", "mqtt-proxy")]), UDP_OK)
        self.assertEqual(est("CRIBA-C10", c), Estado.CUMPLE)

    def test_mqtt_con_tunel_ssl_no_cuenta(self):
        c = ctx(xml(puertos=[(8883, "open", "mqtt", None, "ssl")]), UDP_OK)
        self.assertEqual(est("CRIBA-C10", c), Estado.CUMPLE)

    def test_snmp_v2c(self):
        u = xml("udp", "161,5683", puertos=[(161, "open", "snmp", "SNMPv2c")])
        self.assertEqual(est("CRIBA-C10", ctx(xml(), u)), Estado.NO_CUMPLE)

    def test_snmp_v3_no_cuenta(self):
        u = xml("udp", "161,5683", puertos=[(161, "open", "snmp", "SNMPv3 server")])
        self.assertEqual(est("CRIBA-C10", ctx(xml(), u)), Estado.CUMPLE)

    def test_sin_escaneo_udp_es_inconcluso(self):
        self.assertEqual(est("CRIBA-C10", ctx(xml())), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_udp_open_filtered_es_inconcluso(self):
        u = xml("udp", "161,5683", puertos=[(161, "open|filtered", "snmp")])
        self.assertEqual(est("CRIBA-C10", ctx(xml(), u)), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_udp_con_lista_incompleta(self):
        self.assertEqual(est("CRIBA-C10", ctx(xml(), xml("udp", "161"))), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_udp_con_host_caido_no_da_cumple(self):
        # Caso real (7 nov): el UDP dio "host caído" y C10 salió cumple sin haber mirado ningún puerto.
        u = xml("udp", "161,5683", host="down")
        self.assertEqual(est("CRIBA-C10", ctx(xml(), u)), Estado.SIN_EVIDENCIA_SUFICIENTE)
        # C12 solo exige el escaneo TCP en la matriz: el UDP caído no le afecta.
        self.assertEqual(est("CRIBA-C12", ctx(xml(), u)), Estado.CUMPLE)

    def test_protocolo_propietario_sin_identificar(self):
        c = ctx(xml(puertos=[(7000, "open", "unknown")]), UDP_OK)
        self.assertEqual(est("CRIBA-C10", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_sin_catalogo_no_hay_cumple_por_ausencia(self):
        cats = {k: v for k, v in CATS.items() if k != "protocolos_sin_cifrar"}
        self.assertEqual(est("CRIBA-C10", ctx(xml(), UDP_OK, cats)), Estado.SIN_EVIDENCIA_SUFICIENTE)


class C12Test(unittest.TestCase):
    def test_conforme(self):
        self.assertEqual(est("CRIBA-C12", ctx(xml(puertos=[(443, "open", "https")]))), Estado.CUMPLE)

    def test_adb_abierto(self):
        self.assertEqual(est("CRIBA-C12", ctx(xml(puertos=[(5555, "open", "adb")]))), Estado.NO_CUMPLE)

    def test_catalogo_depuracion_sin_gdbserver(self):
        self.assertNotIn("gdbserver", [e["servicio"] for e in CATS["depuracion"].entradas])

    def test_servicio_no_identificado(self):
        c = ctx(xml(puertos=[(5555, "open", "unknown")]))
        self.assertEqual(est("CRIBA-C12", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_sin_catalogo(self):
        self.assertEqual(est("CRIBA-C12", ctx(xml(), cats={})), Estado.SIN_EVIDENCIA_SUFICIENTE)


class CatalogosYCliTest(unittest.TestCase):
    def test_catalogos_cargan(self):
        self.assertEqual(set(CATS), {"servicios_heredados", "protocolos_sin_cifrar", "depuracion"})

    def test_cobertura_completa_de_evaluadores(self):
        # Tras implementar C13 y C18, los 22 controles de la matriz tienen evaluador.
        self.assertEqual(set(M.controles), set(EVALUADORES))

    def test_control_desconocido_lanza_keyerror(self):
        with self.assertRaises(KeyError):
            evaluar_control(M, "CRIBA-C99", ctx())

    def test_control_sin_evaluador_lanza_notimplemented(self):
        # La rama que protege un control sin evaluador sigue viva aunque hoy estén todos.
        guardado = _ev.EVALUADORES.pop("CRIBA-C13")
        try:
            with self.assertRaises(NotImplementedError):
                evaluar_control(M, "CRIBA-C13", ctx())
        finally:
            _ev.EVALUADORES["CRIBA-C13"] = guardado

    def test_cli_evaluar(self):
        with tempfile.TemporaryDirectory() as d:
            t = Path(d) / "tcp.xml"
            t.write_text(xml(puertos=[(23, "open", "telnet")]), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["evaluate", "--matrix", str(RAIZ / "matriz" / "criba_matriz_v0.3.yaml"),
                           "--catalogs", str(RAIZ / "catalogos"), "--tcp", str(t), "--control", "CRIBA-C01"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())[0]["estado"], "no_cumple")

    def test_cli_comandos(self):
        with tempfile.TemporaryDirectory() as d:
            crear_dispositivo(d, "cam1", "192.168.50.10", "x")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["commands", f"{d}/cam1", "--catalogs", str(RAIZ / "catalogos")])
            self.assertEqual(rc, 0)
            self.assertIn("-p-", buf.getvalue())
            self.assertIn("161,5683", buf.getvalue())
            self.assertIn("192.168.50.10", buf.getvalue())
            self.assertNotIn(".tmp", buf.getvalue())


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------- C02: servicios frente a la lista declarada

def aport_c02(puertos, **extra):
    e = {"aportado": True, "referencia": "manual del fabricante, p. 12",
         "servicios_declarados": [{"puerto": p} for p in puertos]}
    e.update(extra)
    return {"CRIBA-C02": e}


def ctx_c02(tcp, aportaciones=None):
    return Contexto(tcp=leer_xml_nmap(tcp) if tcp else None, udp=None, catalogos=CATS, aportaciones=aportaciones or {})


ABIERTOS = [(22, "open", "ssh", "OpenSSH"), (23, "open", "telnet")]


class C02Test(unittest.TestCase):
    def test_todo_declarado_es_cumple(self):
        c = ctx_c02(xml(puertos=ABIERTOS), aport_c02([22, 23]))
        self.assertEqual(est("CRIBA-C02", c), Estado.CUMPLE)

    def test_servicio_abierto_no_declarado(self):
        r = evaluar_control(M, "CRIBA-C02", ctx_c02(xml(puertos=ABIERTOS), aport_c02([22])))
        self.assertEqual(r.resultado.estado, Estado.NO_CUMPLE)
        self.assertEqual(r.evidencia["no_declarados"], ["23/tcp:telnet"])
        self.assertEqual(r.evidencia["fuente_lista"], "manual del fabricante, p. 12")
        self.assertNotIn("udp", r.evidencia)

    def test_sin_lista_requiere_evidencia_documental(self):
        self.assertEqual(est("CRIBA-C02", ctx_c02(xml(puertos=ABIERTOS))), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_sin_lista_ni_escaneo_tambien_documental(self):
        # La regla E de la matriz va antes que las precondiciones.
        self.assertEqual(est("CRIBA-C02", ctx_c02(None)), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_lista_sin_fuente_no_cuenta(self):
        a = aport_c02([22, 23]); del a["CRIBA-C02"]["referencia"]
        self.assertEqual(est("CRIBA-C02", ctx_c02(xml(puertos=ABIERTOS), a)), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_aportado_debe_ser_booleano_true(self):
        a = aport_c02([22, 23], aportado="true")
        self.assertEqual(est("CRIBA-C02", ctx_c02(xml(puertos=ABIERTOS), a)), Estado.REQUIERE_EVIDENCIA_DOCUMENTAL)

    def test_lista_mal_formada_no_cuenta_y_se_explica(self):
        for mala in ("22", [22], [{"puerto": "22"}], [{"puerto": True}], [{"puerto": 0}], [{"puerto": 70000}], [{"servicio": "ssh"}]):
            a = aport_c02([]); a["CRIBA-C02"]["servicios_declarados"] = mala
            r = evaluar_control(M, "CRIBA-C02", ctx_c02(xml(puertos=ABIERTOS), a))
            self.assertEqual(r.resultado.estado, Estado.REQUIERE_EVIDENCIA_DOCUMENTAL, mala)
            self.assertIn("no utilizable", r.evidencia["lista_declarada"])

    def test_lista_vacia_valida(self):
        self.assertEqual(est("CRIBA-C02", ctx_c02(xml(), aport_c02([]))), Estado.CUMPLE)
        self.assertEqual(est("CRIBA-C02", ctx_c02(xml(puertos=ABIERTOS), aport_c02([]))), Estado.NO_CUMPLE)

    def test_se_compara_por_puerto_no_por_nombre(self):
        # El nombre de servicio lo informa el dispositivo: declarar "ssh" en el 2222 no autoriza el 22.
        a = {"CRIBA-C02": {"aportado": True, "referencia": "x", "servicios_declarados": [{"puerto": 2222, "servicio": "ssh"}]}}
        self.assertEqual(est("CRIBA-C02", ctx_c02(xml(puertos=[(22, "open", "ssh")]), a)), Estado.NO_CUMPLE)

    def test_escaneo_parcial_es_sin_evidencia(self):
        c = ctx_c02(xml(pedidos="1-1000", puertos=[(22, "open", "ssh")]), aport_c02([22]))
        self.assertEqual(est("CRIBA-C02", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_servicio_sin_identificar_es_sin_evidencia(self):
        c = ctx_c02(xml(puertos=[(7000, "open", "unknown")]), aport_c02([7000]))
        self.assertEqual(est("CRIBA-C02", c), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_incumplimiento_gana_aunque_haya_servicio_sin_identificar(self):
        c = ctx_c02(xml(puertos=[(23, "open", "telnet"), (7000, "open", "unknown")]), aport_c02([7000]))
        self.assertEqual(est("CRIBA-C02", c), Estado.NO_CUMPLE)

    def test_host_caido_o_sin_escaneo_con_lista_es_sin_evidencia(self):
        self.assertEqual(est("CRIBA-C02", ctx_c02(None, aport_c02([22]))), Estado.SIN_EVIDENCIA_SUFICIENTE)
        self.assertEqual(est("CRIBA-C02", ctx_c02(xml(host="down"), aport_c02([22]))), Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_udp_no_cuenta(self):
        u = xml("udp", "161,5683", puertos=[(161, "open", "snmp")])
        c = Contexto(tcp=leer_xml_nmap(xml(puertos=[(22, "open", "ssh")])), udp=leer_xml_nmap(u), catalogos=CATS,
                     aportaciones=aport_c02([22]))
        self.assertEqual(est("CRIBA-C02", c), Estado.CUMPLE)
