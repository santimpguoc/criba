import aislar  # noqa: F401
import tempfile
import unittest
from pathlib import Path

from criba.catalogos import cargar_catalogos
from criba.estados import Estado
from criba.evaluadores import Contexto, evaluar_control
from criba.matriz import cargar_matriz
from criba.escaneo import leer_xml_nmap
from criba.ssh import (
    CATEGORIAS, CatalogoSshInvalido, cargar_catalogo_ssh, comando_ssh, leer_xml_ssh,
)

from test_evaluadores import xml  # XML de Nmap sintético del escaneo TCP

RAIZ = Path(__file__).resolve().parents[1]
M = cargar_matriz(RAIZ / "matriz" / "criba_matriz_v0.3.yaml")
CATS = cargar_catalogos(RAIZ / "catalogos")
CAT_SSH = cargar_catalogo_ssh(RAIZ / "catalogos")

# Algoritmos de OpenSSH 9.6 tal como los listó Nmap 7.993 el 10/11/2026 (salida real, resumida).
MODERNOS = {
    "kex_algorithms": ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256",
                       "diffie-hellman-group14-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"],
    "server_host_key_algorithms": ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"],
    "encryption_algorithms": ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-ctr", "aes128-gcm@openssh.com"],
    "mac_algorithms": ["umac-64-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha1-etm@openssh.com",
                       "umac-64@openssh.com", "hmac-sha2-256", "hmac-sha1"],
    "compression_algorithms": ["none", "zlib@openssh.com"],
}


def xml_ssh(algos=None, puerto=22, estado="open", v1=False, host="up", exit_="success", pedidos=None, extra=""):
    """XML de Nmap SINTÉTICO con la estructura del escaneo SSH real. algos=None -> algoritmos modernos."""
    algos = MODERNOS if algos is None else algos
    tablas = "".join(
        f'<table key="{c}">' + "".join(f"<elem>{a}</elem>" for a in lista) + "</table>" for c, lista in algos.items()
    )
    scripts = f'<script id="ssh2-enum-algos" output="...">{tablas}</script>' if algos else ""
    if v1:
        scripts += '<script id="sshv1" output="&#xa;  Server supports SSHv1"/>'
    return (
        f'<nmaprun scanner="nmap" args="nmap test" start="1794309119" version="7.993">'
        f'<scaninfo type="connect" protocol="tcp" numservices="1" services="{pedidos or puerto}"/>'
        f'<host><status state="{host}"/><ports><port protocol="tcp" portid="{puerto}"><state state="{estado}"/>'
        f'<service name="ssh" method="table" conf="3"/>{scripts}</port>{extra}</ports></host>'
        f'<runstats><finished exit="{exit_}"/></runstats></nmaprun>'
    )


TCP_CON_SSH = xml(puertos=[(22, "open", "ssh", "OpenSSH")])


def ctx(tcp=TCP_CON_SSH, ssh=None, cat=CAT_SSH):
    return Contexto(
        tcp=leer_xml_nmap(tcp) if tcp else None,
        catalogos=CATS,
        ssh=leer_xml_ssh(ssh) if ssh else None,
        algoritmos_ssh=cat,
    )


def res(c):
    return evaluar_control(M, "CRIBA-C11", c)


class LecturaSshTest(unittest.TestCase):
    def test_lee_algoritmos_por_categoria(self):
        e = leer_xml_ssh(xml_ssh())
        p = e.puerto(22)
        self.assertTrue(e.host_arriba and e.terminado)
        self.assertEqual(p.algoritmos["encryption_algorithms"][0], "chacha20-poly1305@openssh.com")
        self.assertEqual(len(p.algoritmos["kex_algorithms"]), 6)
        self.assertTrue(p.enumeracion_completa)
        self.assertFalse(p.sshv1)

    def test_sshv1(self):
        self.assertTrue(leer_xml_ssh(xml_ssh(v1=True)).puerto(22).sshv1)

    def test_puerto_cerrado_no_cuenta(self):
        self.assertIsNone(leer_xml_ssh(xml_ssh(estado="closed")).puerto(22))

    def test_enumeracion_incompleta_si_falta_una_categoria(self):
        for falta in CATEGORIAS:
            algos = {c: a for c, a in MODERNOS.items() if c != falta}
            self.assertFalse(leer_xml_ssh(xml_ssh(algos)).puerto(22).enumeracion_completa, falta)

    def test_sin_script_no_hay_algoritmos(self):
        p = leer_xml_ssh(xml_ssh({})).puerto(22)
        self.assertEqual(dict(p.algoritmos), {})
        self.assertFalse(p.enumeracion_completa)

    def test_xml_no_valido(self):
        for malo in ("no es xml", "<otra/>", "<nmaprun><scaninfo protocol='udp' services='1'/></nmaprun>"):
            with self.assertRaises(ValueError, msg=malo):
                leer_xml_ssh(malo)

    def test_comando_ssh(self):
        o = comando_ssh("10.0.0.5", frozenset({22, 2222}), "s.xml")
        self.assertEqual(o[-1], "10.0.0.5")
        self.assertIn("ssh2-enum-algos,sshv1", o)
        self.assertIn("--unprivileged", o)
        self.assertEqual(o[o.index("-p") + 1], "22,2222")
        self.assertEqual(o[o.index("-oX") + 1], "s.xml")


class CatalogoSshTest(unittest.TestCase):
    def test_carga_y_version(self):
        self.assertEqual(CAT_SSH.nombre, "algoritmos_ssh_obsoletos")
        self.assertEqual(CAT_SSH.estado, "borrador")

    def test_obsoletos(self):
        for cat, algo in (("encryption_algorithms", "aes128-cbc"), ("encryption_algorithms", "3des-cbc"),
                          ("encryption_algorithms", "arcfour256"), ("kex_algorithms", "diffie-hellman-group1-sha1"),
                          ("server_host_key_algorithms", "ssh-dss"), ("server_host_key_algorithms", "ssh-rsa"),
                          ("mac_algorithms", "hmac-md5"), ("mac_algorithms", "hmac-md5-etm@openssh.com"),
                          ("encryption_algorithms", "AES256-CBC")):
            self.assertTrue(CAT_SSH.es_obsoleto(cat, algo), f"{cat}:{algo}")

    def test_vigentes_no_son_obsoletos(self):
        for cat, lista in MODERNOS.items():
            if cat in CATEGORIAS:
                for a in lista:
                    self.assertFalse(CAT_SSH.es_obsoleto(cat, a), f"{cat}:{a}")
        # rsa-sha2-* no es "ssh-rsa"
        self.assertFalse(CAT_SSH.es_obsoleto("server_host_key_algorithms", "rsa-sha2-256"))

    def test_la_categoria_importa(self):
        self.assertFalse(CAT_SSH.es_obsoleto("kex_algorithms", "aes128-cbc"))

    def test_catalogo_invalido(self):
        base = ("nombre: x\nversion: '1'\nfecha: '2026'\nestado: borrador\nfuente: y\n")
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ssh").mkdir()
            f = Path(d) / "ssh" / "algoritmos_obsoletos.yaml"
            for contenido in (base + "algoritmos: [a]\n", base + "algoritmos: {otra: [a]}\n",
                              base + "algoritmos: {kex_algorithms: [ABC]}\n", base + "algoritmos: {kex_algorithms: a}\n",
                              "- lista\n", "{: x"):
                f.write_text(contenido, encoding="utf-8")
                with self.assertRaises(CatalogoSshInvalido, msg=contenido):
                    cargar_catalogo_ssh(d)
            self.assertIsNone(cargar_catalogo_ssh(Path(d) / "no-existe"))


class C11Test(unittest.TestCase):
    def test_ssh_moderno_cumple(self):
        r = res(ctx(ssh=xml_ssh()))
        self.assertEqual(r.resultado.estado, Estado.CUMPLE)
        self.assertEqual(r.evidencia["22/tcp"]["algoritmos_obsoletos"], [])
        self.assertIn("nmap 7.993", r.evidencia["herramienta_y_version"])
        self.assertIn("borrador", r.evidencia["catalogo_algoritmos_ssh"])

    def test_cbc_y_kex_obsoleto_no_cumple(self):
        algos = {**MODERNOS, "encryption_algorithms": MODERNOS["encryption_algorithms"] + ["aes128-cbc"],
                 "kex_algorithms": MODERNOS["kex_algorithms"] + ["diffie-hellman-group1-sha1"]}
        r = res(ctx(ssh=xml_ssh(algos)))
        self.assertEqual(r.resultado.estado, Estado.NO_CUMPLE)
        self.assertEqual(r.evidencia["22/tcp"]["algoritmos_obsoletos"],
                         ["kex_algorithms:diffie-hellman-group1-sha1", "encryption_algorithms:aes128-cbc"])

    def test_cada_categoria_puede_dar_no_cumple(self):
        malo = {"kex_algorithms": "diffie-hellman-group14-sha1", "server_host_key_algorithms": "ssh-dss",
                "encryption_algorithms": "3des-cbc", "mac_algorithms": "hmac-md5"}
        for cat, algo in malo.items():
            algos = {**MODERNOS, cat: MODERNOS[cat] + [algo]}
            self.assertEqual(res(ctx(ssh=xml_ssh(algos))).resultado.estado, Estado.NO_CUMPLE, cat)

    def test_ssh_1_no_cumple(self):
        self.assertEqual(res(ctx(ssh=xml_ssh(v1=True))).resultado.estado, Estado.NO_CUMPLE)

    def test_sin_ssh_y_escaneo_valido_cumple_por_ausencia(self):
        c = ctx(tcp=xml(puertos=[(443, "open", "https")]))
        self.assertEqual(res(c).resultado.estado, Estado.CUMPLE)
        self.assertEqual(res(c).resultado.regla, "0")

    def test_sin_escaneo_tcp_es_sin_evidencia(self):
        self.assertEqual(res(ctx(tcp=None)).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_ssh_sin_escaneo_ssh_es_sin_evidencia(self):
        self.assertEqual(res(ctx(ssh=None)).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_enumeracion_incompleta_es_sin_evidencia(self):
        algos = {c: a for c, a in MODERNOS.items() if c != "mac_algorithms"}
        self.assertEqual(res(ctx(ssh=xml_ssh(algos))).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)
        self.assertEqual(res(ctx(ssh=xml_ssh({}))).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_escaneo_ssh_inacabado_o_host_caido(self):
        for kw in ({"exit_": "error"}, {"host": "down"}):
            self.assertEqual(res(ctx(ssh=xml_ssh(**kw))).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE, kw)

    def test_sin_catalogo_no_hay_cumple(self):
        self.assertEqual(res(ctx(ssh=xml_ssh(), cat=None)).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_sin_catalogo_ssh_1_sigue_siendo_no_cumple(self):
        self.assertEqual(res(ctx(ssh=xml_ssh(v1=True), cat=None)).resultado.estado, Estado.NO_CUMPLE)

    def test_incumplimiento_gana_aunque_la_enumeracion_sea_incompleta(self):
        algos = {"kex_algorithms": ["diffie-hellman-group1-sha1"], "server_host_key_algorithms": ["ssh-ed25519"]}
        self.assertEqual(res(ctx(ssh=xml_ssh(algos))).resultado.estado, Estado.NO_CUMPLE)

    def test_el_escaneo_ssh_debe_cubrir_todos_los_puertos_ssh(self):
        tcp = xml(puertos=[(22, "open", "ssh", "OpenSSH"), (2222, "open", "ssh", "OpenSSH")])
        self.assertEqual(res(ctx(tcp=tcp, ssh=xml_ssh())).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)
        dos = xml_ssh(puerto=22, pedidos="22,2222", extra=xml_ssh(puerto=2222).split("<ports>")[1].split("</ports>")[0].replace("<ports>", ""))
        # el segundo puerto con algoritmos modernos: cumple
        self.assertEqual(res(ctx(tcp=tcp, ssh=dos)).resultado.estado, Estado.CUMPLE)

    def test_un_puerto_malo_entre_varios_basta(self):
        tcp = xml(puertos=[(22, "open", "ssh", "OpenSSH"), (2222, "open", "ssh", "OpenSSH")])
        malo = {**MODERNOS, "encryption_algorithms": MODERNOS["encryption_algorithms"] + ["3des-cbc"]}
        seg = xml_ssh(malo, puerto=2222).split("<ports>")[1].split("</ports>")[0]
        self.assertEqual(res(ctx(tcp=tcp, ssh=xml_ssh(pedidos="22,2222", extra=seg))).resultado.estado, Estado.NO_CUMPLE)

    def test_servicio_ssh_sin_identificar_no_cuenta_como_ssh(self):
        # method="table": Nmap solo supone ssh por el número de puerto; sin -sV no hay confirmación.
        tcp = xml(puertos=[(22, "open", "ssh", None, None, "table")])
        self.assertEqual(res(ctx(tcp=tcp)).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_puerto_sin_confirmar_como_ssh_no_se_evalua_aunque_haya_datos_ssh(self):
        # Solo se evalúa lo que Nmap ha identificado de verdad como SSH; un method="table" no basta.
        tcp = xml(puertos=[(22, "open", "ssh", None, None, "table")])
        self.assertEqual(res(ctx(tcp=tcp, ssh=xml_ssh(v1=True))).resultado.estado, Estado.SIN_EVIDENCIA_SUFICIENTE)

    def test_hmac_sha1_y_umac64_no_estan_en_el_catalogo_borrador(self):
        # Decisión pendiente con el director: OpenSSH 9.6 los ofrece por defecto.
        self.assertFalse(CAT_SSH.es_obsoleto("mac_algorithms", "hmac-sha1"))
        self.assertFalse(CAT_SSH.es_obsoleto("mac_algorithms", "umac-64@openssh.com"))


if __name__ == "__main__":
    unittest.main()
