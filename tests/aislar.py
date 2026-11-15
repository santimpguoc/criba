"""Importar este módulo antes de usar `criba.__main__.main` en una prueba: aísla la configuración del usuario.

Sin esto, las pruebas leerían (y `config set` escribiría) el fichero de configuración real de quien las ejecuta.
"""

import atexit
import os
import shutil
import tempfile

_dir = tempfile.mkdtemp(prefix="criba-tests-")
atexit.register(shutil.rmtree, _dir, ignore_errors=True)
os.environ["CRIBA_CONFIG"] = os.path.join(_dir, "config.yaml")
os.environ.pop("CRIBA_LANG", None)
# Las pruebas nunca usan la copia real de la NVD que pueda haber en la carpeta del proyecto.
os.environ["CRIBA_NVD"] = os.path.join(_dir, "no-existe", "nvd.sqlite")
