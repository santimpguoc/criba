# CRIBA

Cumplimiento Regulatorio IoT Basado en Auditoría. Trabajo de fin de máster, UOC (Ciberseguridad y Privacidad).

CRIBA es una **evaluación técnica preliminar de controles observables** de un dispositivo IoT frente al anexo I del Reglamento (UE) 2024/2847 (CRA). No mide un grado de cumplimiento global ni sustituye al procedimiento formal de conformidad.

## Uso responsable

Solo debe usarse sobre dispositivos propios o con autorización expresa. Las comprobaciones son no intrusivas (sin explotación ni denegación de servicio) y solo se registran metadatos, nunca el contenido de las comunicaciones.

## Estado

Versión 1 en cierre (fase 4 del TFM, validación). Los 22 controles de la matriz tienen evaluador.

| Pieza | Estado |
|---|---|
| Matriz de controles v0.3 (`matriz/`): 22 controles, precondiciones y reglas de decisión | Hecha; pendiente de la revisión final del director |
| Cargador y validador de la matriz | Hecho |
| Motor de decisión (función pura, cinco estados) | Hecho, con tablas de casos e invariantes |
| Escaneo con Nmap (TCP, UDP, SSH, TLS, banners) y sondeos propios (MQTT, rutas de administración HTTP) | Hecho y probado en real |
| Versiones vulnerables (C07) sobre una copia local de la NVD, con comparación opcional en línea (vulners) | Hecho y probado en real |
| Credenciales por defecto (C03), prueba intrusiva opcional (`--credentials`) | Hecha y probada en real (máquina virtual) |
| Contacto de divulgación security.txt del fabricante (C08) | Hecho y probado en real |
| Captura de tráfico (C13 y C18): lectura de pcap/pcapng aportados por el operador, solo metadatos | Hecha; probada con capturas sintéticas (`ejemplos/capturas/`) |
| Controles documentales y manuales (C14 a C17, C19 a C22) a partir de `aportaciones.yaml` | Hechos |
| Informe JSON y HTML (filtros, requisito CRA, códigos ETSI e ISVS, «qué no demuestra») | Hecho |
| Órdenes en inglés y mensajes en castellano o inglés | Hecho |
| Pruebas automáticas (`unittest`, sin dependencias externas) | 533 pruebas en verde |
| Validación | Máquina virtual de referencia y seis dispositivos IoT reales |

## Cómo funciona

La matriz (`matriz/criba_matriz_v0.3.yaml`) es el contrato: define qué se comprueba, con qué precondiciones de validez y cómo se decide el resultado. El motor aplica la misma regla a todos los controles y devuelve uno de cinco estados: `cumple`, `no_cumple`, `sin_evidencia_suficiente`, `no_verificable` y `requiere_evidencia_documental`.

Las comprobaciones devuelven observaciones; un evaluador por control las reduce a las señales que el motor entiende (`Senales`). Las condiciones de la sección `resultados` de la matriz siguen siendo texto para quien lee: la lógica ejecutable está en el motor y en esos evaluadores.

Requisitos: Python 3.10 o superior, PyYAML y Nmap (en Windows, también Npcap y una consola como administrador para el escaneo UDP).

## Flujo con un dispositivo (ver también `COMANDOS.md`)

```bash
python -m criba new-device cam1 --ip 192.168.1.20 --name "Cámara IP" --type videovigilancia
python -m criba analyze cam1       # ejecuta Nmap (necesita Nmap instalado; UDP como administrador) y genera el informe
# anotar lo aportado por el fabricante en dispositivos/cam1/aportaciones.yaml y repetir: python -m criba report cam1
python -m criba help               # todas las órdenes; ver también COMANDOS.md
python -m criba config set language en   # idioma de los textos (es, en); las órdenes son siempre en inglés
```

Solo se aceptan IP privadas. La carpeta `dispositivos/` está en `.gitignore` porque los XML incluyen IP, MAC y banners.

## Pruebas y validación de la matriz

```bash
pip install pyyaml
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m criba validate matriz/criba_matriz_v0.3.yaml
```

## Ampliar CRIBA

Para añadir comprobaciones, controles o entradas a los catálogos sin romper el diseño, ver `docs/AMPLIAR_CRIBA.md`.

## Licencias

Código: Apache 2.0 (fichero `LICENSE`). Matriz de controles (`matriz/`): CC BY-SA 4.0, porque deriva de OWASP ISVS.
