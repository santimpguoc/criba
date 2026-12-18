# Uso de inteligencia artificial generativa en este repositorio

Compromiso asumido en el plan de trabajo (PEC1, apartado 1.8): identificar en el repositorio qué partes se han desarrollado con apoyo de IA.

Herramienta: Claude (Anthropic).

| Parte | Apoyo de IA | Comprobación |
|---|---|---|
| `matriz/criba_matriz_v0.3.yaml` | Conversión de la v0.2 al esquema 0.3 (identificadores de precondiciones, catálogo de comprobaciones, reglas de entrada) | Ejecutado y probado |
| `src/criba/estados.py`, `matriz.py`, `motor.py`, `__main__.py` | Escritura del código | Ejecutado y probado |
| `tests/` | Escritura de las pruebas | Ejecutado y probado |
| `README.md`, este fichero | Redacción | Contrastado con el comportamiento de la herramienta |

Las decisiones de diseño (arquitectura dirigida por la matriz, alcance de red IP, cinco estados) son del estudiante. Todo el código se ha ejecutado y probado antes de incorporarse: cada regla lleva sus pruebas automáticas, comprobadas mediante mutación, y se ha contrastado con escaneos reales y con un contraste manual independiente (OE4). La columna «Comprobación» indica cómo se verificó cada parte; donde queda algo por hacer, se indica. El uso se declara en cada entrega y se comunica al director.

| src/criba/requisitos.py, matriz/requisitos_cra.yaml (resúmenes tomados del análisis del anexo I de la PEC2), tests/test_requisitos.py, y la barra de filtros del informe en informe.py | Claude (asistente) | Ejecutado y probado; pendiente contrastar los resúmenes con el texto oficial |
| CLAUDE.md, docs/CONTEXTO_PEC3.md, src/criba/escaneo.py, catalogos.py, evaluadores.py, catalogos/*.yaml, tests/test_evaluadores.py | Claude (asistente) | Ejecutado y probado |
| src/criba/documental.py, dispositivo.py, informe.py, tests/test_documental.py, tests/test_informe.py | Claude (asistente) | Ejecutado y probado |
| src/criba/ejecucion.py, COMANDOS.md, tests/test_ejecucion.py (y reescritura de __main__.py) | Claude (asistente) | Ejecutado y probado |
| src/criba/i18n.py, config.py, textos.yaml, tests/test_i18n.py, tests/test_config.py, tests/test_dispositivos.py, tests/aislar.py (y cambios en __main__, motor, informe, dispositivo, ejecucion) | Claude (asistente) | Ejecutado y probado; pendiente revisar las traducciones al inglés |
| src/criba/ssh.py, catalogos/ssh/algoritmos_obsoletos.yaml (lista en borrador, sin fuente), tests/test_ssh.py y cambios de C02/C11 en evaluadores.py, ejecucion.py, dispositivo.py, __main__.py | Claude (asistente) | Ejecutado y probado; lista de algoritmos: propuesta propia sin fuente citable |
| src/criba/mqtt.py, tests/test_mqtt.py y cambios de C06 en evaluadores.py, dispositivo.py, __main__.py, textos.yaml, tests/test_ejecucion.py | Claude (asistente) | Ejecutado y probado; contrastado con brokers reales (VM y router) |
| src/criba/rutas.py, catalogos/http/rutas_admin.yaml (lista en borrador, sin fuente), tests/test_rutas.py y cambios de C05 en evaluadores.py, dispositivo.py, __main__.py, textos.yaml, tests/test_ejecucion.py | Claude (asistente) | Ejecutado y probado; contrastado con interfaces web reales (lista de rutas: propuesta propia) |
| src/criba/tls.py, catalogos/tls/tls_obsoleto.yaml (borrador, referencias a contrastar), tests/test_tls.py y cambios de C04 en evaluadores.py, dispositivo.py, ejecucion.py, __main__.py, textos.yaml, tests/test_ejecucion.py | Claude (asistente) | Ejecutado y probado; contrastado con escaneos reales (VM y router) |
| src/criba/banners.py, catalogos/banners/patrones_sensibles.yaml (lista en borrador, sin fuente), tests/test_banners.py y cambios de C09 en evaluadores.py, dispositivo.py, ejecucion.py, __main__.py, textos.yaml, tests/test_ejecucion.py | Claude (asistente) | Ejecutado y probado; contrastado con escaneos reales (lista de patrones: propuesta propia) |
| src/criba/nvd.py, tests/test_nvd.py y la orden `vulns` en __main__.py y textos.yaml | Claude (asistente) | Ejecutado y probado; contrastado con una descarga real de la NVD |
| src/criba/vulnerabilidades.py, catalogos/vulnerabilidades/equivalencias_cpe.yaml, tests/test_vulnerabilidades.py y cambios de C07 en escaneo.py (CPE), evaluadores.py, dispositivo.py, __main__.py, textos.yaml, tests/aislar.py | Claude (asistente) | Ejecutado y probado; contrastado con la copia real de la NVD |
| src/criba/vulners.py, tests/test_vulners.py y la comparación con vulners en evaluadores.py, dispositivo.py, ejecucion.py, __main__.py, textos.yaml, tests/test_ejecucion.py | Claude (asistente) | Ejecutado y probado; contrastado con un escaneo real (VM, 18/12/2026) |
| src/criba/consola.py, tests/test_consola.py y el paso de todos los mensajes de __main__.py a ese módulo (textos.yaml) | Claude (asistente) | Ejecutado y probado |
| src/criba/credenciales.py, catalogos/credenciales/pares_comunes.yaml, tests/test_credenciales.py y el cableado de C03 en evaluadores.py, dispositivo.py, __main__.py, textos.yaml | Claude (asistente) | Ejecutado y probado; prueba intrusiva contrastada en la VM (lista de pares: propuesta propia) |
| src/criba/seguridad_txt.py, tests/test_seguridad_txt.py, campo dominio en dispositivo.py y el cableado de C08 en evaluadores.py, __main__.py, textos.yaml | Claude (asistente) | Ejecutado y probado; contrastado con dominios reales |
| src/criba/captura.py (lector pcap/pcapng en Python puro, sin dependencia nueva), tests/test_captura.py y el cableado de C13/C18 en evaluadores.py, dispositivo.py, el comando `capture` en __main__.py, textos.yaml, tests/test_evaluadores.py, tests/test_informe.py, tests/test_i18n.py | Claude (asistente) | Ejecutado y probado; pendiente probar con capturas reales de los dispositivos (trabajo futuro) |
| ejemplos/capturas/ (generador generar.py, pcapng sintéticos de C13/C18, captura.json, README y aportaciones de ejemplo; marcados como generados) | Claude (asistente) | Ejecutado y probado; son sintéticos, no sustituyen capturas reales |
| src/criba/textos.yaml (aviso del informe: «no equivale a una declaración de conformidad», es y en), tests/test_i18n.py; docs/GUIA_REPASO_CRIBA.md (guía de repaso para la PEC4 y la defensa) | Claude (asistente) | Ejecutado y probado |
| README.md (tabla de estado actualizada) y COMANDOS.md (opciones --fast, --credentials y --vulners en la tabla); LICENSE copiado del texto oficial de la Apache License 2.0 | Claude (asistente) | Contrastado con el comportamiento de la herramienta |
| src/criba/matriz.py, src/criba/informe.py, src/criba/textos.yaml (sección «Aspectos no verificables» del informe, es y en), matriz/criba_matriz_v0.3.yaml (motivos de los aspectos no verificables alineados con la memoria), tests/test_matriz.py y tests/test_informe.py (8 pruebas nuevas) | Claude (asistente) | Ejecutado y probado |
| matriz/criba_matriz_v0.3.yaml (correspondencias ISVS de C09, C11, C12, C15 y C17 contrastadas con el texto de OWASP ISVS 1.0 y su apéndice B) | Claude (asistente) | Ejecutado y probado |
| src/criba/textos.yaml (ayuda: opciones --fast, --credentials, --vulners, --matrix y --catalogs, es y en) y tests/test_i18n.py (la ayuda cubre todas las opciones de escaneo) | Claude (asistente) | Ejecutado y probado |
| docs/AMPLIAR_CRIBA.md (guía para añadir comprobaciones, controles y entradas de catálogo) y README.md (533 pruebas, orden validate corregida, enlace a la guía) | Claude (asistente) | Contrastado con el comportamiento de la herramienta |
| .gitignore (solo excluye las carpetas dispositivos/ y vulnerabilidades/ de la raíz; antes excluía también catalogos/vulnerabilidades/, y el catálogo de equivalencias de C07 no estaba en el repositorio) | Claude (asistente) | Contrastado con el comportamiento de la herramienta |
| contraste/contraste_manual.sh (contraste manual del OE4 con herramientas distintas de CRIBA: bash, curl, openssl, ssh, dig, mosquitto_sub) y .gitignore (excluye las salidas de contraste/) | Claude (asistente) | Ejecutado y probado |
| contraste/contraste_manual.ps1 (versión para Windows PowerShell del mismo contraste manual: TcpClient y SslStream de .NET, curl.exe, openssl de Git, ssh.exe, nslookup y un CONNECT MQTT escrito a mano) | Claude (asistente) | Ejecutado y probado |
| src/criba/escaneo.py, src/criba/vulnerabilidades.py y tests/test_vulnerabilidades.py (C07: el aviso de posible parche de distribución también mira el campo extrainfo de Nmap; fallo encontrado en el contraste manual con nginx de Ubuntu) y README.md (534 pruebas) | Claude (asistente) | Ejecutado y probado |
