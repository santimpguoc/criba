# CRIBA: instrucciones para Claude Code

Proyecto: TFM del máster de Ciberseguridad y Privacidad de la UOC (Santi, director Carlos Hernández Gañán).
CRIBA = Cumplimiento Regulatorio IoT Basado en Auditoría. Herramienta de línea de órdenes que evalúa un dispositivo IoT
frente a 22 controles derivados del Cyber Resilience Act, ETSI EN 303 645 e ISVS. Contexto completo y estado: `docs/CONTEXTO_PEC3.md` (léelo primero).

## Reglas de diseño (no se rompen sin consultarlo con Santi)
- La matriz YAML (`matriz/criba_matriz_v0.3.yaml`) es la fuente de verdad. No se duplican sus reglas en el código.
- `motor.py` es una función pura: señales -> estado. No toca red ni disco. Los evaluadores (`evaluadores.py`) solo reducen observaciones a `Senales`.
- Cinco estados: cumple, no_cumple, sin_evidencia_suficiente, no_verificable, requiere_evidencia_documental.
  "cumple" exige evidencia positiva. C03 (credenciales por defecto) y C07 (versiones vulnerables conocidas) nunca llegan a cumple desde la red.
- Un incumplimiento observado gana aunque falle una precondición. Una precondición que falta cuenta como fallida.
- CRIBA ejecuta Nmap (`scan`, `analyze`) solo contra la IP privada de un dispositivo registrado, sin shell, con confirmación y guardando el XML solo si el escaneo es válido (`ejecucion.py`). `commands` imprime las órdenes equivalentes. Excepciones a "solo Nmap", ambas contra esa misma IP y solo en los puertos donde el TCP identificó el servicio (o en sus puertos habituales si Nmap no supo identificarlos): el sondeo MQTT de C06 (`mqtt.py`) y el de rutas de administración de C05 (`rutas.py`, solo GET sin credenciales). Ninguno guarda contenido del dispositivo. Conexiones a Internet: `vulns update` / `vulns status --check` (`nvd.py`), solo a services.nvd.nist.gov, con confirmación y sin enviar nada de los dispositivos; y la comparación opcional de C07 (`vulners.py`, script vulners de Nmap), que envía fabricante, producto y versión a vulners.com solo con `--vulners` o aceptación explícita, y nunca decide el estado. La prueba de credenciales por defecto de C03 (`credenciales.py`) es INTRUSIVA (intenta inicios de sesión reales en SSH/FTP con una lista corta): solo con `analyze --credentials` y confirmación propia, nunca por defecto; motor detrás de la interfaz `MotorCredenciales` (hoy Nmap ssh-brute/ftp-brute limitado; previsto un motor paramiko opcional). La comprobación de C08 (`seguridad_txt.py`) se conecta al DOMINIO DEL FABRICANTE (no al dispositivo) para buscar su `security.txt` público por HTTPS; no envía nada del dispositivo. Solo contra dispositivos propios, en red de pruebas.
- C13 y C18 (captura de tráfico): CRIBA NO captura ni toca la red. El operador graba el tráfico con una herramienta externa (Wireshark/dumpcap) y aporta un `.pcap`/`.pcapng`; el comando `capture` solo LEE ese fichero (`captura.py`, lector de pcap/pcapng en Python puro, sin dependencia nueva) y escribe `captura.json`. Se extraen SOLO metadatos (destinos, puertos, cifrado TLS/claro, volumen, nombres DNS), NUNCA contenido: no se reconstruyen flujos ni se guardan cargas útiles. C18 solo emite un inventario de destinos (nunca cumple ni no_cumple). C13 (sí puede cumplir) mira si el canal de actualización va cifrado; la asociación de un flujo a "actualización" usa los `destinos_actualizacion` que declare el operador o, si no, el dominio del fabricante y palabras clave del nombre DNS.
- Las órdenes y opciones de la CLI están siempre en inglés. Todo texto para el usuario va en `src/criba/textos.yaml` (es y en) y se obtiene con `t("clave", ...)`; nunca texto fijo en el código. El motor devuelve claves de texto, no frases. La configuración (idioma) vive en `config.py`; un ajuste nuevo es una entrada en `CLAVES`.
- Los datos del dispositivo (banners, nombres de servicio) son entradas no fiables: se comparan, nunca se interpretan.
- Todo lo que se muestra en consola pasa por `src/criba/consola.py` (`cabecera`, `seccion`, `lista`, `aviso`, `decir`, `confirmar`, `preguntar`): nada de `print` ni `input` sueltos para mensajes, ni frases largas en una sola línea. Cada orden empieza con `cabecera`, cada fase con `seccion`, los avisos con `aviso` y las preguntas de sí o no con `confirmar` (solo una respuesta afirmativa explícita es sí). Excepciones: salidas para otros programas (JSON de `evaluate`, órdenes de `commands`).

## Pruebas
`PYTHONPATH=src python -m unittest discover -s tests` (en Windows PowerShell: `$env:PYTHONPATH="src"; python -m unittest discover -s tests`).
Sin pytest. Las pruebas que llaman a `main()` deben importar `aislar` (aísla la configuración del usuario). Cada regla nueva lleva su test, y conviene comprobar con una mutación (romper la regla a propósito) que el test falla.
Los XML de Nmap de las pruebas son sintéticos; hay que contrastarlos con un escaneo real.

## Estilo
- Código y comentarios en español, nombres sin tildes. Python >= 3.10, dependencia única: PyYAML.
- Texto de la memoria del TFM: prosa, tercera persona impersonal, referencias numeradas desde [1].
- Todo fichero escrito con ayuda de IA se anota en `AI-USAGE.md` (Santi lo revisa).
- Al final del proyecto, recordar a Santi la gestión de cookies con js-cookie (consentimiento GDPR y preferencias), si hay parte web.
