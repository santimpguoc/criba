# Órdenes de CRIBA

Se ejecutan con `python -m criba ORDEN`. **Los nombres de las órdenes y las opciones están siempre en inglés**; los textos de ayuda y
los mensajes salen en el idioma configurado (castellano o inglés). Ayuda: `python -m criba help`.

> **Requisito:** Nmap debe estar instalado (https://nmap.org/download). En Windows, instala también Npcap y abre la consola
> **como administrador** para el escaneo UDP. Usa CRIBA solo con dispositivos propios o con autorización, en una red de pruebas.

## Flujo habitual

```powershell
python -m criba new-device camara-01 --ip 192.168.1.20 --name "Mi cámara" --type videovigilancia
python -m criba analyze camara-01
```
Después abre `dispositivos\camara-01\informe.html` en el navegador. Lo que aporte el fabricante o observes tú
(C14 a C17, C19 a C22) se anota en `dispositivos\camara-01\aportaciones.yaml`; repite `report` para actualizarlo.

## Lista de órdenes

| Orden | Qué hace |
|---|---|
| `help` | Muestra la ayuda. Sin argumentos, `python -m criba` hace lo mismo. |
| `new-device ID --ip IP --name N [--type T] [--manufacturer F] [--model M] [--firmware V] [--domain DOMINIO] [--notes X]` | Registra un dispositivo en `dispositivos/ID/`. Solo acepta IP privadas. `--domain` es el dominio del fabricante, para la comprobación de security.txt (C08). |
| `device list [--root R]` | Lista los dispositivos registrados (las carpetas ilegibles se avisan, no paran la lista). |
| `device show ID` | Muestra todos los campos de un dispositivo. |
| `device set ID CAMPO VALOR` | Cambia `name`, `type`, `ip`, `manufacturer`, `model`, `firmware` o `notes`. El `id` no se cambia. Si cambia la IP avisa de que los escaneos guardados son de la IP anterior. |
| `device remove ID [--yes]` | Borra la carpeta del dispositivo (escaneos, aportaciones e informes) tras confirmar. Solo si contiene un `dispositivo.yaml` válido. |
| `scan ID` | Ejecuta Nmap (TCP completo y UDP) contra el dispositivo y guarda `tcp.xml` y `udp.xml`. Si el TCP identifica un servicio SSH, lanza además un escaneo de algoritmos SSH (`ssh2-enum-algos`, `sshv1`) y guarda `ssh.xml`; sin SSH detectado borra el `ssh.xml` anterior. Si identifica una interfaz web con TLS, lanza un escaneo de versiones y cifrados (`ssl-enum-ciphers`) y guarda `tls.xml`. Con puertos TCP abiertos, captura sus banners y cabeceras web (`banner`, `http-headers`) y guarda `banners.xml`. Si identifica MQTT, CRIBA prueba una conexión anónima al broker y una suscripción a `#` (sin Nmap; no publica ni guarda mensajes) y guarda `mqtt.json`. Si identifica una interfaz web, CRIBA pide sin autenticación las rutas de `catalogos/http/rutas_admin.yaml` (solo GET, sin seguir redirecciones ni guardar contenido) y guarda `http.json`. Pide confirmación. |
| `report ID` | Genera `informe.json` e `informe.html` con lo que haya (escaneos, captura y aportaciones). No toca la red. |
| `analyze ID` | `scan` y luego `report`. Si el escaneo falla, no genera informe. |
| `capture ID [--pcap F]` | Lee una captura de tráfico que grabaste con Wireshark/dumpcap y extrae sus metadatos (destinos, puertos, cifrado, volumen) a `captura.json`, para C13 y C18. No toca la red: solo lee el fichero. Sin `--pcap`, busca `captura.pcapng` o `captura.pcap` en la carpeta del dispositivo. Nunca guarda el contenido de los paquetes. |
| `commands ID` | Muestra los comandos de Nmap equivalentes (TCP, UDP, SSH, TLS y banners), sin ejecutarlos. |
| `evaluate` | Evaluación rápida sobre XML de Nmap (`--tcp`, `--udp`, `--ssh`, `--tls`, `--banners`, `--mqtt`, `--http`, `--nvd`, `--vulners-xml`, `--credentials-json`, `--capture`), salida JSON (uso avanzado). |
| `validate MATRIZ` | Comprueba que un fichero de matriz es correcto. |
| `vulns status [--check]` | Muestra la fecha, el tamaño y el contenido de la copia local de la NVD (`vulnerabilidades/nvd.sqlite`). Con `--check` pregunta a la NVD, tras confirmar, cuántas entradas han cambiado desde entonces. |
| `vulns update [--yes]` | Descarga la NVD (la primera vez, entera y reanudable) o solo lo modificado desde la última actualización. Pide confirmación. Con la variable `CRIBA_NVD_API_KEY` usa una clave de API de la NVD y va más rápido. |
| `config [list\|get\|set\|path]` | Consulta o cambia la configuración (ver abajo). |

`ID` puede ser el identificador (`camara-01`) o la ruta de la carpeta (`dispositivos\camara-01`).

## Opciones de `scan` y `analyze`

| Opción | Efecto |
|---|---|
| `--yes` | No pide confirmación. |
| `--tcp-only`, `--udp-only` | Limita el escaneo a un protocolo. |
| `--nmap RUTA` | Ruta a `nmap.exe` si CRIBA no lo encuentra (busca en el PATH y en `C:\Program Files (x86)\Nmap`). |
| `--timeout SEGUNDOS` | Tiempo máximo por escaneo (3600 por defecto). |
| `--fast` | Escaneo TCP más rápido (`-T4` y ritmo mínimo forzado), para dispositivos que filtran puertos. Como administrador usa además el SYN scan (`-sS`), que es el que más acelera; sin administrador avisa y sigue con el escaneo normal. |
| `--credentials` | Prueba **intrusiva** de credenciales por defecto (C03) en SSH y FTP con la lista corta del catálogo. Pide su propia confirmación; nunca se hace por defecto ni solo con `--yes`. Ver abajo. |
| `--vulners` | Comparación opcional en línea de C07 con vulners.com (envía fabricante, producto y versión de cada servicio). Pide su propia confirmación. Ver abajo. |
| `--matrix`, `--catalogs` | Otra matriz u otra carpeta de catálogos (por defecto, las del proyecto). |

## Copia local de la NVD

`vulns update` es la única orden que sale a Internet: se conecta a `services.nvd.nist.gov` (NIST) por HTTPS. No envía
ningún dato de los dispositivos; solo pide el catálogo, por páginas y por fechas. El análisis de un dispositivo usa la
copia local y no necesita red. La carpeta `vulnerabilidades/` no se sube al repositorio.

`report` (y por tanto `analyze`) usa esa copia para C07 sin conectarse a nada: toma el CPE que Nmap asigna a cada
servicio (por ejemplo `cpe:/a:openbsd:openssh:9.6p1`), traduce el fabricante con
`catalogos/vulnerabilidades/equivalencias_cpe.yaml` y busca las vulnerabilidades cuyo rango de versiones lo incluye.
Avisa si no hay copia o si tiene más de 7 días.

Prueba intrusiva de credenciales por defecto (C03): `analyze --credentials` intenta iniciar sesión de verdad en SSH y
FTP con la lista corta de `catalogos/credenciales/pares_comunes.yaml`, un intento por par y con pausa (motor: scripts
ssh-brute y ftp-brute de Nmap, limitados con brute.mode=creds). Pide su propia confirmación y avisa de que es intrusiva;
nunca se ejecuta por defecto ni con `--yes` solo. El resultado (`credenciales.json`) no sale del dispositivo (no se sube).
Nunca da `cumple`: `no_cumple` si acepta algún par, y `sin_evidencia` si los rechaza todos, bloquea o no responde.

Comparación opcional en línea: `analyze --vulners` (o responder «s» cuando `analyze` lo pregunta) lanza además el
script `vulners` de Nmap, que envía a vulners.com el fabricante, el producto y la versión de cada servicio identificado.
Pide su propia confirmación. El resultado (`vulners.xml`) solo se anota en la evidencia de C07 como comparación
(qué CVE ve cada fuente y referencias a exploits públicos); el estado lo decide siempre la copia local. Con `--yes` y
sin `--vulners` no se pregunta ni se hace. Si falla, se avisa y el informe se genera igual. Para usar una copia en otra carpeta: variable `CRIBA_NVD` (ruta al
fichero) o `evaluate --nvd`.

## Captura de tráfico (C13 y C18)

CRIBA no captura tráfico: lo grabas tú donde el tráfico del dispositivo sea visible (tu equipo haciendo de puerta de
enlace de la VM, un puerto espejo del switch, o capturando en el router) con Wireshark o `dumpcap`, y dejas el `.pcap`
o `.pcapng` en la carpeta del dispositivo (o lo pasas con `--pcap`). `capture ID` lo lee y guarda `captura.json`.

- **C18 (destinos de comunicación):** inventario de los destinos con los que habla el dispositivo (IP y nombre DNS,
  puerto, protocolo, si va cifrado o en claro, volumen y periodo). Nunca da `cumple` ni `no_cumple`: solo emite el
  inventario (`requiere_evidencia_documental`); sin captura o sin tráfico, `sin_evidencia`.
- **C13 (canal de actualización):** graba mientras **provocas** una comprobación de actualizaciones en el dispositivo.
  `no_cumple` si la actualización viaja en claro; `cumple` si se ve tráfico de actualización y todo va cifrado;
  `sin_evidencia` si no se ve tráfico de actualización. Para que CRIBA sepa cuál es el tráfico de actualización, lo mejor
  es declararlo en `aportaciones.yaml` (`CRIBA-C13: destinos_actualizacion: [ota.fabricante.com, ...]`); si no, lo
  deduce del dominio del fabricante (`--domain`) y de palabras clave del nombre (update, ota, firmware…). Si el
  dispositivo no se actualiza, pon `CRIBA-C13: sin_mecanismo_de_actualizacion: true` y pasa a documental.

Solo se leen metadatos, nunca el contenido de los paquetes. `captura.json` y el `.pcap` se quedan en `dispositivos/` (no se suben).

## Idioma y configuración

```powershell
python -m criba config list               # muestra los ajustes y dónde se guardan
python -m criba config set language en    # cambia el idioma (es, en) y lo guarda
python -m criba config get language
python -m criba config path               # ruta del fichero de configuración
```
- El fichero es YAML. En Windows está en `%APPDATA%\CRIBA\config.yaml`; en otros sistemas, en `~/.config/criba/config.yaml`.
  La variable de entorno `CRIBA_CONFIG` permite usar otro fichero.
- `CRIBA_LANG=en` fuerza el idioma solo en esa ejecución (tiene prioridad sobre el fichero).
- Hoy solo existe el ajuste `language`. Los nuevos ajustes se añaden en `CLAVES` de `src/criba/config.py`.
- Los textos están en `src/criba/textos.yaml`, una entrada por mensaje con todas las traducciones. Para añadir un idioma: añadirlo a
  `IDIOMAS` en `src/criba/i18n.py` y traducir cada clave; las pruebas fallan si falta alguna o si cambian los marcadores `{...}`.
- **Sin traducir por ahora:** la matriz de controles (títulos y condiciones), los identificadores de evidencia, los catálogos y los
  mensajes técnicos del validador de matriz. El informe usa el idioma configurado para su interfaz y los motivos, pero los títulos de
  los controles salen en castellano.

## Garantías de seguridad de la ejecución

- Solo se escanea la IP privada guardada en `dispositivo.yaml`; no se acepta una IP suelta en la línea de órdenes.
- Nmap se lanza sin shell, con argumentos fijos.
- El sondeo de rutas de administración solo hace peticiones GET sin credenciales a las rutas del catálogo y a una ruta inventada de control, en los puertos donde el TCP identificó una interfaz web (y 80, 443, 8080 u 8443 si Nmap no los identificó). No envía formularios, no sigue redirecciones y solo guarda códigos de respuesta.
- El sondeo MQTT es un único intento por puerto (conexión sin credenciales, suscripción de prueba y desconexión), solo contra los puertos donde el TCP identificó MQTT (y 1883 u 8883 si Nmap no los identificó). No publica nada y descarta los mensajes que reciba.
- Siempre hay confirmación, salvo `--yes`.
- El resultado solo se guarda si Nmap termina bien y el XML es válido y completo; un escaneo a medias nunca sustituye al anterior.
