# CRIBA: guía de repaso (para retomar el hilo y preparar la defensa)

Fecha: 8 de diciembre de 2026. Estado del código: rama `dev`, último commit `8624c24` (modo `--fast`), 524 pruebas.

Esta guía tiene tres partes: el calendario hasta la defensa, la herramienta explicada de arriba abajo y una ruta de
aprendizaje práctica que, a la vez, produce el contraste manual (OE4) que falta para la memoria.

---

## 1. Calendario

| Fecha | Hito | Qué se entrega |
|---|---|---|
| **7 ene 2027** | PEC4 | Memoria final en PDF (unas 50 páginas, máx. 70) y producto (zip del código con instrucciones) |
| tras el 7 ene (ver fecha en el aula) | Vídeo | Máx. 15 min, continuo, sin cortes, con tu imagen y demo del producto. Solo por Present@ |
| 18–22 ene 2027 | Defensa | Preguntas del tribunal (3 miembros) sobre la memoria y el vídeo |

Reparto de las 75 h de la PEC4 (aprender la herramienta va dentro, no aparte):

| Semana | Trabajo |
|---|---|
| 8–14 dic | Ruta de aprendizaje (apartado 4) = contraste manual en la VM y el router → tabla de concordancia |
| 15–21 dic | Reajustar el índice a la plantilla; integrar caps. 1–4; redactar resultados y discusión |
| 22 dic–4 ene | Conclusiones (objetivos uno a uno), resumen/abstract, glosario, bibliografía única renumerada, anexos, producto |
| 5–7 ene | Revisión formal y entrega |
| 8–17 ene | Guion y grabación del vídeo; ensayar las preguntas del apartado 5 |

---

## 2. CRIBA en cinco minutos

**Qué es.** Una herramienta de línea de órdenes que hace una **evaluación técnica preliminar de controles observables
desde la red** de un dispositivo IoT, frente al anexo I del Reglamento (UE) 2024/2847 (Cyber Resilience Act). **No
mide el cumplimiento del CRA** ni sustituye a la evaluación de conformidad: dice qué se ha podido observar y con qué
evidencia.

**La cadena.** CRA anexo I → requisitos verificables → correspondencia con ETSI EN 303 645 y OWASP ISVS → **matriz de
22 controles** (YAML) → herramienta → validación en dispositivos reales.

**La idea central (la frase para la defensa).** *No encontrar un problema no es demostrar que no lo hay.* Por eso hay
cinco estados y no dos:

| Estado | Cuándo |
|---|---|
| `cumple` | Hay evidencia positiva y el control puede demostrar cumplimiento |
| `no_cumple` | Se ha observado un incumplimiento |
| `sin_evidencia_suficiente` | Falta alguna precondición de validez (escaneo incompleto, puerto opaco, servicio no identificado…) |
| `requiere_evidencia_documental` | Solo puede decidirse con documentación del fabricante |
| `no_verificable` | No se puede comprobar con los medios de la herramienta |

**La regla de decisión del motor, en orden:**
- E. Reglas de entrada (lo que declara el operador en `aportaciones.yaml`).
- 0. Servicio ausente tras un escaneo válido → `si_servicio_ausente` ("cumple por ausencia" donde la matriz lo permite).
- 1. **Incumplimiento observado → `no_cumple`, aunque falle una precondición.**
- 2. Precondición fallida (o que falta) → `sin_evidencia_suficiente`.
- 3. Evidencia positiva y control que puede demostrar cumplimiento → `cumple`.
- 4. Resto → `requiere_evidencia_documental` o `sin_evidencia_suficiente`.

**Arquitectura (seis piezas).**
1. **Matriz** (`matriz/criba_matriz_v0.3.yaml`): la fuente de verdad. Controles, precondiciones y resultados. El código no duplica sus reglas.
2. **Comprobaciones**: Nmap (TCP, UDP, SSH, TLS, banners) y sondeos propios (MQTT, rutas HTTP, security.txt, lectura de pcap, copia local de la NVD).
3. **Evaluadores** (`evaluadores.py`): reducen las observaciones a señales (`Senales`). Comparan los datos del dispositivo, nunca los interpretan.
4. **Motor** (`motor.py`): función pura, señales → estado. No toca red ni disco.
5. **Informe** (`informe.json` + `informe.html` con filtros, requisito CRA, códigos ETSI/ISVS y "qué no demuestra").
6. **CLI** (`__main__.py`, `consola.py`, `textos.yaml`): órdenes en inglés y mensajes en es/en.

**Decisiones de diseño que te van a preguntar:**
- **Una sola dependencia (PyYAML).** Por portabilidad y auditabilidad. Por eso el lector de pcap está escrito en Python puro (sin scapy) y C03 usa los scripts de Nmap (paramiko queda como mejora opcional).
- **No intrusiva por defecto.** Lo intrusivo (credenciales de C03) solo con `--credentials` y una confirmación propia. Las consultas a Internet (NVD, vulners, security.txt) no envían nada del dispositivo, salvo vulners, que manda fabricante/producto/versión y solo con permiso explícito.
- **Solo IP privadas de dispositivos registrados**, sin shell, con confirmación, y el XML solo se guarda si el escaneo es válido.
- **Matriz externa en YAML**: se puede revisar y versionar sin tocar código.

---

## 3. Referencia

### 3.1 Los 22 controles

"¿Cumple?" = si el control puede llegar a `cumple` (columna `puede_demostrar_cumplimiento` de la matriz).

| Control | Qué mira | Cómo | Requisito CRA | ¿Cumple? |
|---|---|---|---|:--:|
| C01 | Telnet, FTP y otros servicios heredados | Nmap TCP/UDP + catálogo | I.2j | Sí |
| C02 | Puertos abiertos no declarados por el fabricante | TCP frente a `servicios_declarados` | I.2j | Sí |
| C03 | Credenciales por defecto (SSH, FTP) | **Intrusivo**: ssh-brute/ftp-brute, lista corta | I.2b, I.2d | **No** |
| C04 | Versiones/cifrados TLS y web en claro | `ssl-enum-ciphers` + sondeo de rutas | I.2e | Sí |
| C05 | Administración web sin autenticación | GET a rutas del catálogo + ruta inventada | I.2d | Sí |
| C06 | MQTT con acceso anónimo | CONNECT anónimo + SUBSCRIBE `#` | I.2d | Sí |
| C07 | Software con vulnerabilidades conocidas | CPE de Nmap frente a la copia local de la NVD | I.2a | **No** |
| C08 | Contacto de divulgación (security.txt) | HTTPS al dominio del fabricante (RFC 9116) | II.5, II.6 | No |
| C09 | Información sensible en banners | `banner`, `http-headers` + patrones | I.2j | No |
| C10 | Gestión/mensajería sin cifrar (no web) | Nmap + catálogo | I.2e | Sí |
| C11 | Criptografía de SSH | `ssh2-enum-algos`, `sshv1` + catálogo | I.2e | Sí |
| C12 | Interfaces de depuración por red | Nmap + catálogo | I.2j | Sí |
| C13 | Actualizaciones por canal cifrado | Lectura de pcap (observación pasiva) | I.2c, II.7 | Sí |
| C14 | Periodo de soporte publicado | Documental | I.2c, II.8 | No |
| C15 | Gestión de actualizaciones | Manual | I.2c | No |
| C16 | Restablecimiento de fábrica | Manual | I.2b, I.2m | No |
| C17 | Registro de actividad de seguridad | Documental | I.2l | No |
| C18 | Destinos de comunicación | Lectura de pcap: solo inventario | I.2g | No |
| C19 | SBOM | Documental | II.1 | No |
| C20 | Corrección sin demora | Documental | II.2, II.8 | No |
| C21 | Pruebas periódicas | Documental | II.3 | No |
| C22 | Divulgación de vulnerabilidades corregidas | Documental | II.4 | No |

Además, la matriz recoge 11 requisitos del anexo I que no son verificables desde la red (`requisitos_no_verificables`).

### 3.2 Órdenes

Siempre `python -m criba ORDEN` (en Windows, desde la carpeta del repo).

| Orden | Para qué |
|---|---|
| `help` | Ayuda |
| `new-device ID --ip IP --name N [--type --manufacturer --model --firmware --domain --notes]` | Registrar un dispositivo (solo IP privada) |
| `device list` / `show ID` / `set ID CAMPO VALOR` / `remove ID` | Gestionar dispositivos |
| `analyze ID` | `scan` + `report`: lo habitual |
| `scan ID` | Solo escanear |
| `report ID [--output]` | Regenerar el informe sin tocar la red (tras editar `aportaciones.yaml` o aportar una captura) |
| `capture ID [--pcap F]` | Leer una captura para C13/C18 |
| `commands ID` | Ver las órdenes de Nmap equivalentes sin ejecutarlas: **útil para el contraste manual** |
| `evaluate --tcp … --control …` | Evaluación sobre XML sueltos, salida JSON (avanzado) |
| `validate MATRIZ` | Validar una matriz |
| `vulns update` / `vulns status [--check]` | Copia local de la NVD |
| `config list/get/set/path` | Configuración (hoy, el idioma) |

Opciones de `scan`/`analyze`: `--yes`, `--tcp-only`, `--udp-only`, `--fast` (SYN scan, para equipos que filtran),
`--credentials` (C03, intrusivo), `--vulners` (comparación en línea de C07), `--nmap RUTA`, `--timeout S`,
`--matrix`, `--catalogs`.

### 3.3 Qué hay en la carpeta de cada dispositivo (`dispositivos/ID/`)

| Fichero | Lo genera | Contiene |
|---|---|---|
| `dispositivo.yaml` | `new-device` | IP, nombre, fabricante, modelo, firmware, dominio |
| `aportaciones.yaml` | tú | Lo que aporta el fabricante u observas (C02, C13, C14–C22) |
| `tcp.xml`, `udp.xml` | `scan` | Escaneo Nmap |
| `ssh.xml`, `tls.xml`, `banners.xml` | `scan`, si procede | Escaneos específicos |
| `mqtt.json`, `http.json` | `scan`, si procede | Sondeos propios (solo códigos/resultados) |
| `credenciales.json`, `vulners.xml` | `--credentials`, `--vulners` | Opcionales |
| `security_txt.json` | `analyze` con dominio | C08 |
| `captura.json` | `capture` | Metadatos del pcap |
| `informe.json`, `informe.html` | `report` | El resultado |

`dispositivos/` no se sube al repositorio (IP, MAC, banners).

---

## 4. Ruta de aprendizaje = contraste manual (OE4)

Cada ejercicio se hace dos veces: primero con CRIBA y luego **a mano, con otra herramienta**. Anota en la tabla de
concordancia: control, dispositivo, resultado de CRIBA, comprobación manual (orden usada), resultado manual,
¿coincide? y, si no, tipo de discrepancia (falso positivo, falso negativo, criterio mal definido).

**Día 1. Flujo básico con la VM** (`vm-prueba`, 192.168.56.101).
1. `device show vm-prueba` y `commands vm-prueba`: entender qué va a lanzar.
2. `analyze vm-prueba` y abrir `informe.html`: recorrer los filtros y leer "qué no demuestra" de tres controles.
3. Manual, C01/C10/C12: `nmap -sV -p- 192.168.56.101` y comparar los servicios con el informe.

**Día 2. Cifrado (C04, C11).**
1. C04: `openssl s_client -connect IP:443 -tls1_1` (debe fallar si no admite TLS 1.1) y `-tls1_2`; `curl -I http://IP/` para ver si redirige a HTTPS.
2. C11: `ssh -Q cipher` (lo que ofrece tu cliente) y `ssh -vv usuario@IP` para ver lo negociado; o `nmap --script ssh2-enum-algos -p22 IP`.
3. Repetir con la VM debilitada (CBC, kex SHA-1) y comprobar el `no_cumple`.

**Día 3. Servicios (C05, C06, C03).**
1. C05: `curl -s -o /dev/null -w "%{http_code}" http://IP/admin` para varias rutas.
2. C06: `mosquitto_sub -h IP -t '#' -v` sin credenciales (con allow_anonymous y sin él).
3. C03: `analyze vm-prueba --credentials` y, a mano, `ssh admin@IP` con la contraseña de la lista.

**Día 4. Vulnerabilidades e informes (C07, C08, C09).**
1. `vulns status`; C07 de la VM: contrastar 2–3 CVE de OpenSSH en la web de la NVD.
2. C08: abrir `https://<dominio>/.well-known/security.txt` en el navegador.
3. C09: leer `banners.xml` y comprobar a mano que no hay patrones sensibles.

**Día 5. El router (el caso estrella) y captura.**
1. Repetir C04 y C07 a mano sobre el router: TLS 1.0/1.1 aceptado (`openssl s_client -tls1`), administración en claro y BIND 9.18.42 frente a la NVD.
2. C13/C18: `capture` con una captura de ejemplo de `ejemplos/capturas/` y leer `captura.json`.
3. Cerrar la tabla de concordancia con los 6 dispositivos (en los que dan `sin_evidencia`, comprobar a mano que el puerto es realmente opaco).

Al acabar sabrás usar cada orden, sabrás qué hace cada control y tendrás el apartado de validación de la memoria.

---

## 5. Preguntas probables del tribunal

| Pregunta | Dónde está la respuesta |
|---|---|
| ¿CRIBA certifica que un producto cumple el CRA? | No: evaluación preliminar de controles observables (apartado 2) |
| ¿Por qué cinco estados y no cumple/no cumple? | Ausencia de evidencia ≠ evidencia de ausencia; patrón del "puerto opaco" en 4 fabricantes |
| ¿Cómo sabes que la herramienta acierta? | 524 pruebas + mutación + contraste manual (tabla de concordancia) |
| ¿Por qué C03 y C07 nunca dan cumple? | Desde la red solo puede probarse el incumplimiento (no se prueban todas las credenciales ni se conocen todas las vulnerabilidades) |
| ¿De dónde salen los catálogos? | Heurística propia en borrador; limitación declarada (trabajo futuro: fuentes citables) |
| ¿Es ético escanear dispositivos? | Solo propios/autorizados, red de pruebas, no intrusivo por defecto, solo metadatos |
| ¿Qué aporta frente a Toolsaf, EMBA u OCCTET? | En las fuentes consultadas: herramienta abierta que une anexo I, controles verificables por red y una regla que separa incumplimiento de falta de evidencia |
| ¿Limitaciones de C07? | Parches de distribución sin cambio de versión (falsos positivos), retraso de análisis de la NVD (57 % de 2026 sin datos de producto), nombres CPE distintos |
| ¿Por qué solo PyYAML? | Portabilidad y auditabilidad; coste: pcap y credenciales sin librerías externas |

---

## 6. Pendientes en el repositorio detectados al preparar esta guía

- `README.md` está desfasado: dice que C13/C18 están pendientes y que todo es "fase 3"; hay que actualizar la tabla de estado.
- `COMANDOS.md`: la tabla de opciones de `scan`/`analyze` no incluye `--fast`, `--credentials` ni `--vulners` (están descritas más abajo, pero no en la tabla).
- Falta el fichero `LICENSE` (Apache-2.0) y la fusión de `dev` en `main` para el zip del producto.
