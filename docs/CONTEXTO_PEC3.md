# Contexto de la PEC3 y estado del trabajo (traspaso a Claude Code en VS Code)

Fecha del traspaso: 7 de noviembre de 2026. Última actualización: 8 de noviembre.

## Qué es la PEC3
Fase de implementación. Según el plan de la PEC1: red de pruebas preparada, primera versión funcional de CRIBA (código y documentación)
y primera versión de la memoria con el capítulo 2 completo. Tareas T3.1 a T3.6, 80 h.
Entrega: **1 de diciembre de 2026** (confirmada por Santi el 8 de noviembre; el enunciado pegado decía "4 nov", que no es la fecha).
Siguientes hitos: PEC4 el 7 de enero de 2027; defensa del 18 al 22 de enero.

## Arquitectura (PEC2, apartado 2.4)
Seis módulos. Matriz -> comprobaciones (escaneo, TLS, MQTT...) -> evaluadores por control -> motor de decisión -> informe.

Regla de decisión del motor, en orden:
- E: reglas de entrada (`si_entrada_ausente`, `si_entrada_declarada`).
- 0: servicio ausente con precondiciones comunes superadas -> `si_servicio_ausente`.
- 1: incumplimiento observado -> no_cumple, aunque falle una precondición.
- 2: cualquier precondición fallida -> sin_evidencia_suficiente.
- 3: evidencia positiva y control que puede demostrar cumplimiento -> cumple.
- 4: resto -> requiere_evidencia_documental (controles no automáticos que lo declaran) o sin_evidencia_suficiente.

Matriz v0.3: 22 controles, 33 ids de precondición, 13 comprobaciones CHK-*. Tipos: automática 6, automática parcial 5,
observación pasiva 2 (C13, C18), comprobación externa 1 (C08), manual 2 (C15, C16), documental 6 (C14, C17, C19 a C22).
La v0.2 queda intacta como versión de la PEC2. Corrección de la v0.2: C14 tenía un mapa en línea con una coma que rompía el YAML.

## Hecho
- Matriz v0.3, cargador y validador (`matriz.py`), motor (`motor.py`), 153 pruebas en verde.
- Escaneo: lector de XML de Nmap, precondiciones TCP y UDP, constructor de comandos (`escaneo.py`).
- Catálogos YAML en borrador (`catalogos/`) y evaluadores de C01, C10 y C12 (`evaluadores.py`).
- CLI: `validar`, `evaluar`, `comandos`, `nuevo-dispositivo`, `informe`.
- Corrección (7 nov): un servicio con `method="table"` en el XML de Nmap no cuenta como identificado. Falta confirmarlo con un XML real.
- Evaluadores documentales y manuales (C14 a C17, C19 a C22) a partir de `dispositivos/<id>/aportaciones.yaml`. Nunca dan cumple.
- Carpeta por dispositivo, solo IP privadas, e informe JSON y HTML (los controles sin evaluador salen aparte, sin estado).
- Órdenes en inglés (`help`, `scan`, `analyze`, `report`, `commands`, `new-device`, `evaluate`, `validate`, `config`).
- Gestión de dispositivos: `new-device` con fabricante, modelo, firmware y notas; `device list|show|set|remove`. El informe incluye esos campos.
- Textos multiidioma (es, en) en `src/criba/textos.yaml`; idioma configurable con `config set language` y guardado en un fichero de configuración del usuario (`config.py`). La matriz y las evidencias siguen en castellano.
- `scan` y `analyze`: CRIBA ejecuta Nmap (solo IP privada registrada, sin shell, con confirmación). Probado solo con Nmap simulado; falta una prueba real en Windows. Ver `COMANDOS.md`.
- Dispositivo real probado: `camara-01` (Mi 360° Camera 1080p, MJSXJ10CM, firmware 4.5.6_0448). TCP y UDP (161, 5683) todo cerrado; aportaciones de C15, C16 y C22 anotadas. Datos locales, no se suben.
- Prueba real de `analyze` en Windows (8 nov): funciona con Nmap 7.993. Dispositivo de prueba `vm-prueba` (VM de VirtualBox, Ubuntu, red solo anfitrión 192.168.56.101) con FTP, SSH y Telnet abiertos: C01 no_cumple, C10 y C12 cumple. Los nombres de servicio (`ftp`, `ssh`, `telnet`, `method="probed"`) coinciden con los catálogos. `method="table"` sigue sin verse en un XML real.
- Hallazgos de la prueba: (1) el comando TCP lleva `--unprivileged`, porque en Windows Nmap daba por caído un host en adaptador puente; (2) el UDP con paquetes crudos no ve una VM en adaptador puente del propio equipo (hipótesis confirmada al pasar a solo anfitrión); (3) CRIBA avisa cuando Nmap da el host por caído; (4) un UDP con host caído ya no cuenta como evidencia (`PRE-UDP-COMPLETO` exige `host_arriba`): interpretación mía, a confirmar con el director.
- C02 hecho (9 nov): contrasta los puertos TCP abiertos con la lista que declara el fabricante en `aportaciones.yaml` (`CRIBA-C02`: `aportado`, `referencia`, `servicios_declarados: [{puerto: N, servicio: opcional}]`). Sin lista: requiere_evidencia_documental. 12 de 22 controles con evaluador.
- Informe HTML (10 nov): cada control muestra el requisito del CRA con su resumen, los códigos ETSI EN 303 645 e ISVS y "qué no demuestra". Barra de filtros y ordenación (estado, prioridad, tipo de verificación, requisito CRA, búsqueda; ordenar por estado, control, prioridad o tipo; las cifras del resumen son clicables). Funciona sin dependencias externas y, sin JavaScript, el informe se ve completo. Probado con Chromium (escritorio, móvil y sin JS). Los resúmenes de los requisitos están en `matriz/requisitos_cra.yaml` y son los "resúmenes propios" del análisis del anexo I (PEC2 paso 1): **no son el texto oficial; contrastar con EUR-Lex antes de citarlos**.
- Gestión de dispositivos hecha: `device list|show|set|remove` y campos fabricante, modelo, firmware.
- Repositorio en GitHub (santimpguoc/criba), se trabaja en la rama `dev`; `main` al final.

## Pendiente
1. Contrastar un XML real con `method="table"` y más nombres de servicio (la VM solo cubre ftp, ssh y telnet).
2. Evaluadores por red restantes: C03, C07, C08, C13 y C18 (C08, C13 y C18 se valorarán al llegar, decisión de Santi del 13 nov). **C09 (banners) implementado sin probar en real (14 nov)**: `banners.py` lee los scripts de Nmap `banner` y `http-headers` (`banners.xml`, puertos TCP abiertos; formato comprobado el 14 nov con Nmap 7.993: texto en el atributo `output`; `http-headers` usó GET contra nginx; el puerto MQTT no da banner) y busca las expresiones regulares de `catalogos/banners/patrones_sensibles.yaml` (borrador sin fuente: clave privada, credencial, token, token bearer, ruta interna, configuración de red). Nunca da cumple (la matriz lo impide); no_cumple si aparece un patrón. En el informe va el identificador del patrón y el puerto, nunca el texto encontrado; `banners.xml` sí contiene el texto y se queda en `dispositivos/` (no se sube). Decisiones para el director: la versión del software en el banner no se trata como información sensible; solo TCP; patrones estrechos a propósito. **C04 (TLS) validado en real el 13 nov** (no_cumple con el 80 en claro, cumple con el 80 redirigiendo a HTTPS; sin probar en real: versión obsoleta o cifrado débil). Notas de C04: **C04 (TLS) implementado sin probar en real (13 nov)**: `tls.py` lee el script de Nmap `ssl-enum-ciphers` (`tls.xml`, solo puertos web con TLS; formato XML comprobado el 13 nov con Nmap 7.993 contra nginx 1.24: `ssl/http` en el TCP, TLS 1.2 con 27 cifrados y TLS 1.3 con 3; no_cumple por acceso en claro en el 80) y `catalogos/tls/tls_obsoleto.yaml` (borrador: vigentes TLS 1.2 y 1.3; obsoletas SSLv3, TLS 1.0 y 1.1; cifrados débiles por patrón: NULL, EXPORT, anon, RC4, RC2, DES, 3DES, IDEA, MD5; referencias RFC 8996, 7568 y 7465 escritas de memoria, a contrastar). El "acceso en claro" sale del sondeo de rutas de C05 (`http.json`): un puerto web sin TLS incumple si da cualquier respuesta HTTP que no sea redirección a HTTPS del propio dispositivo (también un 401 o un 404). Decisiones para el director: esa definición de acceso en claro; no se usa la nota A-F de Nmap; quedan fuera CBC con SHA-1, intercambio RSA sin PFS, tamaños de clave y SSLv2; una versión que el catálogo no conoce no permite cumple; C04 depende de que exista la lista de rutas de C05. **C05 (rutas de administración) implementado sin probar en real (12 nov)**: `rutas.py` pide con GET, sin credenciales y sin seguir redirecciones, las rutas de `catalogos/http/rutas_admin.yaml` (borrador sin fuente, 15 rutas) más una ruta inventada de control, y guarda `http.json` (solo códigos y clasificaciones). Clases: protegida (401, 403, redirección a login, página con campo de contraseña), accesible (2xx sin campo de contraseña), no_existe (404, 410), redirige_https, no_interpretable, sin_respuesta. Decisiones para el director: cumple exige que en cada puerto web alguna ruta pida autenticación (si todas dan 404, "la lista no cubre la interfaz" = sin evidencia); la raíz `/` es "portada" (contenido público en ella no es incumplimiento); servidor que responde 200 a la ruta inventada = respuestas no interpretables; 403 cuenta como protegida; la página de login se reconoce por un `<input type=password>` en el HTML (las generadas con JavaScript no se detectan y saldrían como accesibles: riesgo de falso no_cumple). Pendiente con un servidor web real en la VM: nombres de servicio de Nmap, caso accesible y caso protegido. **C06 (MQTT) validado en real el 12 nov** (no_cumple con allow_anonymous, cumple con contraseña y CONNACK 5; con el broker cerrado Nmap lo llama `mqtt`); sin probar: ACL que deniega la suscripción y MQTT sobre TLS. Notas de C06: `mqtt.py` hace el sondeo con sockets (CONNECT anónimo 3.1.1, SUBSCRIBE a `#`, DISCONNECT) y guarda `mqtt.json`; broker de las pruebas sintético. **Hallazgo real (12 nov, Nmap 7.993 contra mosquitto 2.0.18): el XML dice `name="mosquitto version 2.0.18" method="probed"`, no `mqtt`.** Con el nombre exacto, C06 daba cumple por ausencia y C10 no veía el MQTT sin cifrar (falsos cumple). Corregido: el `servicio` de los catálogos admite comodines (`mosquitto*` añadido a protocolos_sin_cifrar 0.2) y el sondeo MQTT cubre `mqtt`, `secure-mqtt`, `mosquitto*` y los puertos 1883 y 8883 sin identificar. Lección para la memoria: los nombres de servicio de Nmap no son un vocabulario fiable; otros brokers pueden tener otros nombres. Pendiente con mosquitto en la VM: el caso anónimo, el caso con contraseña (CONNACK 5) y el caso de ACL que deniega la suscripción (SUBACK 0x80). Decisiones para el director: conexión anónima aceptada con suscripción rechazada = sin_evidencia_suficiente (la matriz no lo define); CONNACK 1, 2 o 3 no cuentan como rechazo del acceso anónimo; no se valida el certificado en MQTT sobre TLS (es de C04). **C11 (SSH) validado en real el 11 nov** (cumple con OpenSSH 9.6 por defecto, no_cumple con CBC y kex SHA-1; `sshv1` sin salida cuando no hay SSH 1). Notas de C11: `ssh.py`, `catalogos/ssh/algoritmos_obsoletos.yaml` (borrador sin fuente citable), `ssh.xml` como tercer escaneo. Pendiente de verificar: salida real de `sshv1` (se supone que sin salida = sin SSH 1), `analyze vm-prueba` con el paso SSH y el `no_cumple` con la VM debilitada. Datos de partida (10 nov, Nmap 7.993 contra `vm-prueba`) (10 nov, Nmap 7.993 contra `vm-prueba`):
   - `nmap --script ssh2-enum-algos -p 22 IP -oX f.xml` funciona. En el XML, dentro de `<port>`, hay `<script id="ssh2-enum-algos">` con una `<table key="...">` por categoría (`kex_algorithms`, `server_host_key_algorithms`, `encryption_algorithms`, `mac_algorithms`, `compression_algorithms`) y un `<elem>` por algoritmo. Nmap NO marca ninguno como débil (ofrece `hmac-sha1` y `umac-64` y no avisa), así que la lista de obsoletos tiene que ser de CRIBA.
   - El script solo trata SSH 2. Para SSH 1 falta probar `--script sshv1` (formato de salida sin verificar). El banner de `-sV` también informa "protocol 2.0" (1.99 o 1.x implicarían SSH 1).
   - Sin `-sV`, el servicio sale con `method="table"`: primer XML real con ese método (confirma que no debe contar como identificado).
   - Diseño previsto: tercer escaneo `ssh.xml` contra los puertos con servicio `ssh` abiertos en el TCP; catálogo `algoritmos_ssh_obsoletos.yaml` en borrador (patrones tipo `*-cbc`, `arcfour*`, `hmac-md5*`, kex y claves SHA-1, `3des-cbc`, `ssh-dss`); precondición PRE-SSH-ENUMERACION-COMPLETA = las cuatro categorías principales no vacías; sin SSH abierto y TCP válido, cumple por ausencia.
   - Para probar el `no_cumple` hay que debilitar a propósito el `sshd_config` de la VM (añadir cifrados CBC y kex SHA-1). C03 y C07 nunca devuelven cumple desde la red.
3. Informe: añadir la evidencia que pide cada control en `evidencia_registrada`, y una vista comparativa de varios dispositivos.
4. Entorno de referencia (Santi puede usar VirtualBox).
5. `LICENSE` (Apache-2.0), `git init`, revisión de `AI-USAGE.md` por Santi.
6. Memoria de la PEC3: capítulo 2 completo y descripción de la implementación.

## Decisiones abiertas (confirmar con el director)
- UDP con host caído = sin evidencia (ver arriba).
- C11: fuente de la lista de obsoletos (no se ha podido consultar la página de OpenSSH desde el entorno; buscar fuente citable); si `hmac-sha1` y `umac-64` cuentan como obsoletos (OpenSSH 9.6 por defecto los ofrece: incluirlos haría no_cumple una instalación por defecto); ausencia de salida de `sshv1` = no hay SSH 1 (suposición).
- C02: se compara por número de puerto, no por nombre de servicio (el nombre lo informa el dispositivo); solo TCP, como pide la comprobación de la matriz; una lista mal formada se trata como no aportada y se explica en la evidencia; una lista vacía bien formada es válida.
- Puertos `filtered` y `open|filtered` hacen no concluyente el escaneo (más estricto que el texto de la matriz).
- Lista de puertos UDP: no existe en la matriz; propuesta 161 y 5683 en `catalogos/protocolos_sin_cifrar.yaml`.
- Catálogos de C01, C10 y C12 son borradores y sus nombres de servicio no están contrastados con Nmap.
- FTP sobre TLS implícito sigue contando como FTP en C01.
- C13: la salida `sin_mecanismo_de_actualizacion` -> requiere_evidencia_documental es interpretación del texto de la v0.2.
- C16: la precondición única de la matriz se usa también para el caso "restablecimiento no completado o no interpretable" (interpretación mía).
- C03: fuente de la lista de credenciales y límite de intentos.
- Escala de prioridad de brecha; contar 11 controles para OE3; "cumple por ausencia" (confirmaciones de la PEC2).
- La regla 0 ignora las precondiciones propias del control: si falta un catálogo, el evaluador debe pasar `servicio_presente=None` (ya lo hace).

## Cómo trabajar con Santi
Responde en español, directo, sin relleno. Di claramente qué es sintético o está sin verificar. Si algo no se ha ejecutado, no lo des por hecho.
