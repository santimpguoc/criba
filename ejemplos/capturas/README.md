# Capturas de ejemplo (C13 y C18)

> **Ficheros GENERADOS, no tráfico real.** Los `.pcapng` de esta carpeta los construye `generar.py` byte a byte;
> no proceden de ningún dispositivo. Cada `.pcapng` lleva además, embebido, un comentario que lo deja claro (se ve
> en Wireshark, en *Statistics → Capture File Properties*). Sirven como **demostración** y como **regresión** del
> lector de pcap y de los evaluadores C13/C18. **No sustituyen a una captura real:** un dispositivo de verdad tiene
> comportamientos (handshakes partidos, reintentos, protocolos propietarios, QUIC real…) que aquí no se reproducen.
> La validación "en real" se hace capturando con Wireshark —por ejemplo, desde la máquina virtual, con tráfico
> diseñado a propósito— y pasando ese `.pcap` por el comando `capture`.

## Qué muestra cada escenario

| Fichero | Dispositivo (IP) | C13 (actualización) | C18 (destinos) |
|---|---|---|---|
| `01_camara_actualizacion_tls.pcapng` | cámara, `192.168.8.50` | **cumple**: la comprobación de actualización va por TLS | inventario de 5 destinos |
| `02_hub_actualizacion_http.pcapng` | hub calefacción, `192.168.8.60` | **no_cumple**: descarga el firmware por HTTP en claro | inventario de 4 destinos |
| `03_enchufe_varios_destinos.pcapng` | enchufe, `192.168.8.70` | **sin_evidencia**: no se observa tráfico de actualización | inventario rico (TLS, MQTT en claro, QUIC, NTP) |

En los escenarios 1 y 2, el destino de actualización se reconoce por **palabra clave del nombre DNS** (`ota.…`,
`firmware.…`), así que el resultado sale sin declarar nada. En un caso real conviene **declarar** los destinos en
`aportaciones.yaml` (ver `aportaciones_ejemplo.yaml`), que es lo más preciso.

Las IP `93.184.216.x` y los nombres `*.example` son de rangos/dominios reservados para documentación: ilustrativos, no
reales.

## Cómo probarlos

**Forma normal — `capture` + `report`** (desde el `.pcapng`, como sería en la práctica). Es la que da la salida clara
en consola (banner) y el informe legible `informe.html`:

```powershell
python -m criba new-device camara-demo --ip 192.168.8.50 --name "Camara demo"
copy ejemplos\capturas\01_camara_actualizacion_tls.pcapng dispositivos\camara-demo\captura.pcapng
python -m criba capture camara-demo
python -m criba report camara-demo
```

La IP del `new-device` debe coincidir con la del escenario (`192.168.8.50`, `.60`, `.70`): CRIBA usa la IP del
dispositivo para orientar cada flujo. Abre `dispositivos\camara-demo\informe.html` para ver el resultado.

**Para scripting o pruebas — `evaluate`** (salida JSON, sin registrar dispositivo; usa el `captura.json` ya extraído).
Es la orden de bajo nivel, pensada para encadenar con otras herramientas o depurar un control concreto, no para leerla
a simple vista:

```powershell
$env:PYTHONPATH="src"; python -m criba evaluate --capture ejemplos\capturas\01_camara_actualizacion_tls.captura.json --control CRIBA-C13 --control CRIBA-C18
```

## Regenerar

```bash
PYTHONPATH=src python ejemplos/capturas/generar.py
```
