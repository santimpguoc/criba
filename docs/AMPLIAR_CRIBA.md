# Cómo ampliar CRIBA

Esta guía explica cómo añadir a CRIBA nuevas comprobaciones o nuevos controles sin romper su diseño. Está pensada para quien quiera continuar el proyecto.

La idea que guía todo es que **la matriz manda**. El fichero `matriz/criba_matriz_v0.3.yaml` define qué se comprueba, con qué precondiciones y qué resultado corresponde a cada caso. El código solo observa y traduce lo observado a señales; nunca decide el estado por su cuenta.

## Las piezas

| Pieza | Fichero | Qué hace |
|---|---|---|
| Matriz | `matriz/criba_matriz_v0.3.yaml` | Fuente de verdad: controles, precondiciones, reglas de entrada y de ausencia, trazabilidad al CRA, ETSI e ISVS |
| Catálogos | `catalogos/*.yaml` y subcarpetas | Listas versionadas que usan los controles (servicios heredados, depuración, TLS, SSH, rutas, credenciales, patrones) |
| Comprobaciones | `src/criba/escaneo.py`, `tls.py`, `ssh.py`, `mqtt.py`, `rutas.py`, `banners.py`, `nvd.py`, `credenciales.py`, `seguridad_txt.py`, `captura.py` | Obtienen o leen la evidencia (Nmap, sondeos, NVD, captura) |
| Evaluadores | `src/criba/evaluadores.py` | Reducen la evidencia de un control a `Senales` |
| Motor | `src/criba/motor.py` | Función pura: aplica la regla de decisión de la matriz a las `Senales` y devuelve el estado |
| Textos | `src/criba/textos.yaml` | Todo texto para el usuario, en castellano y en inglés |

Un evaluador devuelve dos cosas: las `Senales` (qué precondiciones se cumplen, si el servicio está presente, si hay incumplimiento y si hay evidencia positiva) y un diccionario con la evidencia que se guarda en el informe.

## Caso 1: ampliar un catálogo (sin tocar código)

Es lo más habitual. Por ejemplo, para que C12 reconozca otro servicio de depuración, basta con añadir una entrada a `catalogos/depuracion.yaml`:

```yaml
entradas:
  - servicio: adb
    protocolo: tcp
  - servicio: nombre-que-informa-nmap   # en minúsculas
    protocolo: tcp
```

Reglas:

- El `servicio` es el nombre que informa Nmap con `-sV`, en minúsculas. Admite comodines (`mosquitto*`).
- Sube la `version` y la `fecha` del catálogo. El informe registra con qué versión se obtuvo cada resultado.
- Si la entrada procede de una fuente, anótala en `fuente`. Si es un criterio propio, el catálogo sigue en estado `borrador`.
- Comprueba el nombre con un escaneo real: un nombre que Nmap nunca produce no coincidirá nunca.

## Caso 2: un control nuevo que reutiliza una comprobación existente

Ejemplo: un control que detecte servicios de un catálogo nuevo a partir del escaneo TCP, como hacen C01, C10 y C12.

1. **Matriz.** Añade el control a `controles` con todos los campos obligatorios: `id` (CRIBA-Cnn), `titulo`, `requisitos_cra`, `etsi`, `isvs`, `interfaz`, `tipo_verificacion`, `puede_demostrar_cumplimiento`, `prioridad_brecha`, `comprobacion` (identificadores CHK del catálogo de comprobaciones), `precondiciones_comunes`, `precondiciones` (cada una con su `id` PRE-…), `si_servicio_ausente` si procede, `evidencia_registrada`, `resultados`, `no_demuestra` y `casos_validacion` (conforme, no conforme e inconcluso). Comprueba el fichero con:

   ```
   python -m criba validate matriz/criba_matriz_v0.3.yaml
   ```

2. **Catálogo.** Crea `catalogos/mi_catalogo.yaml` con `nombre`, `version`, `fecha`, `estado`, `fuente` y `entradas`. Se carga solo, indexado por su `nombre`.

3. **Evaluador.** En `evaluadores.py`, escribe la función y regístrala en `EVALUADORES`:

   ```python
   def _c23(ctx: Contexto):
       return _evaluar_con_catalogo(
           ctx, nombre_catalogo="mi_catalogo", id_precondicion_catalogo="PRE-CATALOGO-MIO",
           clave_version="version_catalogo_mio", usa_udp=False,
       )

   EVALUADORES["CRIBA-C23"] = _c23
   ```

   El evaluador solo describe lo observado. No escribas en él reglas como «si falla el escaneo, sin evidencia»: eso ya lo hace el motor a partir de la matriz.

4. **Textos.** Si el control necesita mensajes nuevos, añádelos a `textos.yaml` con las dos traducciones (`es` y `en`) y úsalos con `t("clave")`. Las pruebas de idiomas fallan si falta alguna traducción.

## Caso 3: una comprobación nueva

Si la evidencia no se puede obtener con lo que ya existe (por ejemplo, un sondeo de otro protocolo):

1. Añade la comprobación al bloque `comprobaciones` de la matriz (`CHK-…`, con `descripcion`, `modulo` y `entrada`).
2. Escribe el módulo en `src/criba/`. Debe dirigirse solo a la IP privada del dispositivo registrado, a los puertos donde el escaneo TCP identificó el servicio (o a sus puertos habituales si Nmap no lo identificó), sin shell y sin guardar contenido del dispositivo. Si la prueba es intrusiva, no puede ejecutarse por defecto: necesita una opción propia y su propia confirmación, como `--credentials`.
3. Añade su resultado al `Contexto` de `evaluadores.py` y a `contexto_de` en `dispositivo.py`, para que el evaluador lo reciba.
4. Toda salida por consola pasa por `consola.py`; no uses `print` ni `input` sueltos.
5. Los datos que devuelve el dispositivo (banners, nombres de servicio) son entradas no fiables: se comparan, nunca se interpretan ni se ejecutan.

## Pruebas

Cada regla nueva lleva su prueba. Para un control, como mínimo, los tres casos de su `casos_validacion`: conforme, no conforme e inconcluso (por ejemplo, con el escaneo incompleto o el servicio sin identificar). Las pruebas no usan la red: las respuestas de Nmap y de los servicios se sustituyen por XML o JSON sintéticos, que conviene contrastar con una ejecución real.

```
set PYTHONPATH=src
python -m unittest discover -s tests
```

(En PowerShell: `$env:PYTHONPATH="src"; python -m unittest discover -s tests`.)

Las pruebas del motor comprueban además, para todos los controles de la matriz, propiedades que nunca deben romperse; por ejemplo, que un control que no puede demostrar cumplimiento nunca devuelva «cumple».

Para saber si una prueba comprueba de verdad la regla, haz una **mutación**: rompe la regla a propósito (invierte una condición, quita una precondición) y verifica que alguna prueba falla. Si ninguna falla, falta la prueba.

## Lista de comprobación

- [ ] La matriz valida (`python -m criba validate …`).
- [ ] El control tiene evaluador registrado en `EVALUADORES`; si no, el informe lo lista como «sin evaluador».
- [ ] Los textos nuevos están en `textos.yaml` en castellano y en inglés.
- [ ] Hay pruebas de los casos conforme, no conforme e inconcluso, y una mutación las hace fallar.
- [ ] Todas las pruebas pasan.
- [ ] El catálogo, si lo hay, tiene versión, fecha y fuente, y su nombre de servicio se ha contrastado con un escaneo real.
- [ ] Si el código se ha escrito con ayuda de IA, está anotado en `AI-USAGE.md`.
