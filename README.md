# CRIBA

Cumplimiento Regulatorio IoT Basado en Auditoría. Trabajo de fin de máster, UOC (Ciberseguridad y Privacidad).

CRIBA es una **evaluación técnica preliminar de controles observables** de un dispositivo IoT frente al anexo I del Reglamento (UE) 2024/2847 (CRA). No mide un grado de cumplimiento global ni sustituye al procedimiento formal de conformidad.

## Uso responsable

Solo debe usarse sobre dispositivos propios o con autorización expresa. Las comprobaciones son no intrusivas (sin explotación ni denegación de servicio) y solo se registran metadatos, nunca el contenido de las comunicaciones.

## Estado

Versión en desarrollo (fase 3 del TFM).

| Pieza | Estado |
|---|---|
| Matriz de controles v0.3 (`matriz/`) | Hecha. Borrador pendiente de revisión del director |
| Cargador y validador de la matriz | Hecho |
| Motor de decisión (función pura) | Hecho, con tablas de casos e invariantes |
| Lectura de escaneos Nmap (XML) y catálogos | Hecho, probado con XML simulados; falta contrastar con un escaneo real |
| Evaluadores por red: C01, C10, C12 | Hechos (borrador) |
| Evaluadores documentales y manuales: C14 a C17, C19 a C22 | Hechos (a partir de `aportaciones.yaml`) |
| Evaluadores por red restantes: C02 a C09, C11, C13, C18 | Pendientes |
| Carpeta por dispositivo (`dispositivos/<id>/`) e informe JSON y HTML | Hechos |
| Entorno de referencia (casos conforme, no conforme e inconcluso) | Pendiente |

## Cómo funciona

La matriz (`matriz/criba_matriz_v0.3.yaml`) es el contrato: define qué se comprueba, con qué precondiciones de validez y cómo se decide el resultado. El motor aplica la misma regla a todos los controles y devuelve uno de cinco estados: `cumple`, `no_cumple`, `sin_evidencia_suficiente`, `no_verificable` y `requiere_evidencia_documental`.

Las comprobaciones devuelven observaciones; un evaluador por control las reduce a las señales que el motor entiende (`Senales`). Las condiciones de la sección `resultados` de la matriz siguen siendo texto para quien lee: la lógica ejecutable está en el motor y en esos evaluadores.

## Flujo con un dispositivo

```bash
python -m criba nuevo-dispositivo cam1 --ip 192.168.1.20 --nombre "Cámara IP" --tipo videovigilancia
python -m criba comandos --dispositivo dispositivos/cam1 --catalogos catalogos --nmap "C:\Program Files (x86)\Nmap\nmap.exe"
# ejecutar los dos comandos de Nmap que imprime (UDP como administrador, con Npcap)
# anotar lo aportado por el fabricante en dispositivos/cam1/aportaciones.yaml
python -m criba informe dispositivos/cam1 --matriz matriz/criba_matriz_v0.3.yaml --catalogos catalogos
```

Solo se aceptan IP privadas. La carpeta `dispositivos/` está en `.gitignore` porque los XML incluyen IP, MAC y banners.
Los controles sin evaluador aparecen en el informe aparte y sin estado.

## Pruebas y validación de la matriz

```bash
pip install pyyaml
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m criba validar matriz/criba_matriz_v0.3.yaml
```

## Licencias

Código: Apache 2.0 (falta añadir el fichero `LICENSE`). Matriz: CC BY-SA 4.0, porque deriva de OWASP ISVS.
