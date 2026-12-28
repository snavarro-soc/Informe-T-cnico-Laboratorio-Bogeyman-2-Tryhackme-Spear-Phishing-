# Laboratorio Boogeyman 2: Spear Phishing (TryHackMe)

![TryHackMe](https://img.shields.io/badge/TryHackMe-Boogeyman%202-2c5282?style=flat-square)
![Herramientas](https://img.shields.io/badge/Tools-Volatility%203%20%7C%20strings%20%7C%20grep-2e7d32?style=flat-square)
![Enfoque](https://img.shields.io/badge/Enfoque-SOC%20Nivel%201%20%7C%20DFIR-2c5282?style=flat-square)
![Evidencia](https://img.shields.io/badge/Evidencia-WKSTN--2961.raw-2e7d32?style=flat-square)

> [!NOTE]
> Informe técnico del laboratorio Boogeyman 2 (Spear Phishing) en TryHackMe. Documenta en primera persona cómo resolví el análisis forense en RAM (WKSTN-2961.raw) con Volatility 3, strings y grep, incluyendo metodología de extracción, IOCs, reconstrucción de la cadena de compromiso, MITRE ATT&CK y aprendizajes clave para roles SOC Nivel 1.

---

## Ficha Técnica del Análisis

| Campo | Detalle |
| :--- | :--- |
| **Analista** | Sebastián Navarro M. (`@snavarro-soc` / `NavarroSoc`) |
| **Fecha** | 17 de diciembre de 2026 |
| **Laboratorio** | Boogeyman 2 — Spear Phishing (TryHackMe) |
| **Evidencia analizada** | `WKSTN-2961.raw` (volcado de memoria RAM) |
| **Plataforma** | Terminal Linux (máquina de investigación TryHackMe) |
| **Herramientas** | `Volatility 3`, `strings`, `grep` |
| **Equipo comprometido** | `WKSTN-2961` (`10.10.49.181` — usuario `maxine.beck`) |
| **Serie** | Trilogía Boogeyman (`Boogeyman 1` · **`Boogeyman 2`** · `Boogeyman 3`) |

---

## Tabla de Contenidos

1. [Resumen Ejecutivo y Cadena de Compromiso](#1-resumen-ejecutivo-y-cadena-de-compromiso)
2. [Metodología y Plantillas Estándar (Método Francotirador)](#2-metodología-y-plantillas-estándar-método-francotirador)
3. [Resolución Detallada — Preguntas 9 a 15](#3-resolución-detallada--preguntas-9-a-15)
4. [Consolidado de Indicadores de Compromiso (IOCs) y MITRE ATT&CK](#4-consolidado-de-indicadores-de-compromiso-iocs-y-mitre-attck)
5. [Plan de Contención y Erradicación (Enfoque Blue Team)](#5-plan-de-contención-y-erradicación-enfoque-blue-team)
6. [Conclusión, Aprendizajes y Proyección Profesional](#6-conclusión-aprendizajes-y-proyección-profesional)

---

## 1. Resumen Ejecutivo y Cadena de Compromiso

En este informe documento en primera persona cómo abordé y resolví la investigación forense en memoria del incidente **Spear Phishing (Boogeyman 2)** sobre la imagen `WKSTN-2961.raw`. El objetivo fue reconstruir el ciclo completo de la intrusión sin recurrir a volcados masivos innecesarios, aislando cada proceso, artefacto de red, URL de descarga y mecanismo de persistencia directamente desde la RAM.

### Flujo de la Intrusión Reconstruido

```text
[Vector de Entrada — Delivery | T1566.001]
  OUTLOOK.EXE (PID 1440) -> Resume - Application for Junior IT Analyst Role.eml
    └── Adjunto en caché: ...\INetCache\Content.Outlook\WQHGZCFI\Resume_WesleyTaylor (002).doc
          │
          ▼
[Ejecución Inicial y Etapa 2 — Execution | T1204.002 -> T1059.007]
  WINWORD.EXE (PID 1124)
    └── wscript.exe (PID 4260) -> C:\ProgramData\update.js
          │
          ▼
[Descarga / Staging — Installation]
  MSXML2.XMLHTTP (GET) + ADODB.Stream
    └── URL remota: [https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe](https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe)
    └── Archivo guardado en disco: C:\Windows\Tasks\updater.exe
          │
          ▼
[Comando y Control (C2) | T1071]
  C:\Windows\Tasks\updater.exe (PID 6216)
    └── TCPv4: 10.10.49.181 (ephemeral) ──► 128.199.95.189:8080 (CLOSED)
    └── Ventana observada: 2023-08-21 | 14:14:13 a 14:16:11 UTC
          │
          ▼
[Persistencia | T1053.005]
  schtasks /Create /F /SC DAILY /ST 09:00 /TN Updater
    └── PowerShell oculto (-NonI -W hidden) decodificando payload Base64 en:
        HKCU:\Software\Microsoft\Windows\CurrentVersion\debug
```

---

## 2. Metodología y Plantillas Estándar (Método Francotirador)

Cuando trabajé sobre el volcado `WKSTN-2961.raw`, volcar procesos enteros (`windows.memmap`) o lanzar búsquedas genéricas (`grep -i "updater.exe"`) generaba cientos de líneas de ruido del sistema operativo. Por eso adopté un enfoque directo de **consultas filtradas y con contexto (`-C 5` y regex `.*`)** que me permitió replicar el mismo flujo limpio durante todo el análisis.

| Objetivo de búsqueda | Plantilla estándar | Qué modificar en futuros laboratorios |
| :--- | :--- | :--- |
| **Buscar código o variables cercanas en RAM** | `strings RUTA_DEL_ARCHIVO \| grep -C 5 "PALABRA1.*PALABRA2"` | Ruta al `.raw`, número de líneas de contexto (`5`) y dos palabras clave unidas por `.*` |
| **Obtener PPID o verificar proceso por PID** | `vol -f RUTA_DEL_DUMP windows.pslist \| grep -w PID_OBJETIVO` | Ruta al `.raw` y el número de `PID` exacto a consultar |
| **Extraer ruta completa y argumentos** | `vol -f RUTA_DEL_DUMP windows.cmdline \| grep -iE "PID\|NOMBRE"` | Ruta al `.raw`, el `PID` del proceso y una palabra distintiva del archivo |
| **Identificar IP:Puerto C2 y PID asociado** | `vol -f RUTA_DEL_DUMP windows.netscan \| grep -iE "NOMBRE\|PID"` | Ruta al `.raw`, nombre del binario malicioso y su `PID` |

> [!TIP]
> **Por qué funciona `.*` en `grep`:** Unir dos términos mediante `.*` (ejemplo: `"filename.*updater"` o `"schtasks.*/create"`) evita falsos negativos provocados por espacios dobles, comillas o texto variable entre ambas palabras clave.

---

## 3. Resolución Detallada — Preguntas 9 a 15

> [!NOTE]
> Esta sección conserva la documentación paso a paso consolidada en mi informe técnico validado (**Preguntas 9 a 15**), donde quedó registrada cada extracción verificada directamente sobre `WKSTN-2961.raw`. Los artefactos previos de la cadena (`PID 1124`, `PID 4260`, `C:\ProgramData\update.js` y `PID 6216`) se integran como contexto verificado en el Resumen Ejecutivo.

---

### Pregunta 9 — PID padre del proceso que ejecutó la etapa 2

**Enunciado:** *¿Cuál es el PID padre del proceso que ejecutó la carga útil de la etapa 2?*

- **Mi razonamiento:** Sabía que el proceso que ejecutó la carga útil de la etapa 2 (`wscript.exe`) tenía el **PID `4260`**. Como `windows.cmdline` no expone el identificador del proceso padre (`PPID`), consulté `windows.pslist` filtrado exactamente por `4260` (`-w`) para obtener el valor en una sola línea limpia.

- **Comando ejecutado:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.pslist | grep -w 4260
```

- **Ruta exacta de extracción / Dónde cortar:**
  1. Leer la línea resultante de izquierda a derecha.
  2. Primera columna = `PID` (`4260`), segunda columna = `PPID` (`1124`), tercera columna = `ImageFileName` (`wscript.exe`).

- **Pistas / IOCs identificados:**
  - La línea inicia con el `PID 4260` y el ejecutable `wscript.exe`.
  - El valor `1124` situado inmediatamente entre `4260` y `wscript.exe` corresponde a `WINWORD.EXE`.

> [!TIP]
> **Respuesta validada:**
> ```text
> 1124
> ```

- **Utilidad en un SOC:** Confirma la relación causal padre-hijo (`WINWORD.EXE [PID 1124]` → `wscript.exe [PID 4260]`) en la fase de **Execution** (`T1204.002` → `T1059.007`), demostrando que el documento de Word detonó directamente el intérprete de scripts.

---

### Pregunta 10 — URL de descarga del binario malicioso (Etapa 3)

**Enunciado:** *¿Qué URL se utiliza para descargar el binario malicioso ejecutado por la carga útil de la etapa 2?*

- **Mi razonamiento:** Buscar solo `updater.exe` arrojaba más de 200 líneas de ruido de Windows, y exigir `http` + `updater.exe` en la misma línea fallaba. Al encontrar una asignación de código (`var filename = "updater.exe";`), cambié la estrategia a `grep -C 5 "filename.*updater"` para traer las 5 líneas previas y posteriores del script `update.js`, revelando la variable `var url` justo debajo.

- **Comando ejecutado:**

```bash
strings ./Desktop/Artefacts/WKSTN-2961.raw | grep -C 5 "filename.*updater"
```

- **Ruta exacta de extracción / Dónde cortar:**
  1. Avanzar hasta la última aparición del bloque JavaScript repetido en memoria.
  2. Ubicar la línea `var url = "..."` inmediatamente debajo de `var filename = "updater.exe";`.
  3. Copiar únicamente el texto entre comillas, desde `https` hasta `update.exe`.

- **Pistas / IOCs identificados:**
  - Bloque JScript con objeto de solicitud HTTP: `MSXML2.XMLHTTP` y `Object.Open('GET', url, false);`.
  - Objeto para escritura en disco: `ADODB.Stream`.
  - Ruta destino configurada en la víctima: `C:\\Windows\\Tasks\\`.
  - **Hallazgo clave:** En disco el ejecutable se guarda como `updater.exe`, pero en la URL remota figura como **`update.exe`** (sin la `r`), razón por la cual filtrar ambos términos juntos impedía hallar el enlace.

> [!TIP]
> **Respuesta validada:**
> ```text
> [https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe](https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe)
> ```

- **Utilidad en un SOC:** Permite identificar el servidor de alojamiento (*staging server*), bloquear la URL y dominio en proxy/firewall perimetral, y buscar en los logs HTTP/DNS del SIEM si otros equipos descargaron el mismo binario.

---

### Pregunta 11 — PID del proceso de conexión C2

**Enunciado:** *¿Cuál es el PID del proceso malicioso utilizado para establecer la conexión C2?*

- **Mi razonamiento:** Utilicé el plugin `windows.netscan` de Volatility 3 porque correlaciona los sockets TCP/UDP en memoria con el `PID` y el binario propietario. Filtrar con `grep -iE "updater|6216"` me permitió confirmar en una sola consulta qué proceso sostenía el canal de Comando y Control.

- **Comando ejecutado:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.netscan | grep -iE "updater|6216"
```

- **Ruta exacta de extracción / Dónde cortar:**
  1. Localizar una línea con protocolo `TCPv4`.
  2. Leer el número entero ubicado inmediatamente antes del nombre `updater.exe`.

- **Pistas / IOCs identificados:**
  - Protocolo saliente: `TCPv4` con estado `CLOSED`.
  - Binario propietario del socket: `updater.exe`.
  - Identificador de proceso asociado: `PID 6216`.

> [!TIP]
> **Respuesta validada:**
> ```text
> 6216
> ```

- **Utilidad en un SOC:** Vincula de forma inequívoca un proceso en ejecución (`updater.exe`) con tráfico de red externo hacia el servidor C2 (`T1071`), habilitando el aislamiento del proceso y la extracción de la IP remota desde esa misma salida.

---

### Pregunta 12 — Ruta completa del binario C2

**Enunciado:** *¿Cuál es la ruta de archivo completa del proceso malicioso utilizado para establecer la conexión C2?*

- **Mi razonamiento:** Una vez confirmado el `PID 6216` (`updater.exe`), consulté `windows.cmdline` filtrando exactamente por ese número (`-w 6216`) para leer su ruta absoluta en la columna de argumentos (`Args`) sin repetir escaneos costosos.

- **Comando ejecutado:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.cmdline | grep -w 6216
```

- **Ruta exacta de extracción / Dónde cortar:**
  1. Leer la columna derecha (`Args`) de la línea `6216 updater.exe`.
  2. Copiar la ruta completa omitiendo las comillas dobles.

- **Pistas / IOCs identificados:**
  - Carpeta usada para camuflar el binario: `C:\Windows\Tasks\`.
  - Nombre del ejecutable: `updater.exe`.

> [!TIP]
> **Respuesta validada:**
> ```text
> C:\Windows\Tasks\updater.exe
> ```

- **Utilidad en un SOC:** Facilita recolectar la muestra para cálculo de hash (SHA-256), bloquear su ejecución en el EDR y crear reglas de detección sobre binarios ejecutándose desde `C:\Windows\Tasks\`.

---

### Pregunta 13 — Dirección IP y puerto del servidor C2

**Enunciado:** *¿Cuál es la dirección IP y el puerto de la conexión C2 iniciada por el binario malicioso? (Formato: Dirección IP: Puerto)*

- **Mi razonamiento:** Reutilicé directamente la salida de `windows.netscan` obtenida en la Pregunta 11. Ignorando los sockets locales `UDPv4`/`UDPv6` (`0.0.0.0` / `::`), las filas `TCPv4` muestran primero la dirección origen (víctima) y luego la dirección destino (servidor C2), lo que permite extraer `IP:Puerto` sin ejecutar un comando adicional.

- **Comando ejecutado:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.netscan | grep -iE "updater|6216"
```

- **Ruta exacta de extracción / Dónde cortar:**
  1. Descartar todas las líneas `UDPv4` y `UDPv6`.
  2. En cualquiera de las líneas `TCPv4`, saltar el primer par de datos (`10.10.49.181` y el puerto efímero de origen: `63291`, `63298`, `63299`, `63308`, `63331`, `63339`, `63348`, `63350`).
  3. Tomar el segundo par situado justo antes de `CLOSED`: `128.199.95.189` y puerto `8080`.
  4. Unir ambos valores con dos puntos sin espacios.

- **Pistas / IOCs identificados:**
  - IP interna de la víctima (origen): `10.10.49.181`.
  - IP pública del servidor C2 (destino): `128.199.95.189`.
  - Puerto remoto de escucha C2: `8080`.
  - Ventana temporal de *check-ins* observada: `2023-08-21` entre `14:14:13` y `14:16:11`.

> [!TIP]
> **Respuesta validada:**
> ```text
> 128.199.95.189:8080
> ```

- **Utilidad en un SOC:** Identifica el endpoint exacto de Comando y Control (`T1071`) para bloqueo inmediato en el firewall perimetral y búsqueda histórica (*threat hunting*) en logs de red/SIEM.

---

### Pregunta 14 — Ruta completa del archivo adjunto malicioso

**Enunciado:** *¿Cuál es la ruta de archivo completa del archivo adjunto de correo electrónico malicioso según el volcado de memoria?*

- **Mi razonamiento:** Cuando un usuario abre un adjunto directamente desde Outlook, Windows lo extrae en la caché temporal `INetCache\Content.Outlook
