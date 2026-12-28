# Informe Laboratorio Boogeyman 2: Spear Phishing — Análisis Forense en Memoria RAM (TryHackMe)

![TryHackMe](https://img.shields.io/badge/TryHackMe-Boogeyman%202-2c5282?style=flat-square)
![Herramientas](https://img.shields.io/badge/Tools-Volatility%203%20%7C%20strings%20%7C%20grep-2e7d32?style=flat-square)
![Enfoque](https://img.shields.io/badge/Enfoque-SOC%20Nivel%201%20%7C%20DFIR-3b5998?style=flat-square)
![Evidencia](https://img.shields.io/badge/Evidencia-WKSTN--2961.raw-0f766e?style=flat-square)

> [!NOTE]
> Informe técnico del laboratorio Boogeyman 2 (Spear Phishing) en TryHackMe. Documenta en primera persona cómo resolví el análisis forense en RAM (WKSTN-2961.raw) con Volatility 3, strings y grep, incluyendo metodología de extracción, IOCs, reconstrucción de la cadena de compromiso, MITRE ATT&CK y aprendizajes clave para roles SOC Nivel 1.

## Ficha Técnica

| Campo | Detalle |
| :--- | :--- |
| **Analista** | Sebastián Navarro M. (`@snavarro-soc` / `NavarroSoc`) |
| **Fecha** | 17 de diciembre de 2026 |
| **Laboratorio** | Boogeyman 2 — Spear Phishing (TryHackMe) |
| **Evidencia** | `WKSTN-2961.raw` (volcado de memoria RAM) |
| **Plataforma** | Terminal Linux (VM de investigación TryHackMe) |
| **Herramientas** | `Volatility 3`, `strings`, `grep` |
| **Equipo comprometido** | `WKSTN-2961` (`10.10.49.181` — usuario `maxine.beck`) |
| **Serie** | Trilogía Boogeyman (`Boogeyman 1` · **`Boogeyman 2`** · `Boogeyman 3`) |

## Contenido

1. [Resumen Ejecutivo y Cadena de Compromiso](#1-resumen-ejecutivo-y-cadena-de-compromiso)
2. [Metodología y Plantillas Estándar](#2-metodología-y-plantillas-estándar)
3. [Resolución Detallada — Preguntas 9 a 15](#3-resolución-detallada--preguntas-9-a-15)
4. [Consolidado de IOCs y MITRE ATT&CK](#4-consolidado-de-iocs-y-mitre-attck)
5. [Plan de Contención y Erradicación](#5-plan-de-contención-y-erradicación)
6. [Conclusión, Aprendizajes y Proyección Profesional](#6-conclusión-aprendizajes-y-proyección-profesional)

---

![Sección 01](https://img.shields.io/badge/SECCI%C3%93N%2001-Resumen%20Ejecutivo-2c5282?style=for-the-badge)

## 1. Resumen Ejecutivo y Cadena de Compromiso

En este documento registro en primera persona cómo resolví la investigación forense en memoria del laboratorio **Spear Phishing (Boogeyman 2)** sobre `WKSTN-2961.raw`, reconstruyendo el ataque de extremo a extremo con consultas puntuales directamente sobre la RAM.

```text
[Delivery | T1566.001]
  OUTLOOK.EXE (PID 1440) -> Resume - Application for Junior IT Analyst Role.eml
    └── Caché: ...\INetCache\Content.Outlook\WQHGZCFI\Resume_WesleyTaylor (002).doc
          │
          ▼
[Execution | T1204.002 -> T1059.007]
  WINWORD.EXE (PID 1124) -> wscript.exe (PID 4260) -> C:\ProgramData\update.js
          │
          ▼
[Staging | T1105]
  MSXML2.XMLHTTP (GET) + ADODB.Stream
    └── URL: [https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe](https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe)
    └── Disco: C:\Windows\Tasks\updater.exe
          │
          ▼
[Command and Control | T1071]
  C:\Windows\Tasks\updater.exe (PID 6216)
    └── TCPv4: 10.10.49.181 ──► 128.199.95.189:8080 (CLOSED)
    └── Ventana: 2023-08-21 | 14:14:13 a 14:16:11
          │
          ▼
[Persistence | T1053.005]
  schtasks /Create /F /SC DAILY /ST 09:00 /TN Updater
    └── PowerShell oculto (-NonI -W hidden) ejecutando Base64 desde:
        HKCU:\Software\Microsoft\Windows\CurrentVersion\debug
```

---

![Sección 02](https://img.shields.io/badge/SECCI%C3%93N%2002-Metodolog%C3%ADa%20y%20Plantillas-2e7d32?style=for-the-badge)

## 2. Metodología y Plantillas Estándar

En lugar de volcar procesos completos o usar filtros genéricos que llenan la pantalla de ruido, trabajé con un método de precisión (*francotirador*) combinando plugins de **Volatility 3** con `strings`, `grep -C 5` y comodines regex (`.*`).

| Objetivo | Plantilla estándar | Qué modificar |
| :--- | :--- | :--- |
| **Buscar código cercano en RAM** | `strings RUTA_ARCHIVO \| grep -C 5 "PALABRA1.*PALABRA2"` | Ruta `.raw`, líneas de contexto y dos palabras clave |
| **Consultar PPID por PID** | `vol -f RUTA_DUMP windows.pslist \| grep -w PID` | Ruta `.raw` y PID exacto |
| **Extraer ruta y argumentos** | `vol -f RUTA_DUMP windows.cmdline \| grep -iE "PID\|NOMBRE"` | Ruta `.raw`, PID y palabra clave |
| **Identificar IP:Puerto C2 y PID** | `vol -f RUTA_DUMP windows.netscan \| grep -iE "NOMBRE\|PID"` | Ruta `.raw`, binario y PID |

> [!TIP]
> Unir dos términos con `.*` (ejemplo: `"filename.*updater"` o `"schtasks.*/create"`) evita fallos por espacios dobles, comillas o texto variable entre ambas palabras.

---

![Sección 03](https://img.shields.io/badge/SECCI%C3%93N%2003-Resoluci%C3%B3n%20Detallada%20(P9--P15)-3b5998?style=for-the-badge)

## 3. Resolución Detallada — Preguntas 9 a 15

> [!NOTE]
> Aquí se documentan paso a paso las **Preguntas 9 a 15** verificadas sobre `WKSTN-2961.raw`. Los artefactos iniciales (`PID 1124`, `PID 4260`, `C:\ProgramData\update.js`, `PID 6216`) se integran como contexto confirmado en el Resumen Ejecutivo.

---

![Pregunta 9](https://img.shields.io/badge/P9-PID%20Padre%20Etapa%202-2c5282?style=flat-square) ![Fase](https://img.shields.io/badge/MITRE-T1204.002%20%E2%86%92%20T1059.007-0f766e?style=flat-square)

### Pregunta 9 — PID padre del proceso que ejecutó la etapa 2

**Enunciado:** *¿Cuál es el PID padre del proceso que ejecutó la carga útil de la etapa 2?*

- **Razonamiento:** `wscript.exe` (etapa 2) correspondía al PID `4260`. Como `windows.cmdline` no muestra el proceso padre (`PPID`), filtré `windows.pslist` exactamente por `4260` para obtener el `PPID` en una sola línea.
- **Comando:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.pslist | grep -w 4260
```

- **Dónde cortar:** Leer de izquierda a derecha: primera columna = `PID` (`4260`), segunda columna = `PPID` (`1124`), tercera = `wscript.exe`.
- **IOCs / Pistas:**
  - La fila inicia con `4260` y el ejecutable `wscript.exe`.
  - El valor `1124` entre `4260` y `wscript.exe` corresponde a `WINWORD.EXE`.

> [!TIP]
> **Respuesta validada:** `1124`

- **Utilidad SOC:** Confirma la relación padre-hijo (`WINWORD.EXE [1124]` → `wscript.exe [4260]`) en la fase de **Execution** (`T1204.002` → `T1059.007`).

---

![Pregunta 10](https://img.shields.io/badge/P10-URL%20de%20Descarga%20Etapa%203-2e7d32?style=flat-square) ![Fase](https://img.shields.io/badge/MITRE-T1105-2c5282?style=flat-square)

### Pregunta 10 — URL de descarga del binario malicioso (Etapa 3)

**Enunciado:** *¿Qué URL se utiliza para descargar el binario malicioso ejecutado por la carga útil de la etapa 2?*

- **Razonamiento:** Filtrar solo por `updater.exe` devolvía demasiado ruido de Windows. Al detectar la variable `var filename = "updater.exe";`, ejecuté `grep -C 5 "filename.*updater"` para ver 5 líneas arriba y abajo del script `update.js`, aislando la variable `var url`.
- **Comando:**

```bash
strings ./Desktop/Artefacts/WKSTN-2961.raw | grep -C 5 "filename.*updater"
```

- **Dónde cortar:** Ir a la última aparición del bloque JScript repetido en RAM, ubicar `var url = "..."` debajo de `var filename = "updater.exe";` y copiar de `https` hasta `update.exe` sin comillas.
- **IOCs / Pistas:**
  - Petición HTTP JScript: `MSXML2.XMLHTTP` y `Object.Open('GET', url, false);`.
  - Escritura a disco: `ADODB.Stream` hacia `C:\\Windows\\Tasks\\`.
  - Diferencia clave: en disco se llama `updater.exe`, pero la URL remota termina en `update.exe` (sin la `r`).

> [!TIP]
> **Respuesta validada:**

```text
[https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe](https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe)
```

- **Utilidad SOC:** Identifica el servidor de *staging* para bloquear la URL/dominio en proxy y firewall, y buscar peticiones HTTP hacia `update.exe` en el SIEM.

---

![Pregunta 11](https://img.shields.io/badge/P11-PID%20Conexi%C3%B3n%20C2-2c5282?style=flat-square) ![Fase](https://img.shields.io/badge/MITRE-T1071-0f766e?style=flat-square)

### Pregunta 11 — PID del proceso de conexión C2

**Enunciado:** *¿Cuál es el PID del proceso malicioso utilizado para establecer la conexión C2?*

- **Razonamiento:** `windows.netscan` correlaciona los sockets TCP/UDP en RAM con su proceso propietario. Filtrar por `updater|6216` confirma en una sola consulta qué PID inició la comunicación C2.
- **Comando:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.netscan | grep -iE "updater|6216"
```

- **Dónde cortar:** En cualquier fila `TCPv4`, leer el número entero ubicado justo antes de `updater.exe`.
- **IOCs / Pistas:**
  - Protocolo saliente: `TCPv4` en estado `CLOSED`.
  - Binario propietario: `updater.exe`.
  - Identificador asociado: `PID 6216`.

> [!TIP]
> **Respuesta validada:** `6216`

- **Utilidad SOC:** Vincula el proceso malicioso con el tráfico C2 (`T1071`), habilitando su aislamiento y la extracción inmediata de la IP remota.

---

![Pregunta 12](https://img.shields.io/badge/P12-Ruta%20del%20Binario%20C2-2e7d32?style=flat-square) ![Fase](https://img.shields.io/badge/MITRE-T1036%20%2F%20T1071-2c5282?style=flat-square)

### Pregunta 12 — Ruta completa del binario C2

**Enunciado:** *¿Cuál es la ruta de archivo completa del proceso malicioso utilizado para establecer la conexión C2?*

- **Razonamiento:** Confirmado el PID `6216`, `windows.cmdline` entrega la ruta absoluta en la columna `Args` sin escaneos adicionales.
- **Comando:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.cmdline | grep -w 6216
```

- **Dónde cortar:** Leer la columna derecha (`Args`) de `6216 updater.exe` y quitar las comillas dobles.
- **IOCs / Pistas:**
  - Carpeta usada para camuflar el binario: `C:\Windows\Tasks\`.
  - Ejecutable: `updater.exe`.

> [!TIP]
> **Respuesta validada:**

```text
C:\Windows\Tasks\updater.exe
```

- **Utilidad SOC:** Permite recolectar el binario para calcular su hash, bloquearlo en el EDR y alertar sobre ejecuciones desde `C:\Windows\Tasks\`.

---

![Pregunta 13](https://img.shields.io/badge/P13-IP%20y%20Puerto%20C2-2c5282?style=flat-square) ![Fase](https://img.shields.io/badge/MITRE-T1071.001-0f766e?style=flat-square)

### Pregunta 13 — Dirección IP y puerto del servidor C2

**Enunciado:** *¿Cuál es la dirección IP y el puerto de la conexión C2 iniciada por el binario malicioso? (Formato: Dirección IP: Puerto)*

- **Razonamiento:** Reutilicé directamente la salida de `windows.netscan` de la Pregunta 11. Descartando los sockets locales `UDPv4`/`UDPv6`, cada fila `TCPv4` lista primero el origen (víctima) y luego el destino (C2).
- **Comando:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.netscan | grep -iE "updater|6216"
```

- **Dónde cortar:** Ignorar `UDPv4`/`UDPv6`. En cualquier fila `TCPv4`, saltar el origen (`10.10.49.181` y puerto efímero) y tomar el destino situado justo antes de `CLOSED`: `128.199.95.189` y `8080`, unidos por dos puntos.
- **IOCs / Pistas:**
  - IP víctima (origen): `10.10.49.181` (puertos efímeros `63291`, `63298`, `63299`, `63308`, `63331`, `63339`, `63348`, `63350`).
  - IP pública C2 (destino): `128.199.95.189`.
  - Puerto remoto C2: `8080`.
  - Ventana de *check-ins*: `2023-08-21` de `14:14:13` a `14:16:11`.

> [!TIP]
> **Respuesta validada:** `128.199.95.189:8080`

- **Utilidad SOC:** Endpoint exacto de C2 (`T1071.001`) para bloqueo inmediato en el firewall perimetral y búsqueda histórica en logs de red/SIEM.

---

![Pregunta 14](https://img.shields.io/badge/P14-Ruta%20del%20Adjunto%20Malicioso-2e7d32?style=flat-square) ![Fase](https://img.shields.io/badge/MITRE-T1566.001-2c5282?style=flat-square)

### Pregunta 14 — Ruta completa del archivo adjunto malicioso

**Enunciado:** *¿Cuál es la ruta de archivo completa del archivo adjunto de correo electrónico malicioso según el volcado de memoria?*

- **Razonamiento:** Al abrir un adjunto desde Outlook, Windows lo guarda temporalmente en `INetCache\Content.Outlook` y pasa esa ruta a `WINWORD.EXE` (`PID 1124`). Filtrar `windows.cmdline` por `1124|Resume` muestra el correo `.eml` y el documento `.doc`.
- **Comando:**

```bash
vol -f ./Desktop/Artefacts/WKSTN-2961.raw windows.cmdline | grep -iE "1124|Resume"
```

- **Dónde cortar:** Ignorar `OUTLOOK.EXE` (`PID 1440`, archivo `.eml`). En `1124 WINWORD.EXE`, saltar la ruta de Office y `/n "`, y copiar desde `C:\Users\maxine.beck` hasta `.doc` sin comillas.
- **IOCs / Pistas:**
  - Usuario comprometido: `maxine.beck`.
  - Carpeta temporal de Outlook: `INetCache\Content.Outlook\WQHGZCFI\`.
  - Nombre exacto (espacio antes del paréntesis): `Resume_WesleyTaylor (002).doc`.

> [!TIP]
> **Respuesta validada:**

```text
C:\Users\maxine.beck\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\WQHGZCFI\Resume_WesleyTaylor (002).doc
```

- **Utilidad SOC:** Confirma el punto de entrada en disco (`T1566.001`) y permite buscar copias en caché dentro de `Content.Outlook` en otros equipos.

---

![Pregunta 15](https://img.shields.io/badge/P15-Comando%20de%20Persistencia-2c5282?style=flat-square) ![Fase](https://img.shields.io/badge/MITRE-T1053.005-0f766e?style=flat-square)

### Pregunta 15 — Comando completo de persistencia (`schtasks`)

**Enunciado:** *El atacante implantó una tarea programada justo después de establecer la función de devolución de llamada C2. ¿Cuál es el comando completo que utilizó el atacante para mantener el acceso persistente?*

- **Razonamiento:** En Windows, las tareas programadas por consola se crean con `schtasks /create`. Filtrar `WKSTN-2961.raw` con `grep -i "schtasks.*/create"` aísla el comando completo sin depender de mayúsculas ni texto previo.
- **Comando:**

```bash
strings ./Desktop/Artefacts/WKSTN-2961.raw | grep -i "schtasks.*/create"
```

- **Dónde cortar:** Ignorar el bloque Base64 previo (`BkAGUAcg...==;`). Empezar en `schtasks /Create` (después de `;`) y terminar en la comilla simple `'` posterior a `debug)))\\"'`, excluyendo el punto y coma final y el mensaje `'Schtasks persistence established...`.
- **IOCs / Pistas:**
  - Nombre de tarea: `Updater`.
  - Frecuencia: diaria (`/SC DAILY`) a las `09:00` (`/ST 09:00`).
  - Ejecución oculta: PowerShell con `-NonI -W hidden -c`.
  - Clave de Registro con payload Base64: `HKCU:\Software\Microsoft\Windows\CurrentVersion\debug`.

> [!TIP]
> **Respuesta validada:**

```text
schtasks /Create /F /SC DAILY /ST 09:00 /TN Updater /TR 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NonI -W hidden -c \"IEX ([Text.Encoding]::UNICODE.GetString([Convert]::FromBase64String((gp HKCU:\Software\Microsoft\Windows\CurrentVersion debug).debug)))\"'
```

- **Utilidad SOC:** Documenta la persistencia (`T1053.005`). Para erradicar la amenaza no basta con borrar `updater.exe`; hay que eliminar la tarea `Updater` y el valor `debug` del Registro.

---

![Sección 04](https://img.shields.io/badge/SECCI%C3%93N%2004-IOCs%20y%20MITRE%20ATT%26CK-0f766e?style=for-the-badge)

## 4. Consolidado de IOCs y MITRE ATT&CK

> [!NOTE]
> Matriz consolidada de artefactos extraídos exclusivamente de la evidencia aislada `WKSTN-2961.raw` (laboratorio Boogeyman 2 en TryHackMe).

| Tipo | Indicador (IOC) | Rol en la intrusión | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| **Correo (`.eml`)** | `Resume - Application for Junior IT Analyst Role.eml` | Señuelo de phishing (`OUTLOOK.EXE`, `PID 1440`) | `T1566.001` |
| **Adjunto** | `...\INetCache\Content.Outlook\WQHGZCFI\Resume_WesleyTaylor (002).doc` | Documento abierto en `WINWORD.EXE` (`PID 1124`) | `T1204.002` |
| **Script Etapa 2** | `C:\ProgramData\update.js` | Descargador ejecutado por `wscript.exe` (`PID 4260`) | `T1059.007` |
| **URL Staging** | `https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe` | Descarga HTTP de la Etapa 3 (`MSXML2.XMLHTTP`) | `T1105` |
| **Binario C2** | `C:\Windows\Tasks\updater.exe` (`PID 6216`) | Cliente C2 camuflado en `Tasks\` | `T1036` / `T1071` |
| **IP:Puerto C2** | `128.199.95.189:8080` | Endpoint remoto de Command and Control (`TCPv4`) | `T1071.001` |
| **Tarea** | `Updater` (`DAILY` a las `09:00`) | Persistencia vía `schtasks /Create` | `T1053.005` |
| **Registro** | `HKCU:\Software\Microsoft\Windows\CurrentVersion\debug` | Payload Base64 ejecutado en memoria (`IEX`) | `T1112` / `T1059.001` |

---

![Sección 05](https://img.shields.io/badge/SECCI%C3%93N%2005-Plan%20de%20Contenci%C3%B3n%20y%20Erradicaci%C3%B3n-2c5282?style=for-the-badge)

## 5. Plan de Contención y Erradicación

> [!NOTE]
> Secuencia operativa recomendada desde una perspectiva **Blue Team / SOC** para detener la comunicación C2, limpiar el host comprometido y prevenir recurrencias.

![Fase 1](https://img.shields.io/badge/PASO%201-Contenci%C3%B3n%20Inmediata-2c5282?style=flat-square)

- [ ] Aislar `WKSTN-2961` (`10.10.49.181`) de la red corporativa.
- [ ] Bloquear `128.199.95.189:8080` y `files.boogeymanisback.lol` en firewall, DNS y proxy.

![Fase 2](https://img.shields.io/badge/PASO%202-Erradicaci%C3%B3n%20en%20Endpoint-0f766e?style=flat-square)

- [ ] Finalizar `updater.exe` (`PID 6216`) y validar ausencia de `wscript.exe` residuales.
- [ ] Eliminar `C:\Windows\Tasks\updater.exe`, `C:\ProgramData\update.js` y el adjunto en `Content.Outlook\WQHGZCFI\`.
- [ ] Borrar la tarea `Updater` (`schtasks /Delete /TN Updater /F`) y el valor `debug` en `HKCU:\Software\Microsoft\Windows\CurrentVersion`.

![Fase 3](https://img.shields.io/badge/PASO%203-Threat%20Hunting%20y%20Detecci%C3%B3n-2e7d32?style=flat-square)

- [ ] Ejecutar *threat hunting* en SIEM/EDR buscando conexiones a `128.199.95.189:8080`, descargas de `update.exe` y comandos `schtasks /create` invocando `powershell.exe -NonI -W hidden`.

---

![Sección 06](https://img.shields.io/badge/SECCI%C3%93N%2006-Conclusi%C3%B3n%20y%20Proyecci%C3%B3n-1b5e20?style=for-the-badge)

## 6. Conclusión, Aprendizajes y Proyección Profesional

Con **Boogeyman 2: Spear Phishing** completo la trilogía **Boogeyman** (`Boogeyman 1`, `Boogeyman 2` y `Boogeyman 3`), sumando el análisis forense en memoria RAM a mi flujo de investigación defensiva. Más que resolver preguntas aisladas, este laboratorio me obligó a demostrar causalidad real entre procesos, sistema de archivos, tráfico de red y persistencia.

![Aprendizajes](https://img.shields.io/badge/06.1-Aprendizajes%20T%C3%A9cnicos-2c5282?style=flat-square)

### Qué aprendí técnicamente

- **Triage preciso en RAM:** Reemplacé búsquedas ruidosas por filtros puntuales combinando `Volatility 3` (`windows.pslist`, `windows.cmdline`, `windows.netscan`) con `strings`, `grep -C 5` y comodines `.*`.
- **Atención a detalles críticos:** Comprobé que el binario en disco (`updater.exe`) puede diferir del nombre remoto (`update.exe`) y aprendí a leer la dirección del tráfico en `windows.netscan` (`TCPv4` origen víctima → destino C2) ignorando ruido `UDPv4`/`UDPv6`.
- **Análisis de persistencia *fileless*:** Desglosar el comando `schtasks /Create` me mostró cómo se encadena una tarea programada con PowerShell oculto y código Base64 en el Registro (`HKCU:\Software\Microsoft\Windows\CurrentVersion\debug`), entendiendo por qué la erradicación exige limpiar ambos vectores.

![Proyección](https://img.shields.io/badge/06.2-Aporte%20SOC%20Nivel%201-2e7d32?style=flat-square)

### Cómo aporta a mi carrera como Analista SOC Nivel 1

- **Autonomía en Incident Response:** Cuando no hay un SIEM con la alerta masticada, saber pivotar desde un `PID` hasta su proceso padre, línea de comandos, socket C2 y mecanismo de persistencia me permite investigar evidencia cruda con criterio propio.
- **Playbook reutilizable:** Las plantillas y el formato estándar (razonamiento, comando, punto exacto de corte, IOCs, utilidad SOC y mapeo **MITRE ATT&CK**) quedan listos para replicar en futuros incidentes y laboratorios.
- **Comunicación accionable:** Estructurar el hallazgo desde el correo de phishing hasta el plan de erradicación refleja cómo documento un caso técnico para escalar correctamente entre SOC Nivel 1, Nivel 2 e Incident Response.

> [!TIP]
> **Trilogía Boogeyman completada:** `Boogeyman 1` (tráfico de red) · **`Boogeyman 2`** (memoria RAM) · `Boogeyman 3` (logs/SIEM) — documentados bajo la misma metodología de análisis forense e Incident Response (`@snavarro-soc`).
