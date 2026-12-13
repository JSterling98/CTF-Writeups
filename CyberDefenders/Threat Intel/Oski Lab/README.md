# Writeup: Oski Lab (CyberDefenders — Threat Intel)

Oski Lab es un escenario de **Threat Intelligence (Blue Team)** que simula la investigación de un correo de phishing titulado *"Urgent New Order"* con una factura adjunta. Al abrirla, el SIEM alerta de la descarga de un archivo malicioso. El objetivo es analizar la muestra **Stealc/Oski** a partir de su hash MD5, identificar su comportamiento, extraer su configuración, mapearlo a **MITRE ATT&CK** y responder preguntas forenses. A diferencia de los writeups de Red Team, aquí el foco es el **análisis estático y dinámico** de la muestra.

---

## Fase 1: Material inicial

El laboratorio entrega un ZIP con un `hash.txt`:

```bash
unzip -l 140-Oski.zip
cat hash.txt
```

**Resultado:**

```
MD5 Hash: 12c1842c3ccafe7408c23ebf292ee3d9
```

**Hallazgo:** no tenemos el binario, solo el hash. Es lo habitual en threat intel: el analista reconstruye el comportamiento a partir de fuentes públicas (VirusTotal, Any.Run). El hash es el **identificador único** de la muestra; cualquier reporte que lo referencie describe exactamente ese binario. Un hash criptográfico (MD5, SHA-1, SHA-256) es una huella digital del archivo: dos archivos con el mismo hash son idénticos bit a bit. MD5 es vulnerable a colisiones, pero sigue siendo el estándar en VirusTotal y en la mayoría de los feeds de threat intel.

---

## Fase 2: Análisis en VirusTotal

**VirusTotal** agrega veredictos de decenas de motores de antivirus y muestra información estática (PE, imports, secciones, strings) y relacional (URLs, IPs, dominios, otros archivos). Es la primera parada del análisis.

### Q1 — Fecha de creación del malware

**Respuesta:** `2022-09-28 17:40:46`

**Cómo:** pestaña **Details** → campo **Creation Time** del encabezado PE (Portable Executable). Es un dato estático que el compilador grabó en el binario.

**Análisis:** sitúa la muestra en la ventana de actividad de **Stealc**, infostealer aparecido a principios de 2023 y distribuido vía malvertising, phishing y loaders como PrivateLoader o GuLoader. La fecha del PE no es infalible (un atacante puede falsearla), pero aquí coincide con la campaña conocida.

### Identificación de la familia

VirusTotal clasifica la muestra como **Stealc / Oski**, un **infostealer**. Los motores le asignan nombres como `Trojan.Win32.Stealc`, `Win32.Infostealer.Stealc`. "Oski" es un alias de la misma familia usado por algunos vendors.

**¿Qué es un infostealer?** Malware diseñado para robar información sensible: credenciales de navegadores, cookies de sesión, carteras de criptomonedas, clientes de correo, FTP/SSH, archivos de configuración, capturas de pantalla y pulsaciones. Stealc es **MaaS (Malware-as-a-Service)**: se alquila en foros criminales y los afiliados lo distribuyen y reciben los datos. Está inspirado en Raccoon, Vidar y Mars, y se ha visto en campañas contra banca, criptomonedas y SaaS.

### Arquitectura: loader/crypter

La descripción de VirusTotal (traducida) dice:

> *"El binario es un loader/crypter malicioso diseñado para ejecutar shellcode descifrado. Emplea numerosas llamadas a APIs de relleno (`GetCompressedFileSizeA`, `RequestDeviceWakeup`, `CreateMailslotA` con nombres sin sentido) y bucles de temporización para evadir la detección del sandbox. La función `sub_41fb80` asigna memoria con `GlobalAlloc`, copia los datos cifrados, los descifra con un cifrado tipo TEA de Feistel en `sub_41f980`, cambia los permisos a `PAGE_EXECUTE_READWRITE` con `VirtualProtect` e invoca el payload (`data_44600c()`). La sección `.data` está inflada a ~35 MB para evadir escáneres automáticos."*

**Técnicas de evasión:**

- **Loader/crypter:** el binario contiene el payload **cifrado** y lo descifra en memoria. Los antivirus solo ven el loader, no el payload final.
- **Junk APIs:** llamadas irrelevantes (`GetCompressedFileSizeA`, `RequestDeviceWakeup`, `CreateMailslotA`) para confundir sandboxes y analistas. Si el malware solo llamara a `VirtualAlloc` + `VirtualProtect` + `CreateThread`, sería sospechoso; con ruido, el analista debe filtrar.
- **Timing loops:** retrasos para que el sandbox (tiempo limitado, 60-300 s) no vea el comportamiento real.
- **Cifrado TEA:** el payload no está en claro en el binario.
- **`PAGE_EXECUTE_READWRITE`:** memoria que se escribe y se ejecuta → inyección de shellcode.
- **`.data` inflada a 35 MB:** muchos escáneres tienen límites de tamaño y descartan binarios grandes; además ralentiza el análisis.

**Cadena con loaders:** el correo entrega un PPT que ejecuta un **loader** (`VPN.exe`). El loader descifra el **payload Stealc** y lo ejecuta en memoria. Stealc roba credenciales y se comunica con el **C2**. Cada capa añade evasión: correo → filtro de adjuntos → antivirus estático → análisis estático → sandbox.

### Q2 — Servidor C2

**Respuesta:** `http://171.22.28.221/5c06c05b7b34e8e6.php`

**Cómo:** pestaña **Relations** (o **Behavior → Network**). VirusTotal muestra dos URLs:

- `http://171.22.28.221/5c06c05b7b34e8e6.php`
- `http://171.22.28.221/9e226a84ec50246d/sqlite3.dll`

También lista subdominios y **107 IPs** relacionadas.

**Análisis:** `171.22.28.221` es la IP del C2 (con reportes en AbuseIPDB). El endpoint `.php` recibe los datos robados vía HTTP POST; el nombre (`5c06c05b7b34e8e6`) identifica la campaña o afiliado, lo que permite al operador saber qué infección reporta. La segunda URL (`sqlite3.dll`) es la segunda etapa. El C2 es un **IoC** para bloquear tráfico, detectar infecciones y buscar otros hosts comprometidos.

### Q3 — Primera librería solicitada

**Respuesta:** `sqlite3.dll`

**Cómo:** URL asociada en VirusTotal + confirmación en Any.Run.

**Análisis:** `sqlite3.dll` es la librería de SQLite, el motor de las bases de datos de Chrome, Firefox y Edge (`Login Data`, `Cookies`, `Web Data`, `Local State`). Stealc la necesita para leer y descifrar credenciales. Al descargarla desde el C2, el loader reduce tamaño y modulariza la funcionalidad; el DLL es legítimo y no dispara antivirus. El comportamiento malicioso está en el **uso** que Stealc hace de él.

---

## Fase 3: Análisis en Any.Run

**Any.Run** es un **sandbox interactivo** que ejecuta el archivo en una VM (Windows 7 aquí) y graba procesos, red, archivos y registro. Permite ver el comportamiento **dinámico**, no solo el estático.

### 3.1 Acceso al reporte

El laboratorio proporciona dos URLs de Any.Run:

- **Reporte público:** `https://any.run/report/a040a0af8697e30506218103074c7d6ea77a84ba3ac1ee5efae20f15530a19bb/d55e2294-5377-4a45-b393-f5a8b20f7d44`
- **Full analysis (interactivo):** `https://app.any.run/tasks/d55e2294-5377-4a45-b393-f5a8b20f7d44/`

**Nota:** Any.Run requiere cuenta corporativa para análisis completo; la cuenta gratuita de Gmail no permite ver todos los detalles. En el laboratorio, las URLs proporcionadas dan acceso a los reportes ya generados. En un escenario real, el analista genera el reporte ejecutando la muestra en el sandbox y lo entrega al cliente.

### 3.2 Interfaz de Any.Run

Al entrar en el reporte de Any.Run se observa que el malware se ejecutó en una **máquina Windows 7**. La interfaz se organiza así:

- **Centro:** **grabación de pantalla** de la VM durante la ejecución. En este escenario no es necesario verla, pero en un análisis real permite ver si el malware muestra ventanas, abre el navegador, bloquea la pantalla, etc.
- **Derecha:** panel **Malicious Activity**, donde aparece información que ya vimos en VirusTotal (por ejemplo, el ejecutable `VPN.exe`) y, en la parte inferior de la grabación, las peticiones **HTTP**, **DNS**, las **conexiones**, etc.
- **Dentro de Malicious Activity → Processes:** se muestra el nombre del ejecutable `VPN.exe`. Al hacer clic sobre él, en la parte inferior aparecen las **sub-técnicas MITRE** usadas por el malware.

**Nota:** en este laboratorio nos centramos en el panel **Malicious Activity** y, dentro de él, en la sección **Processes**, que es donde están tanto la configuración del malware (botón **CFG**) como las técnicas MITRE detectadas.

### 3.3 Q4 — Clave RC4 para descifrar strings

**Respuesta:** `5329514621441247975720749009`

**Cómo:** **Malicious Activity → Processes → VPN.exe → CFG**. A la izquierda se muestra el JSON de configuración del malware:

```json
{
  "C2": "http://171.22.28.221/5c06c05b7b34e8e6.php",
  "Keys": {
          "RC4": "5329514621441247975720749009"
  }
}
```

**Análisis:** Stealc cifra su configuración y strings con **RC4**. La clave de 28 dígitos se usa como cadena ASCII. RC4 es un cifrado de flujo obsoleto y roto criptográficamente, pero común en malware por su simplicidad y velocidad. El malware descifra strings (URLs del C2, rutas de archivos, nombres de wallets) en tiempo de ejecución, evitando que aparezcan en claro en el binario. Con la clave, el analista descifra todos los strings y reconstruye la configuración.

### 3.4 Q5 — Técnica MITRE para robar contraseñas

**Respuesta:** `T1555`

**Cómo:** clic en `VPN.exe` en el árbol de procesos. Any.Run lista:

```
danger 9
T1070.004 File Deletion (1)
    Starts CMD.EXE for self-deleting
    Loads dropped or rewritten executable
T1555.003 Credentials from Web Browsers (1)
    Steals credentials from Web Browsers
T1552.001 Credentials In Files (3)
    Steals credentials from Web Browsers
    Steals credentials
    Actions looks like stealing of personal data
    STEALC detected by memory dumps
    OSKI detected by memory dumps
T1071 Application Layer Protocol (1)
    Connects to the CnC server
    STEALC was detected
T1518 Software Discovery (1)
    Actions looks like stealing of personal data
```

**Análisis:** `T1555.003` está dentro de `T1555 (Credentials from Password Stores)`. Stealc lee las DBs SQLite de navegadores, descifra contraseñas con DPAPI o con las claves del navegador, y las exfiltra. Otras técnicas observadas:

- **T1070.004:** auto-eliminación tras exfiltrar.
- **T1552.001:** credenciales en archivos (FTP/SSH, wallets, `.env`).
- **T1071:** HTTP al C2.
- **T1518:** enumeración de software instalado para saber qué robar.

**MITRE ATT&CK** organiza tácticas (objetivo) y técnicas (método), cada una con ID (`Txxxx`) y sub-técnicas (`Txxxx.yyy`). Es el lenguaje común entre Red y Blue Team para comparar muestras, priorizar detecciones y comunicar hallazgos.

### 3.5 Q6 — Directorio para borrar DLLs

**Respuesta:** `C:\ProgramData`

**Cómo:** hijo `cmd.exe` de `VPN.exe`:

```
"C:\Windows\system32\cmd.exe" /c timeout /t 5 & del /f /q "C:\Users\admin\AppData\Local\Temp\VPN.exe" & del "C:\ProgramData\*.dll" & exit
```

**Análisis:**

- `timeout /t 5`: retraso para evadir el sandbox.
- `del /f /q VPN.exe`: auto-eliminación del ejecutable original.
- `del "C:\ProgramData\*.dll"`: borra `sqlite3.dll` y otros artefactos descargados. `C:\ProgramData` es un directorio escribible por todos los usuarios, habitual para dejar payloads.

### 3.6 Q7 — Tiempo de auto-eliminación

**Respuesta:** `5`

**Análisis:** el `timeout /t 5` da 5 segundos de gracia antes de borrar. En un sandbox con tiempo limitado, puede terminar antes de la eliminación, dejando artefactos visibles. En un sistema real, el retraso permite completar la exfiltración antes de borrar.

---

## Fase 4: Otras herramientas y conceptos

### AbuseIPDB

Base de datos colaborativa donde se reportan IPs maliciosas. Devuelve un score (0-100), país, ISP y comentarios. Se usó para confirmar la reputación de `171.22.28.221`: la IP tiene reportes de escaneos y hosting de malware, lo que corrobora que es infraestructura de ataque.

**Threat Intelligence** es la recolección, análisis y correlación de datos sobre amenazas (IoC, TTPs, actores) para anticipar y responder. Herramientas: VirusTotal, Any.Run, AbuseIPDB, AlienVault OTX, MISP, Recorded Future.

### Recorded Future Triage

Plataforma comercial que extrae automáticamente la configuración del malware (C2, claves, módulos) y ofrece feeds de IoCs. La clave RC4 se obtuvo del CFG de Any.Run, pero Triage también la habría extraído.

### Cadena de ataque

1. Phishing con PPT adjunto.
2. El PPT ejecuta el loader `VPN.exe`.
3. El loader descifra Stealc en memoria (TEA) y lo ejecuta (`PAGE_EXECUTE_READWRITE`), usando junk APIs y timing loops.
4. Stealc descarga `sqlite3.dll` del C2 para leer DBs de navegadores.
5. Roba credenciales, cookies, wallets y archivos (T1555.003, T1552.001).
6. Exfiltra al C2 vía HTTP POST (T1071).
7. Tras 5 s, `cmd.exe` borra `VPN.exe` y `C:\ProgramData\*.dll` (T1070.004).

### Mapa MITRE ATT&CK v19

| Táctica | Técnica | ID |
|---|---|---|
| **Execution** | User Execution | T1204 |
| **Stealth** | Obfuscated Files or Information | T1027 |
| **Stealth** | Virtualization/Sandbox Evasion | T1497 |
| **Stealth** | File Deletion | T1070.004 |
| **Credential Access** | Credentials from Password Stores | T1555 |
| **Credential Access** | Credentials from Web Browsers | T1555.003 |
| **Credential Access** | Credentials In Files | T1552.001 |
| **Discovery** | Software Discovery | T1518 |
| **Command and Control** | Application Layer Protocol | T1071 |
| **Exfiltration** | Exfiltration Over C2 Channel | T1041 |

---

## 📌 Conclusión

1. **Hash MD5** → identificación de Stealc/Oski.
2. **VirusTotal** → fecha (2022-09-28), loader/crypter (TEA, junk APIs, `.data` inflada), C2 (`171.22.28.221`), segunda etapa (`sqlite3.dll`).
3. **Any.Run** → configuración (C2 + RC4 `5329514621441247975720749009`), MITRE (T1555, T1555.003, T1552.001, T1070.004, T1071, T1518), `cmd.exe` con auto-eliminación (`del /f /q VPN.exe`, `del C:\ProgramData\*.dll`, `timeout /t 5`).
4. **AbuseIPDB** → reputación del C2.
5. **Cadena:** phishing → PPT → loader → Stealc → `sqlite3.dll` → robo → exfiltración → auto-eliminación.

---

## 📚 Lecciones aprendidas

1. **El hash es el identificador universal de una muestra.**  
   Con solo el MD5 se accede a VirusTotal, Any.Run y otros feeds. Es el primer dato que se busca y correlaciona en un SOC.

2. **Los infostealers MaaS están en auge.**  
   Stealc se alquila en foros criminales; el robo de credenciales de navegadores es fuente principal de accesos iniciales (BEC, ransomware).

3. **Los loaders/crypters añaden capas de evasión.**  
   `VPN.exe` no es el malware final: descifra el payload en memoria. TEA + junk APIs + timing + `.data` inflada asumen que la muestra será analizada.

4. **Los sandboxes tienen límites que el malware explota.**  
   Tiempo, tamaño, APIs sospechosas. El malware se diseña para caer fuera de esos límites.

5. **MITRE ATT&CK es el lenguaje común del Blue Team.**  
   Mapear a técnicas (`T1555`, `T1070.004`) permite comparar muestras, priorizar detecciones y comunicar hallazgos con sub-técnicas (`T1555.003`) para reglas de detección.

6. **La threat intel enriquece el análisis.**  
   VirusTotal (estático), Any.Run (dinámico), AbuseIPDB (reputación IP), Recorded Future (feeds). Saber cuándo usar cada una y correlacionar resultados.

7. **El análisis es iterativo.**  
   Hash → comportamiento → configuración → MITRE → cadena → IoCs. Cada paso informa al siguiente.

8. **La auto-eliminación es evasión forense.**  
   `timeout /t 5` + `del` borra artefactos tras exfiltrar. Capturar memoria y artefactos volátiles antes, o usar EDR que registre en tiempo real.
