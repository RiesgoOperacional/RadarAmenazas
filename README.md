# Radar de Amenazas — Threat Intelligence por stack

Monitorea 76 fuentes de inteligencia de amenazas (CERT gubernamentales, PSIRT de fabricantes, NVD, CISA KEV, bases de exploits y prensa especializada), cruza cada aviso con las tecnologías de tu stack y lo muestra en un mapa 3D en vivo, igual que el panel de referencia.

## Instalación en un servidor

El repositorio es privado: el servidor necesita acceso con un token personal de GitHub o una deploy key de solo lectura.

### Linux (Ubuntu, Debian, Red Hat, Rocky) — un comando
```bash
git clone https://github.com/RiesgoOperacional/RadarAmenazas.git && cd RadarAmenazas && sudo ./install.sh
```
Opciones útiles:
```bash
sudo ./install.sh --port 8787 --interval 60          # puerto y minutos entre sincronizaciones
sudo ./install.sh --proxy http://proxy:8080          # si la salida a Internet pasa por un proxy
sudo ./install.sh --nvd-key TU_CLAVE                  # opcional, acelera NVD
sudo ./install.sh --local                             # solo 127.0.0.1 (para poner nginx con login delante)
```
El instalador: verifica o instala Python 3.9+, crea el usuario de servicio `radar` sin privilegios, copia la app a `/opt/radar`, guarda proxy y clave en `/etc/radar.env` (permisos 600) y deja el servicio `radar` activo y habilitado al inicio.

**Actualizar:** `cd RadarAmenazas && git pull && sudo ./install.sh`. Se conservan `config/` y `data/`; las versiones nuevas de la configuración quedan como `*.json.nuevo` para comparar.
**Desinstalar:** `sudo ./uninstall.sh` (conserva datos) o `sudo ./uninstall.sh --purge`.
**Logs:** `journalctl -u radar -f`

### Windows Server
En PowerShell como Administrador:
```powershell
git clone https://github.com/RiesgoOperacional/RadarAmenazas.git; cd RadarAmenazas
powershell -ExecutionPolicy Bypass -File .\install.ps1 -RedPermitida 10.0.0.0/8
```
Instala Python con winget si falta, copia la app a `C:\radar`, registra la tarea programada `RadarAmenazas` (inicia con el sistema y se reinicia si falla) y abre el puerto solo para la red indicada. Acepta `-Puerto`, `-Intervalo`, `-Proxy`, `-NvdKey` y `-Local`. Log en `C:\radar\data\radar.log`.

### Seguridad
La app no tiene login: limita el puerto a la red interna o publícala detrás de un nginx con autenticación y HTTPS. Respalda `config/` y `data/radar.db`.

## Ejecución manual (desarrollo)
Requiere Python 3.9+ y nada más.
```bash
python3 server.py                     # http://localhost:8787
python3 server.py --host 0.0.0.0 --interval 30
NVD_API_KEY=tu_clave python3 server.py
```
La primera sincronización tarda 2–3 minutos (NVD sin clave permite 5 consultas cada 30 s).

## Cómo funciona
1. **Colector** (`collector.py`): descarga en paralelo RSS 2.0, RDF, Atom, JSON Feed, el catálogo KEV de CISA, la API 2.0 de NVD (una consulta por tecnología del stack) y la API de avisos de Broadcom/VMware.
2. **Cruce con el stack**: cada tecnología tiene palabras clave (`config/stack.json`). Una entrada genérica de un fabricante (p. ej. "Fortinet") cede ante una más específica ("FortiGate").
3. **Severidad** (`config/criteria.json`), se toma la más alta de:
   CISA KEV (explotada activamente) → crítico · severidad declarada por el fabricante · CVSS (≥9 crítico, ≥7 alto, ≥4 medio) · palabras clave (zero-day, RCE, etc.) · valor por defecto según tipo de fuente.
4. **Fuera de Stack**: avisos de severidad alta o crítica que no coinciden con tu stack.
5. **Archivo**: las alertas archivadas salen del mapa y se pueden restaurar.
6. Todo queda en `data/radar.db` (SQLite).

## Fuentes de la propia organización
Configura el nombre, el dominio y el logo en **Criterios** (por defecto: Oriencoop, oriencoop.cl). Seis fuentes vigilan a la organización y alimentan el nodo "Oriencoop (marca y dominio)":
- **Sitio web**: alerta si www.oriencoop.cl no responde, responde lento o su certificado TLS vence en 30 días o menos.
- **crt.sh, dominio**: certificados nuevos emitidos para *.oriencoop.cl (detecta emisiones no solicitadas).
- **crt.sh, marca**: dominios ajenos que contienen "oriencoop" (posible phishing o suplantación), severidad alta.
- **Google News**: menciones de Oriencoop, y menciones junto a fraude, phishing, ciberataque o filtración.
- **Feed del sitio**: noticias publicadas en el sitio, si tiene feed.
En las URLs de fuentes puedes usar `{domain}` y `{org}`, que se reemplazan por los valores de Criterios.

## Interfaz
- **Live-Map 3D**: vista aérea o globo 3D; arrastra para rotar, rueda para zoom, clic en un nodo para ver sus alertas.
- **Tarjetas**: una tarjeta por tecnología con sus alertas.
- **Criterios / Mi Stack / Fuentes Mon**: se editan desde la interfaz y se guardan en `config/`.
- **Telemetría**: qué fuentes responden, cuáles fallan y cuántas entradas aporta cada una.

## Fuentes
`config/sources.json` contiene las 76 fuentes. Las marcadas con `"verified": true` se comprobaron al construir la app; el resto son URLs públicas conocidas. Tras la primera sincronización, la pestaña **Fuentes Mon** muestra en rojo las que no respondan, para corregir o desactivar su URL.

Notas:
- **Check Point** no publica actualmente un RSS de avisos; se cubre con Check Point Research/Blog, NVD y KEV.
- **Ubiquiti** no tiene un feed oficial estable; se cubre con NVD, KEV y la comunidad UI (verificar URL).
- **CSIRT Chile (ANCI)** no publica RSS; puede agregarse si lo habilitan.
- La API de Broadcom no está documentada oficialmente y puede bloquear peticiones automáticas.
