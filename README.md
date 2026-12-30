# wifi-audit-lab

Defensive, non-disruptive Wi-Fi audit tool for Linux, for **your own networks or networks you have explicit permission to assess**. Spanish / English, Python standard library only, no telemetry.

> Status: Part A (core command line tool). The dashboard UI and logo arrive in the next part. Tests so far are sandbox tests with mocked system output; see [docs/LIMITS.md](docs/LIMITS.md).

## English

### What it does

- Reads what the OS already knows through read-only, passive interfaces: `nmcli`, `iw dev <if> scan` / `link`, `iwlist` (fallback), `/proc/net/wireless`, `ip route`, `resolv.conf`.
- Parses SSID, BSSID, frequency, channel, band (2.4/5/6 GHz), signal, width, security (open/WEP/WPA/WPA2/WPA3/transition, ciphers, key management, PMF) and whether WPS is advertised in the beacon.
- Analyzes channel occupancy and 2.4 GHz overlap, gives a congestion score and a best-channel recommendation.
- Rule engine with ES/EN explanation and remediation, plus a 0-100 score per network you put in scope.
- Checks your own connection: link quality, default gateway, DNS servers in use; optional `--ping-gateway`.
- Interactive router checklist for settings that cannot be read from outside.
- Lab mode on bundled fictional sample data, no hardware needed.
- JSON and Markdown reports (BSSIDs redacted by default).

### Authorization gate

Detailed audits only run for networks listed in your scope file, created with an explicit statement:

```
wifi-audit-lab scope add --ssid "MyNetwork" --attest
```

`--attest` records "I own this network or have explicit permission" with a timestamp in `~/.config/wifi-audit-lab/scope.json` (override the directory with `WIFI_AUDIT_LAB_HOME`). Other visible networks are *neighbors*: used only in aggregate for channel congestion, with names masked (`Neighbor #3`) and no per-network verdicts. Without scope, `audit` explains how to add one and exits with code 3; `scan` still lists what the OS shows, with masked neighbor names. Details: [docs/SCOPE_AND_ETHICS.md](docs/SCOPE_AND_ETHICS.md).

### Download

- ZIP: https://github.com/lordciber12/wifi-audit-lab/archive/refs/heads/main.zip
- Clone and install (user level, no sudo):
  ```
  git clone https://github.com/lordciber12/wifi-audit-lab.git
  cd wifi-audit-lab && ./install.sh
  ```
- pipx: `pipx install git+https://github.com/lordciber12/wifi-audit-lab`

No packaged releases, AppImage or .deb exist yet. Requires Python 3.9+ and, for live data, `nmcli` and/or `iw`.

### Usage

```
wifi-audit-lab lab                      # try it on sample data, no hardware
wifi-audit-lab scope add --ssid NAME --attest
wifi-audit-lab scan                     # visible networks (neighbors masked)
wifi-audit-lab audit [--json]           # in-scope networks only
wifi-audit-lab channels                 # occupancy and advice
wifi-audit-lab link [--ping-gateway]    # own connection
wifi-audit-lab checklist                # router checklist, saved locally
wifi-audit-lab report --format md --output report.md
wifi-audit-lab gui [--port N] [--no-browser] [--lab]   # local dashboard on 127.0.0.1
wifi-audit-lab scope list | remove --ssid NAME
wifi-audit-lab version
```

Global options: `--lang es|en` (default from `$LANG`), `--no-color`. Exit codes: 0 ok, 1 error or no Wi-Fi data, 2 usage, 3 no scope, 4 nothing in scope visible, 5 refused by a safety rule.

From a checkout without installing: `PYTHONPATH=src python3 -m wifi_audit_lab lab`. Tests: `make test`.

### What it does NOT do

- No credential capture or sniffing, no handshake capture, no password cracking or decryption.
- No deauthentication or any packet injection; no monitor mode; no raw sockets or packet crafting.
- No exploitation, no WPS attacks, no rogue access point or evil twin.
- No MAC or identity spoofing or hiding; no traffic interception.
- It never reads or stores Wi-Fi passwords and never asks NetworkManager for secrets.
- No tests against networks you do not control; no telemetry; no network calls (except the opt-in ping to your own gateway or a private address).

### Limits

Results are advisory, not a pentest. Real adapters, drivers and distributions are not verified yet. See [docs/LIMITS.md](docs/LIMITS.md). Other docs: [router checklist](docs/ROUTER_CHECKLIST.md), [prior art](docs/PRIOR_ART.md), [SECURITY](SECURITY.md), [CONTRIBUTING](CONTRIBUTING.md), [CHANGELOG](CHANGELOG.md).

## Español

Herramienta defensiva y no disruptiva de auditoría Wi-Fi para Linux, para **tus propias redes o redes con permiso explícito**. Español / inglés, solo biblioteca estándar de Python, sin telemetría.

> Estado: Parte A (núcleo en línea de comandos). El panel de control y el logo llegan en la siguiente parte. Las pruebas actuales son de sandbox con salidas simuladas; ver [docs/LIMITS.md](docs/LIMITS.md).

### Qué hace

- Lee lo que el sistema ya conoce mediante interfaces pasivas de solo lectura: `nmcli`, `iw dev <if> scan` / `link`, `iwlist` (alternativa), `/proc/net/wireless`, `ip route`, `resolv.conf`.
- Interpreta SSID, BSSID, frecuencia, canal, banda (2,4/5/6 GHz), señal, ancho, seguridad (abierta/WEP/WPA/WPA2/WPA3/transición, cifrados, gestión de claves, PMF) y si el beacon anuncia WPS.
- Analiza la ocupación de canales y el solape en 2,4 GHz, con puntuación de congestión y recomendación del mejor canal.
- Motor de reglas con explicación y remediación en ES/EN, y puntuación 0-100 por cada red que incluyas en el ámbito.
- Revisa tu propia conexión: calidad del enlace, puerta de enlace, DNS en uso; `--ping-gateway` opcional.
- Lista de revisión interactiva del router para lo que no se puede leer desde fuera.
- Modo laboratorio con datos de ejemplo ficticios, sin hardware.
- Informes JSON y Markdown (BSSID ocultos por defecto).

### Puerta de autorización

Las auditorías detalladas solo se ejecutan para redes de tu archivo de ámbito, creado con una declaración explícita:

```
wifi-audit-lab scope add --ssid "MiRed" --attest
```

`--attest` registra "I own this network or have explicit permission" con fecha y hora en `~/.config/wifi-audit-lab/scope.json` (cambia el directorio con `WIFI_AUDIT_LAB_HOME`). Las demás redes visibles son *vecinos*: solo se usan de forma agregada para la congestión de canales, con nombres ocultos (`Vecino #3`) y sin veredictos por red. Sin ámbito, `audit` explica cómo añadirlo y sale con código 3; `scan` sigue listando lo que muestra el sistema con los vecinos enmascarados. Detalles: [docs/SCOPE_AND_ETHICS.md](docs/SCOPE_AND_ETHICS.md).

### Descargar

- ZIP: https://github.com/lordciber12/wifi-audit-lab/archive/refs/heads/main.zip
- Clonar e instalar (a nivel de usuario, sin sudo):
  ```
  git clone https://github.com/lordciber12/wifi-audit-lab.git
  cd wifi-audit-lab && ./install.sh
  ```
- pipx: `pipx install git+https://github.com/lordciber12/wifi-audit-lab`

Todavía no existen versiones empaquetadas, AppImage ni .deb. Requiere Python 3.9+ y, para datos reales, `nmcli` y/o `iw`.

### Uso

```
wifi-audit-lab lab                      # probar con datos de ejemplo, sin hardware
wifi-audit-lab scope add --ssid NOMBRE --attest
wifi-audit-lab scan                     # redes visibles (vecinos enmascarados)
wifi-audit-lab audit [--json]           # solo redes en el ámbito
wifi-audit-lab channels                 # ocupación y consejo
wifi-audit-lab link [--ping-gateway]    # conexión propia
wifi-audit-lab checklist                # lista del router, guardada en local
wifi-audit-lab report --format md --output informe.md
wifi-audit-lab gui [--port N] [--no-browser] [--lab]   # panel local en 127.0.0.1
wifi-audit-lab scope list | remove --ssid NOMBRE
wifi-audit-lab version
```

Opciones globales: `--lang es|en` (por defecto según `$LANG`), `--no-color`. Códigos de salida: 0 correcto, 1 error o sin datos Wi-Fi, 2 uso, 3 sin ámbito, 4 ninguna red del ámbito visible, 5 rechazado por una regla de seguridad.

Desde un clon sin instalar: `PYTHONPATH=src python3 -m wifi_audit_lab lab`. Pruebas: `make test`.

### Qué NO hace

- No captura ni espía credenciales, no captura handshakes, no descifra ni rompe contraseñas.
- No desautentica ni inyecta paquetes de ningún tipo; sin modo monitor; sin sockets raw ni fabricación de paquetes.
- No explota vulnerabilidades, no ataca WPS, no crea puntos de acceso falsos ni evil twin.
- No suplanta ni oculta MAC o identidad; no intercepta tráfico.
- Nunca lee ni guarda contraseñas Wi-Fi ni pide secretos a NetworkManager.
- No hace pruebas contra redes que no controlas; sin telemetría; sin llamadas de red (salvo el ping opcional a tu puerta de enlace o a una dirección privada).

### Límites

Los resultados son orientativos, no un pentest. Aún no se han verificado adaptadores, controladores ni distribuciones reales. Ver [docs/LIMITS.md](docs/LIMITS.md). Más documentos: [lista del router](docs/ROUTER_CHECKLIST.md), [estado del arte](docs/PRIOR_ART.md), [SECURITY](SECURITY.md), [CONTRIBUTING](CONTRIBUTING.md), [CHANGELOG](CHANGELOG.md).

## License / Licencia

MIT, see [LICENSE](LICENSE).
