# Limits / Límites

## English

- **Sandbox tests only.** The test suite runs offline against mocked command output and fixture text written from the documented output formats. It has **not** been verified on real adapters, drivers or distributions, and fixtures may differ from what your system prints.
- `iw dev <if> scan` usually needs root or `CAP_NET_ADMIN`; `nmcli` does not. The tool tries `iw` first and falls back to `nmcli`, then `iwlist`. `nmcli` and `iwlist` expose less detail: PMF and WPS are unknown (shown as unknown, never as "off"), and signal from `nmcli` is a converted estimate.
- Drivers and NetworkManager may cache or rate-limit scans, so results can be stale or incomplete.
- Channel analysis treats each AP as a 20 or 40 MHz span around its primary channel and ignores secondary-channel direction and 5/6 GHz bonded-channel centers. Advice assumes a 20 MHz footprint and, in 5 GHz, avoids DFS channels. Real interference also depends on non-Wi-Fi sources, traffic load and regulatory domain, none of which are read.
- 6 GHz and Wi-Fi 7 support is best effort.
- Signal values vary by adapter, antenna and driver; interpretation labels are rules of thumb.
- Router admin settings (admin password, firmware, remote administration, UPnP, passphrase strength, and so on) cannot be read from outside; use the manual checklist.
- PMF and WPS information comes only from beacon data. A router may behave differently from what its beacon advertises.
- Hidden SSIDs are recognized only when the data source reports an empty or null SSID.
- Results are advisory. This is not a penetration test and gives no guarantee that a network is secure.
- Packaging (`install.sh`, `pipx`, `pip --user`) has not been exercised in this sandbox.

## Español

- **Solo pruebas de sandbox.** Las pruebas se ejecutan sin conexión con salidas de comandos simuladas y textos de ejemplo escritos según los formatos documentados. **No** se han verificado en adaptadores, controladores ni distribuciones reales, y la salida de tu sistema puede diferir.
- `iw dev <if> scan` suele requerir root o `CAP_NET_ADMIN`; `nmcli` no. La herramienta prueba primero `iw`, luego `nmcli` y después `iwlist`. `nmcli` e `iwlist` dan menos detalle: PMF y WPS quedan como desconocidos (nunca como "desactivado") y la señal de `nmcli` es una estimación convertida.
- Los controladores y NetworkManager pueden almacenar en caché o limitar los escaneos, así que los resultados pueden estar desactualizados o incompletos.
- El análisis de canales trata cada AP como un tramo de 20 o 40 MHz alrededor de su canal primario e ignora la dirección del canal secundario y el centro de los canales agrupados de 5/6 GHz. El consejo supone una huella de 20 MHz y en 5 GHz evita canales DFS. La interferencia real también depende de fuentes no Wi-Fi, carga de tráfico y dominio regulatorio, que no se leen.
- El soporte de 6 GHz y Wi-Fi 7 es de mejor esfuerzo.
- Los valores de señal varían según adaptador, antena y controlador; las etiquetas son reglas orientativas.
- Los ajustes de administración del router (contraseña de admin, firmware, administración remota, UPnP, fortaleza de la clave, etc.) no se pueden leer desde fuera; usa la lista manual.
- La información de PMF y WPS procede solo de los beacons. Un router puede comportarse distinto de lo que anuncia.
- Los SSID ocultos solo se reconocen cuando la fuente de datos informa un SSID vacío o nulo.
- Los resultados son orientativos. No es un pentest ni garantiza que una red sea segura.
- El empaquetado (`install.sh`, `pipx`, `pip --user`) no se ha ejercitado en este sandbox.
