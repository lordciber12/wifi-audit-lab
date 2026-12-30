# Scope and ethics / Ámbito y ética

## English

WiFi Audit Lab is a defensive configuration auditor. It exists to help people check and improve networks they own or are explicitly allowed to assess.

**Authorization gate.** A network is audited in detail only if it is in the scope file (`~/.config/wifi-audit-lab/scope.json`, or `$WIFI_AUDIT_LAB_HOME/scope.json`). Entries are created with `scope add --ssid NAME [--bssid AA:BB:CC:DD:EE:FF] --attest`. `--attest` is mandatory and stores the statement "I own this network or have explicit permission" with a UTC timestamp. The file is created with owner-only permissions.

**Matching.** An entry with a BSSID matches only that BSSID (so a look-alike SSID on another device is not covered). An entry without a BSSID matches by exact SSID. Hidden networks can be added by BSSID.

**Neighbors.** Everything else in range is a neighbor. Neighbors are used only in aggregate (counts and channel congestion), are shown as `Neighbor #N`, never appear by name or BSSID in reports, and never receive findings or scores. `scan --unmask-neighbors` only prints the names your OS already shows; it is off by default.

**No scope, no audit.** `audit`, and `report` without `--lab`, refuse to run and exit with code 3. `lab` uses fictional bundled data and never touches your scope.

**Read-only and passive.** The tool uses only read-only OS interfaces (`nmcli`, `iw dev <if> scan`/`link`, `iwlist`, `/proc/net/wireless`, `ip route`, `resolv.conf`). A scan makes your adapter do an ordinary client scan, like the Wi-Fi menu of your desktop. Commands go through an allowlist in code; anything else is refused. The tool never reads or stores Wi-Fi passwords and never requests secrets from NetworkManager.

**Optional ping.** `--ping-gateway` is opt-in, sends 3 ICMP echo requests using the system `ping`, and is refused unless the target is the detected default gateway or an RFC1918 address.

**Out of scope, permanently.** Credential capture or sniffing, handshake capture, password cracking or decryption, deauthentication or any packet injection, monitor mode, exploitation, WPS attacks, rogue access points or evil twins, MAC or identity spoofing or hiding, traffic interception, and any test against networks you do not control. There are no flags or stubs for these.

You are responsible for complying with the laws and agreements that apply to the networks you assess.

## Español

WiFi Audit Lab es un auditor defensivo de configuración. Sirve para revisar y mejorar redes propias o para las que tengas permiso explícito.

**Puerta de autorización.** Una red solo se audita en detalle si está en el archivo de ámbito (`~/.config/wifi-audit-lab/scope.json`, o `$WIFI_AUDIT_LAB_HOME/scope.json`). Las entradas se crean con `scope add --ssid NOMBRE [--bssid AA:BB:CC:DD:EE:FF] --attest`. `--attest` es obligatorio y guarda la declaración "I own this network or have explicit permission" con marca de tiempo UTC. El archivo se crea con permisos solo para el propietario.

**Coincidencia.** Una entrada con BSSID solo coincide con ese BSSID (un SSID parecido en otro equipo no queda cubierto). Una entrada sin BSSID coincide por SSID exacto. Las redes ocultas se añaden por BSSID.

**Vecinos.** Todo lo demás en alcance es un vecino. Solo se usa de forma agregada (recuentos y congestión de canales), se muestra como `Vecino #N`, nunca aparece con nombre ni BSSID en los informes y nunca recibe hallazgos ni puntuación. `scan --unmask-neighbors` solo imprime los nombres que tu sistema ya muestra; está desactivado por defecto.

**Sin ámbito, sin auditoría.** `audit`, y `report` sin `--lab`, se niegan a ejecutarse y salen con código 3. `lab` usa datos ficticios incluidos y no toca tu ámbito.

**Solo lectura y pasivo.** La herramienta usa solo interfaces de lectura del sistema (`nmcli`, `iw dev <if> scan`/`link`, `iwlist`, `/proc/net/wireless`, `ip route`, `resolv.conf`). Un escaneo hace que tu adaptador realice un escaneo de cliente normal, como el menú Wi-Fi del escritorio. Los comandos pasan por una lista de permitidos en el código; todo lo demás se rechaza. Nunca lee ni guarda contraseñas Wi-Fi ni pide secretos a NetworkManager.

**Ping opcional.** `--ping-gateway` es opt-in, envía 3 solicitudes ICMP con el `ping` del sistema y se rechaza salvo que el destino sea la puerta de enlace detectada o una dirección RFC1918.

**Fuera de alcance, para siempre.** Captura o espionaje de credenciales, captura de handshakes, descifrado o ruptura de contraseñas, desautenticación o cualquier inyección de paquetes, modo monitor, explotación, ataques a WPS, puntos de acceso falsos o evil twin, suplantación u ocultación de MAC o identidad, interceptación de tráfico y cualquier prueba contra redes que no controlas. No existen opciones ni código de relleno para ello.

Eres responsable de cumplir las leyes y acuerdos aplicables a las redes que evalúes.
