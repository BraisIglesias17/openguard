# OpenGuard

Antivirus y monitor de seguridad **libre y gratuito** para Linux y Windows, escrito en Python.
Funciona sin conexión: las bases de amenazas se descargan de fuentes públicas y todos los análisis
(ficheros, URLs y enlaces) se hacen en tu equipo, sin enviar nada a terceros.

## Funciones

| Función (equivalente comercial) | Qué hace OpenGuard |
|---|---|
| **Escáner antivirus** | Firmas por hash (VirusShare y listas propias), reglas YARA, heurística (doble extensión, RTLO, ejecutables disfrazados, macros de Office, PDF con JavaScript, scripts ofuscados, shells inversas, ransomware, mineros, webshells…), análisis dentro de ZIP/JAR/APK/DOCX y motor ClamAV opcional |
| **Escaneo rápido / completo / personalizado** | El rápido revisa los ejecutables en memoria, el arranque automático, las descargas, el escritorio y las carpetas temporales, solo con tipos de fichero de riesgo. El completo recorre todo el disco |
| **Protección en tiempo real** | Escanea cada fichero nuevo o modificado en las descargas, el escritorio y las carpetas temporales |
| **Escudo de comportamiento** | Procesos que suplantan procesos del sistema, se ejecutan desde temporales o sin fichero en disco (memfd), Office que lanza una shell, shells inversas, PowerShell codificado, borrado de copias de seguridad (ransomware), herramientas de ataque y criptominería (CPU sostenida + puertos de pools) |
| **Monitor de red / IDS** | Conexiones a IPs maliciosas (servidores C2 de botnets, redes de Spamhaus DROP, hosts comprometidos), puertos de backdoor, nuevos puertos a la escucha, escaneos de puertos, SYN flood y tráfico de subida anómalo por estadística (posible exfiltración) |
| **Detección de intrusiones** | Fuerza bruta (SSH/RDP), acceso correcto tras ataques, nuevas cuentas, alta en grupos de administradores, borrado de registros, servicios nuevos (Windows) y sesiones remotas |
| **Vigilancia del arranque automático** | Registro Run/RunOnce, Winlogon, IFEO, tareas programadas, servicios, crontab, systemd, autostart, `.bashrc`, `authorized_keys` y `ld.so.preload`. Las entradas nuevas se analizan con el escáner |
| **Integridad de ficheros (FIM)** | `/etc/passwd`, `shadow`, `sudoers`, `hosts`, `sshd_config`, PAM y el fichero `hosts` de Windows |
| **Protección web / anti-phishing** | Comprobador de URLs con listas de phishing y heurística: typosquatting, homógrafos (`аpple.com` escrito en cirílico), suplantación de marcas (bancos españoles, Correos, Hacienda…), IP en la URL, `@` engañosa, acortadores y descargas de ejecutables |
| **Comprobación de enlaces** | Extrae y analiza los enlaces de correos `.eml`, HTML, PDF, Word/Excel/PowerPoint y texto. Detecta enlaces cuyo texto visible no coincide con el destino real |
| **Escudo web del sistema** | Bloquea cientos de miles de dominios maliciosos para todas las aplicaciones mediante el fichero `hosts` (reversible) |
| **Vigilancia del portapapeles** | Avisa si copias un enlace peligroso |
| **Cuarentena** | Aísla los ficheros cifrándolos (no se pueden ejecutar). Se pueden restaurar o eliminar |
| **Cortafuegos** | Bloqueo de IPs con netsh (Windows), ufw o iptables (Linux) |

### Modos de respuesta

- `ask` (por defecto): una ventana te pregunta si poner el fichero en cuarentena, terminar el proceso, bloquear la IP o ignorar el aviso.
- `auto`: actúa solo ante amenazas de gravedad alta. Es conservador: nunca pone en cuarentena ficheros del sistema y nunca termina procesos críticos.
- `alert`: solo avisa y registra.

## Instalación

Requiere Python 3.10 o superior.

```bash
python -m venv .venv
# Linux:   source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m openguard update     # descarga las bases de amenazas (~20 MB, unos segundos)
python -m openguard            # abre la interfaz gráfica
```

Opcional: para tener un segundo motor de firmas, instala ClamAV con su demonio (`clamd`). OpenGuard lo usa automáticamente a través de `clamdscan`.

### Permisos

OpenGuard funciona como usuario normal, pero algunas funciones necesitan privilegios:

| Función | Linux | Windows |
|---|---|---|
| Fuerza bruta / intrusiones | root o grupo `adm` (`sudo usermod -aG adm $USER`) | Administrador (registro de Seguridad) |
| Bloquear IPs, escudo web | root | Administrador |
| Ver todas las conexiones y procesos | root | Administrador |

## Uso desde la línea de comandos

```bash
openguard scan --quick                 # escaneo rápido
openguard scan --full                  # escaneo completo
openguard scan ~/Descargas --quarantine
openguard url "http://paypa1-secure-login.xyz/verify"
openguard links correo_sospechoso.eml  # analiza todos los enlaces de un correo
openguard monitor                      # protección en tiempo real sin interfaz
openguard alerts                       # alertas pendientes
openguard alerts --act <ID>            # ejecuta la acción recomendada
openguard quarantine list | restore <ID> | delete <ID>
openguard netstat                      # conexiones con indicadores de amenaza
sudo openguard webshield enable        # bloquea dominios maliciosos en todo el sistema
sudo openguard block-ip 1.2.3.4
openguard config response_mode auto
openguard status
```

Para probar la detección, usa el fichero de prueba estándar EICAR (inofensivo, disponible en eicar.org).

### Ejecutarlo como servicio (Linux, systemd)

```ini
# /etc/systemd/system/openguard.service
[Unit]
Description=OpenGuard
After=network.target

[Service]
ExecStart=/opt/openguard/.venv/bin/python -m openguard monitor --mode alert
WorkingDirectory=/opt/openguard
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

En Windows, el ejecutable se puede generar con PyInstaller (`pyinstaller --noconsole --name OpenGuard -p . openguard/__main__.py --add-data "openguard/rules;openguard/rules"`) y añadirse al arranque.

## Fuentes de amenazas (sin clave de API)

| Fuente | Contenido |
|---|---|
| VirusShare | hashes MD5 de malware (las N listas más recientes, configurable) |
| OpenPhish (feed público) | URLs de phishing activas |
| Phishing.Database | dominios de phishing activos |
| The Block List Project | dominios de phishing (y de malware, opcional: `updates.enable_large_domain_lists`) |
| abuse.ch Feodo Tracker | servidores C2 de botnets |
| Emerging Threats | IPs comprometidas |
| Spamhaus DROP | redes secuestradas |
| CINS Army | IPs atacantes |

Desde octubre de 2026, las exportaciones de MalwareBazaar, URLhaus y ThreatFox (abuse.ch) requieren una Auth-Key gratuita (https://auth.abuse.ch/). Para añadirlas, pon sus URLs de exportación en `updates.extra_feeds` del fichero de configuración:

```json
"extra_feeds": [{"source": "urlhaus", "url": "https://…/TU-AUTH-KEY/…", "table": "urls", "kind": "malware"}]
```

También puedes añadir tus propias entradas en `feeds/custom_hashes.txt`, `custom_domains.txt`, `custom_urls.txt` y `custom_ips.txt`, y reglas YARA en la carpeta `rules/` (por ejemplo, las de Yara-Rules o signature-base).

**Ubicación de los datos:** `~/.local/share/openguard` en Linux y `%LOCALAPPDATA%\OpenGuard` en Windows. Se puede cambiar con la variable `OPENGUARD_HOME`.

## Limitaciones (honestamente)

OpenGuard funciona en espacio de usuario, sin driver de kernel. Eso tiene varias consecuencias:

- Detecta y responde en segundos, pero **no bloquea la ejecución antes de que ocurra**, como hacen los antivirus comerciales con minifiltros o eBPF.
- Un rootkit de kernel podría ocultarse de él.
- La detección por firmas depende de listas públicas, que son más pequeñas que las bases de las empresas comerciales. La heurística y YARA compensan parte de esa diferencia.
- Combínalo con buenas prácticas: actualizaciones del sistema, copias de seguridad y Microsoft Defender activo en Windows (son compatibles).

## Desarrollo

```bash
pip install pytest
python -m pytest tests
```

Estructura: `scanner/` (motor de escaneo), `monitors/` (tiempo real, procesos, red, intrusiones, persistencia e integridad), `url_checker.py` y `links.py` (anti-phishing), `intel.py` y `updater.py` (bases de amenazas), `response.py`, `quarantine.py` y `firewall.py` (respuesta), `gui/` (interfaz) y `cli.py`.
