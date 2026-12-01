# Requisitos del servidor y compatibilidad con el hosting

[English](../HOSTING.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Qué necesita un servidor para ejecutar PHP protegido con Envelock, de qué depende el loader y qué
puede impedir que funcione en cada tipo de hosting. Escrito para quien decide dónde se ejecutará una
aplicación protegida: el proveedor del software, el cliente o el proveedor de hosting.

Cómo se ha establecido (2026-11-11): las dependencias nativas se han leído de los propios binarios
distribuidos (`dumpbin /dependents` en las DLL de Windows, `readelf -d -V` en los ficheros `.so` de
Linux); el comportamiento ante la configuración de PHP procede del código fuente del loader y se ha
medido con las DLL de Windows distribuidas sobre las compilaciones oficiales de PHP 8.2–8.5; los datos
sobre sistemas operativos y productos de hosting enlazan a su propia documentación. Todo lo que no se
ha ejecutado aquí está marcado como tal.

## Respuesta rápida

| Dónde | ¿Funciona? | Qué hace falta |
|---|---|---|
| VPS, servidor dedicado o en la nube (acceso root) | **Sí** | Instalar el loader para tu PHP y poner dos líneas en `php.ini` (§4.1). Linux: los loaders precompilados funcionan en cualquier sistema x86-64 con glibc 2.28 o posterior (§2.2); en los demás casos, compila el loader en el servidor. |
| Docker / Kubernetes | **Sí** | La imagen del proyecto, `ghcr.io/miguelenred/envelock:<version>-php8.x`, con el fichero de identidad montado como secreto ([DOCKER.md](DOCKER.md)); o tu propia imagen con el loader, su `.ini` y el fichero de identidad como fichero regular (§4.2). Las imágenes oficiales de `php` (Debian) admiten el loader precompilado (en PHP 8.6 solo las etiquetas `-nts`); Alpine no. |
| Servidor Windows (IIS, Apache) | **Sí** | La DLL no necesita nada aparte de lo que ya incluye el PHP oficial para Windows (§2.1, §4.5). |
| Hosting compartido (cPanel, Plesk, DirectAdmin…) | **Solo si lo instala el proveedor** | Un cliente no puede cargar una extensión de PHP; tiene que hacerlo el proveedor (§4.3, §6). |
| Hosting gestionado de WordPress, la mayoría de PaaS | **Normalmente no** | No permiten a los clientes añadir extensiones de PHP compiladas (§4.4). |

La forma más rápida de saberlo para un servidor concreto: ejecutar la comprobación previa (§1).

## 1. Comprobación previa

`scripts/envelock-preflight.php` lee la configuración de PHP del servidor y dice, línea a línea, qué
impediría funcionar a Envelock (`FAIL`), qué necesita un cambio (`WARN`) y qué importa solo para
algunas opciones del paquete (`INFO`). No cambia nada.

1. Súbelo al servidor, dentro del sitio.
2. Ábrelo en el navegador (informa del PHP que sirve la web: PHP-FPM, LiteSpeed, Apache…) y/o
   ejecuta `php envelock-preflight.php` por SSH (el PHP de línea de comandos suele leer otro `php.ini`).
3. **Bórralo** después: muestra detalles de la configuración del servidor. Como salvaguarda, por la
   web solo responde durante la hora siguiente a su subida (vuelve a subirlo para ejecutarlo de nuevo)
   y muestra nombres de fichero, no rutas completas (la línea de comandos muestra las rutas).

Antes de instalar el loader te dice qué fichero de loader usar y si el sistema tiene lo que ese
loader necesita; después de instalarlo confirma que el fichero de identidad se ha aceptado y que
OPcache está configurado de una forma que el loader acepta. Probado en Windows: desde la línea de
comandos con las diez DLL de PHP 8.2–8.6 (NTS y TS, con y sin el loader; tests de
`tests/test_native.py`, que el workflow de release de la 1.2.0 también ejecutó con cada loader de
Linux y de macOS), y como página web a través de `php-cgi` en 8.4 y 8.5. En Linux, ejecutado en
Ubuntu 24.04 con su propio PHP 8.3 (la comprobación de glibc); la rama de musl no se ha ejecutado.

## 2. De qué depende el loader

El loader es un fichero por versión de PHP: `php_envelock.dll` en Windows, `envelock.so` en Linux y
macOS. No necesita **ninguna otra extensión de PHP** (ni siquiera la extensión `openssl` del propio PHP) ni
acceso a Internet.

### Dependencias por sistema operativo

Qué necesita cada parte en cada sistema, y si viene ya incluido o hay que instalarlo. El "loader" es
lo que va en el servidor; el "encoder" y el "asistente" son solo para la máquina que crea los
paquetes.

| Sistema | Loader (servidor) | Encoder (línea de comandos) | Asistente (ventana) |
|---|---|---|---|
| **Windows 10/11, Server 2016+, x64** | DLL precompilada. Solo necesita lo que ya trae el PHP oficial: su `libcrypto-3-x64.dll` (`libcrypto-4-x64.dll` con PHP 8.6) y el runtime de Visual C++. **Nada que instalar.** | Python portable incluido (distribución completa). **Nada que instalar.** | `.exe` precompilado y autocontenido (Python, Tk y el runtime de Visual C++ dentro). **Nada que instalar.** |
| **Linux x86-64, glibc 2.28+** (Ubuntu 20.04+, Debian 11+, RHEL/Alma/Rocky/CloudLinux 8+, Amazon Linux 2023) | `.so` portable precompilado: solo necesita glibc (parte del sistema); OpenSSL va dentro. **Nada que instalar.** | Python portable incluido (glibc 2.28+). **Nada que instalar.** | Ejecutable precompilado: necesita glibc 2.28+, `libxcb.so.1` (en cualquier escritorio X11/XWayland) y un escritorio gráfico; todo lo demás va dentro. |
| **Linux ARM64, glibc 2.28+** | Sin loader precompilado: compílalo en el servidor (más abajo). Compilado y probado en la CI (`linux-arm64`, PHP 8.3 y 8.4, toda la batería nativa); no probado en un servidor ARM real. | Python portable incluido. | Ejecútalo desde el código fuente con el Python portable (Tkinter incluido). |
| **Alpine y otros Linux con musl** | Sin loader precompilado: compílalo en el servidor (más abajo). No probado. | Instala Python 3.10+ y los requisitos fijados. | Ejecútalo desde el código fuente (necesita el Tkinter de Python). |
| **macOS en Apple silicon** | `.so` precompilado para un PHP NTS 8.2–8.6, macOS 13+: OpenSSL va dentro. **Nada que instalar.** No notarizado: a una copia descargada con un navegador hay que quitarle la marca de cuarentena (§2.3). Compilado y probado solo por la CI, no en un Mac real. | Python portable incluido (macOS 11+). | `Envelock Assistant.app` precompilada (macOS 13+), no notarizada: ábrela la primera vez con clic derecho → Abrir (§2.5). O ejecútalo desde el código fuente con el Python portable (Tkinter incluido). |
| **macOS en Intel** | Sin loader precompilado: compílalo en ese Mac (más abajo). No probado. | No soportado de serie: cryptography 50.0.2 no publica ninguna compilación para Mac Intel (compilarlo requiere Rust). | Como el encoder. |
| **FreeBSD** | No soportado; puede que el código fuente compile (ficheros de desarrollo de PHP, OpenSSL 3), no probado. | Instala Python 3.10+ y los requisitos. | — |

**Instalar lo que falta:**

- **Windows.** Solo si el propio PHP no arranca: el Visual C++ Redistributable 2015–2022 x64,
  <https://aka.ms/vs/17/release/vc_redist.x64.exe>. PHP: <https://windows.php.net/download/>. Python
  (distribución solo de código fuente): <https://www.python.org/downloads/windows/>, y después
  `py -m pip install --require-hashes -r requirements.lock`.
- **Debian / Ubuntu.** Encoder sin el Python portable:
  `sudo apt install python3 python3-venv` y los requisitos fijados (MANUAL §4); asistente desde el
  código fuente: `sudo apt install python3-tk`. Para compilar el loader:
  `sudo apt install php8.4-dev libssl-dev pkg-config autoconf make gcc` (adapta la versión de PHP).
- **RHEL / AlmaLinux / Rocky / CloudLinux / Fedora / Amazon Linux 2023.** Encoder:
  `sudo dnf install python3.12` (y `python3.12-tkinter` para el asistente desde el código fuente).
  Para compilar el loader: `sudo dnf install php-devel openssl-devel pkgconf-pkg-config autoconf make gcc`;
  en la familia 8, OpenSSL 3 viene de EPEL (`openssl3-devel`, tras `sudo dnf install epel-release`).
- **Alpine.** Encoder: `apk add python3 py3-pip` y los requisitos. Para compilar el loader:
  `apk add php84-dev openssl-dev pkgconf autoconf make gcc musl-dev` (adapta la versión de PHP).
- **macOS.** El loader precompilado solo necesita un PHP NTS de su versión (el `php` de Homebrew, por
  ejemplo: `brew install php`). Para compilar tú el loader: Xcode Command Line Tools
  (`xcode-select --install`) y Homebrew (<https://brew.sh>), y después
  `brew install php openssl@3 autoconf pkgconf` (`docs/PLATAFORMAS.md`, macOS). Python, si no usas el
  portable: <https://www.python.org/downloads/macos/> (incluye Tkinter).
- **Cualquier sistema, para compilar el loader:** `bash scripts/build-unix.sh` (`docs/BUILDING.md` §2),
  o `pie install miguelenred/envelock`, que lo compila cuando no encaja ninguno precompilado (§4.1).

A continuación, los detalles por plataforma.

### 2.1 Windows x64

Medido en la tabla de importaciones de cada una de las diez DLL de la 1.2.0 (`prebuilt/loader/windows-x64/`):

| Biblioteca | Qué es | De dónde viene |
|---|---|---|
| `php8.dll` / `php8ts.dll` | El propio PHP | La instalación de PHP. |
| `libcrypto-3-x64.dll` (PHP 8.2–8.5), `libcrypto-4-x64.dll` (PHP 8.6) | OpenSSL (cifrado) | **Incluida en la carpeta de toda compilación oficial de PHP para Windows** (medido: 8.2.35, 8.3.36 y 8.4.27 llevan OpenSSL 3.0.22, 8.5.12 lleva 3.5.9; 8.6.0 lleva OpenSSL 4 como `libcrypto-4-x64.dll`, que importan las DLL de 8.6, compiladas contra la 4.0.3). Sirve cualquier OpenSSL 3.x para 8.2–8.5 y cualquier 4.x para 8.6. |
| `VCRUNTIME140.dll`, `api-ms-win-crt-*.dll` | Runtime de Microsoft Visual C++ | El mismo runtime que necesita el propio PHP. La parte `api-ms-win-crt-*` (Universal CRT) forma parte de Windows 10/11 y Windows Server 2016+. |
| `KERNEL32.dll`, `ADVAPI32.dll` | Windows | Siempre presentes. |

**Nada que instalar aparte de lo que ya necesita PHP.** Si `php.exe` arranca, todo lo que necesita la
DLL está ahí, con una excepción: Apache cargando PHP como módulo (`php8apache2_4.dll`) busca
`libcrypto-3-x64.dll` (`libcrypto-4-x64.dll` con PHP 8.6) en la ruta de búsqueda de DLL, no en la
carpeta de PHP. Si la extensión `openssl` del propio PHP funciona en ese Apache, Envelock también
funcionará; si Apache dice que el módulo "could not be found", añade la carpeta de PHP al `PATH` del
sistema (o `LoadFile "C:/php/libcrypto-3-x64.dll"`, `libcrypto-4-x64.dll` con PHP 8.6, antes de
`LoadModule php_module` en `httpd.conf`) y reinicia Apache.

Si PHP no arranca porque falta el runtime de Visual C++, instala la versión soportada más reciente del
**Visual C++ Redistributable for Visual Studio 2015–2022, x64**:
<https://aka.ms/vs/17/release/vc_redist.x64.exe> (lista de Microsoft:
<https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist>). El propio PHP para Windows:
<https://windows.php.net/download/>.

`libssl-3-x64.dll` **no** es necesaria: la función de hora de confianza, la única que habla TLS, no
está implementada en Windows (§3.6).

### 2.2 Linux x86-64

Los loaders precompilados (`prebuilt/loader/linux-x86_64/`) son **portables**: compilados en
AlmaLinux 8 (glibc 2.28) con OpenSSL 3 enlazado dentro, así que no necesitan nada más que la
biblioteca de C (medido con `readelf -d -V`):

| Biblioteca | Versión necesaria | Notas |
|---|---|---|
| `libc.so.6`, `libdl.so.2`, `libpthread.so.0` (glibc) | **2.28 o posterior** | La compilación rechaza un loader que necesite una glibc más reciente que la 2.28 (`ENVELOCK_MAX_GLIBC`); la versión de símbolo más alta que usan realmente es GLIBC_2.25. glibc forma parte del sistema operativo. |
| OpenSSL | **ninguno del sistema** | OpenSSL 3.5.9 va dentro del loader (estático, con sus símbolos ocultos), así que da igual si el servidor tiene OpenSSL 1.1.1 o 3.x, o cuál use el propio PHP. |
| Símbolos del propio PHP | — | Se resuelven desde el PHP en ejecución. |

| Sistema | glibc | ¿Carga el loader precompilado? |
|---|---|---|
| Ubuntu 20.04 / 22.04 / 24.04 LTS | 2.31 / 2.35 / 2.39 | Sí |
| Debian 11 / 12 / 13 | 2.31 / 2.36 / 2.41 | Sí |
| RHEL / AlmaLinux / Rocky / CloudLinux 8 | 2.28 | Sí |
| RHEL / AlmaLinux / Rocky / CloudLinux 9, Amazon Linux 2023 | 2.34 | Sí |
| RHEL / AlmaLinux / Rocky 10 | 2.39 | Sí |
| Amazon Linux 2 | 2.26 | No soportado (por debajo de la base 2.28; no probado) — compílalo en el servidor |
| Alpine (cualquiera) | musl, no glibc | No — compílalo en el servidor |

Ejecutado aquí: en AlmaLinux 8 (glibc 2.28, OpenSSL 1.1.1k del sistema, que la extensión `openssl` del
propio PHP usaba en el mismo proceso) y en Ubuntu 24.04 (glibc 2.39, OpenSSL 3.0.13, su propio
PHP 8.3); las demás filas se deducen del versionado de símbolos de glibc. Versiones: archivos de
paquetes de Ubuntu y Debian (<https://packages.ubuntu.com>, <https://packages.debian.org>,
<https://launchpad.net/ubuntu/focal/+source/glibc>), los repositorios de AlmaLinux y CloudLinux
(<https://repo.almalinux.org/almalinux/>, <https://repo.cloudlinux.com/cloudlinux/>), Amazon Linux
(<https://docs.aws.amazon.com/linux/al2023/ug/amzn2-al2023-ami.html>); comprobado el 2026-11-11.

Comprobar un servidor:

```bash
ldd --version | head -1                                # glibc version (first line)
php -n -d extension=/path/envelock.so --ri envelock    # the definitive test: loads it or says why not
```

Un loader que no puede cargarse muestra el motivo, p. ej. ``version `GLIBC_2.25' not found`` (un
sistema anterior a glibc 2.25; el mínimo soportado es 2.28).

**Compilar el loader en el servidor** (otra arquitectura, musl o un sistema anterior a glibc 2.28)
requiere los ficheros de desarrollo de PHP, las cabeceras de OpenSSL 3, `pkg-config` y un compilador
— p. ej. `sudo apt install php8.4-dev libssl-dev pkg-config autoconf make gcc` (adapta la versión de
PHP), o `dnf install php-devel openssl-devel` (RHEL 9+; en RHEL 8, OpenSSL 3 viene de EPEL:
`openssl3-devel`). Después, `bash scripts/build-unix.sh` (`docs/BUILDING.md`, `docs/PLATAFORMAS.md`),
o deja que lo haga PIE (§4.1). Un loader compilado así usa dinámicamente el OpenSSL 3 del sistema.

**Mantenimiento:** con OpenSSL dentro del loader, cada versión de seguridad de OpenSSL obliga a
recompilar y volver a publicar los loaders de Linux (`docs/PLATAFORMAS.md`, "Compilación portable").

### 2.3 macOS y otros sistemas

**macOS en Apple silicon (macOS 13+).** Desde la 1.2.0 hay loaders precompilados para PHP 8.2–8.6 NTS
(`prebuilt/loader/macos-arm64/php-8.x-nts/envelock.so`, y los assets de PIE de la Release de GitHub).
Como los de Linux, llevan OpenSSL 3.5.9 dentro, así que **no** hace falta el `openssl@3` de Homebrew;
cargan en un PHP NTS de la misma versión menor (el `php` de Homebrew, por ejemplo). Los compila y los
prueba (`tests/test_native.py`) `.github/workflows/release.yml` en los runners macOS 15 de GitHub; los
autores no los han ejecutado en un Mac real. No están notarizados: una copia descargada con un
navegador lleva la marca `com.apple.quarantine` y Gatekeeper la rechaza hasta que se quita la marca
([cómo](PLATAFORMAS.md#firma-cuarentena-y-la-excepción-de-gatekeeper)); `pie install` (§4.1) la
descarga sin esa marca. Las licencias vinculadas a la máquina no funcionan en macOS (no hay identidad
de máquina).

No hay loader precompilado para servidores **Linux ARM64** (AWS Graviton, Ampere, Raspberry Pi),
**Alpine / musl**, **macOS en Intel** ni **FreeBSD**. El código fuente del loader solo necesita los
ficheros de desarrollo de PHP, OpenSSL 3, `pkg-config` y un compilador de C, así que puede compilarse
en un sistema así, pero ninguna de estas compilaciones se ha probado aquí (estado:
`docs/VERIFICACION.md`).

### 2.4 El propio PHP

- **PHP 8.2, 8.3, 8.4, 8.5 u 8.6**, con el loader compilado para esa versión menor y el mismo modo de
  seguridad de hilos (NTS o TS/ZTS); en Windows, también la misma generación de compilador (VS16 para
  8.2/8.3, VS17 para 8.4/8.5, VS18 para 8.6, que son los que usan las compilaciones oficiales).
  `php -i | grep "PHP Extension Build"` lo muestra (p. ej. `API20240924,NTS`).
- **NTS** ejecuta los dos tipos de paquete. **TS/ZTS** (p. ej. Apache con PHP como módulo en Windows)
  ejecuta paquetes de código fuente y, desde la versión siguiente a la 1.2.0, también paquetes
  `--bytecode`, compilados con un PHP CLI thread-safe de la misma compilación (los loaders hasta la 1.2.0
  rechazan ahí el bytecode).
- Cualquier SAPI: PHP-FPM, módulo de Apache, CGI/FastCGI (IIS), LiteSpeed (LSAPI), CLI.

### 2.5 La máquina del desarrollador (encoder y asistente)

No hacen falta en el servidor — solo donde se crean los paquetes:

- **Encoder (línea de comandos):** Python 3.10+ con los paquetes fijados por hash
  (`python -m pip install --require-hashes -r requirements.lock`: `cryptography` 50.0.2 y sus
  `cffi`/`pycparser`, y `blake3` 1.0.10), o el Python portable incluido en la distribución completa
  (`prebuilt/python/`: Windows x64, Linux x86-64/ARM64 con glibc 2.28+, macOS Apple silicon). Python:
  <https://www.python.org/downloads/>.
- **Un PHP de línea de comandos** para algunas opciones de empaquetado (las pasadas de ofuscación, y
  `--bytecode`, que además necesita un loader compilado con el emisor: `docs/BUILDING.md`).
- **Ejecutable del asistente:** el `.exe` de Windows es autocontenido (incluye Python, Tk y su runtime
  de Visual C++). El de Linux también incluye Python, Tk y sus bibliotecas X11, y necesita glibc 2.28+
  (medido sobre todo lo que incluye), `libxcb.so.1` del sistema y una sesión de escritorio
  (X11 o XWayland). El de macOS es una aplicación, `Envelock Assistant.app` (Apple silicon,
  macOS 13+; asset de la Release de GitHub `envelock-assistant-<version>-macos-arm64.zip`), compilada
  con PyInstaller por `release.yml` y arrancada allí una vez con `--selftest`; no está firmada con una
  identidad de desarrollador ni notarizada, así que ábrela la primera vez con clic derecho → Abrir (o
  ejecuta `xattr -dr com.apple.quarantine "Envelock Assistant.app"`).

## 3. Lo que debe permitir la configuración de PHP

### 3.1 Cargar la extensión

Dos líneas en el `php.ini` que el PHP que sirve el sitio lee **al arrancar**, y después reiniciar PHP:

```ini
extension=/path/private/envelock.so          ; php_envelock.dll on Windows
envelock.identity=/path/private/identity.bin
```

Todos los ajustes `envelock.*` son `PHP_INI_SYSTEM`: no se pueden fijar desde `.user.ini`, `.htaccess`
ni la aplicación, y con PHP-FPM tampoco por pool (`php_admin_value` en un pool se ignora: el proceso
maestro lo lee antes de aplicar los ajustes de los pools). Tiene que hacerlo quien controle el `php.ini`
principal y pueda reiniciar PHP — en un hosting compartido, el proveedor.

### 3.2 El fichero de identidad

Las claves privadas del servidor (`docs/MANUAL.md` §6, §10–§12). El loader lo lee una vez, al arrancar:

- **Linux/Unix:** un fichero regular (no un enlace simbólico: se abre con `O_NOFOLLOW`), propiedad del
  usuario que **arranca** PHP (root para PHP-FPM y Apache) y con modo `0600` — sin bits de grupo ni de
  otros, o se rechaza. No necesita estar dentro de `open_basedir`.
- **Windows:** el propietario y todas las entradas de acceso deben ser la cuenta con la que se ejecuta
  PHP, SYSTEM, Administrators u OWNER RIGHTS (comandos `icacls` en `docs/MANUAL.md` §11).
- Tras cualquier cambio en el fichero, **reinicia PHP**.

### 3.3 OPcache

Casi todos los servidores tienen OPcache activado, y PHP 8.5 y 8.6 siempre lo incluyen. Por defecto,
el loader rechaza los ficheros protegidos mientras la caché en memoria compartida de OPcache está
activada (mantendría el programa descifrado en memoria entre peticiones). Medido con las DLL de
Windows distribuidas — todas las filas con tests que pasan en las diez DLL de PHP 8.2–8.6
(`tests/test_native.py`), la cuarta fila con `allow_opcache=1` en PHP 8.4 y 8.5:

| Configuración de OPcache | Resultado |
|---|---|
| Desactivado en `php.ini` (`opcache.enable=0`) o no cargado | **Funciona** |
| Activado en `php.ini` + `envelock.allow_opcache=1` + `opcache.blacklist_filename` con la carpeta protegida en la lista | **Funciona**, y el resto del servidor conserva OPcache — **la configuración de servidor recomendada** |
| Activado en `php.ini`, nada más | Rechazado: "OPcache is enabled; …" |
| Activado en `php.ini` y **desactivado después** para el sitio (`.user.ini`, `php_admin_flag` de `.htaccess`/vhost, `php_admin_flag` del pool de FPM) | **Funciona** (loaders compilados a partir del 2026-11-11; los anteriores lo rechazaban con "another extension installed a compile hook above Envelock's") |
| `opcache.file_cache`, `opcache.file_cache_only` u `opcache.preload` configurados | Siempre rechazado (persisten código descifrado) |

La cuarta fila importa en hosting, porque desactivar OPcache por sitio es el único cambio de OPcache
que normalmente puede hacer un cliente de hosting (`opcache.enable` se puede desactivar en tiempo de
ejecución, pero no activar: <https://www.php.net/manual/en/opcache.configuration.php>). El hook de
compilación de OPcache sigue instalado por encima del de Envelock (estaba activado cuando arrancó PHP)
y deja pasar cada fichero sin tocarlo; el loader reconoce ese hook como el del propio OPcache por el
módulo en el que vive su código, así que ejecuta el fichero, y OPcache no lo guarda en caché. Un hook
de cualquier otro módulo se sigue rechazando, y también uno que ya estuviera por encima de Envelock
cuando PHP terminó de arrancar, aunque OPcache lo cubra después (HOST-1 en `docs/AUDITORIA.md`).

El fichero de lista negra contiene un prefijo de ruta por línea, p. ej. `/var/www/myapp-protected/`
(documentación de OPcache: <https://www.php.net/manual/en/opcache.configuration.php#ini.opcache.blacklist-filename>).
Si falta en ella la carpeta protegida, el loader rechaza el fichero en lugar de dejar que OPcache lo
guarde en caché. Incluye la **carpeta**, no cada fichero protegido: para un paquete creado con
`--sealed` es lo que impide que un `.php` en claro plantado en el árbol se sirva desde la memoria
compartida de OPcache, donde el loader nunca lo ve (auditoría externa 2026-11-12, H-02;
`docs/MANUAL.md` §14, `--sealed`).

### 3.4 Extensiones que hacen que el loader rechace los ficheros protegidos

| Qué está cargado | Efecto | Solución |
|---|---|---|
| Depuradores y perfiladores: `xdebug`, `vld`, `uopz`, `runkit7`, `xhprof`, `tideways`, `tideways_xhprof`, `ddtrace`, `spx`, `pcov`, `blackfire`, `memprof`, o la SAPI `phpdbg` | Rechazados | Quítalos del PHP que sirve el sitio, o `envelock.allow_debuggers=1` (solo en máquinas de desarrollo). |
| Cualquier extensión cuyo hook de compilación acabe **por encima** del de Envelock — que es como los loaders de otros encoders (**ionCube Loader**, **SourceGuardian**) descodifican sus propios ficheros | Rechazados: "another extension installed a compile hook above Envelock's" (no hay ningún interruptor para ello; las únicas excepciones son OPcache y Phar, del propio PHP, reconocidos por el módulo en el que vive su hook) | No los cargues en el mismo PHP. En los paneles que permiten elegir extensiones por versión de PHP o por cuenta (cPanel, CloudLinux PHP Selector), desactiva ionCube/SourceGuardian para el PHP que sirve el sitio protegido. |
| `zend.multibyte=1` | Rechazados | `zend.multibyte=0` (el valor por defecto). |
| Agentes APM/de monitorización que observan la ejecución (p. ej. New Relic, OpenTelemetry) | Sin problema por defecto; rechazados solo con `envelock.paranoid=1` | Deja `envelock.paranoid` desactivado en esos servidores. |

El rechazo por hook de compilación es deliberado (un hook por encima del loader vería lo que este
entrega al compilador) y lo cubre `test_o3_rehook_above_envelock_is_detected` con un módulo de hook de
prueba; **no** se ha ejecutado contra los propios binarios de ionCube o SourceGuardian. Lo que lo
decide es el orden: PHP arranca cada `zend_extension` (ionCube Loader es una, y debe ser la primera de
ellas: <https://www.ioncube.com/phpd-zo.php>) después de todas las extensiones normales, así que un
hook de compilación instalado ahí queda por encima del de Envelock, como el de OPcache; una extensión
normal (el loader de SourceGuardian se carga con `extension=`) queda por encima de Envelock solo si se
carga después de él. Un hook cargado *antes* que Envelock no es problema (Envelock lo llama; lo cubre
`test_php_later_compile_hook_cannot_orphan_the_plaintext`).

**Phar (HOST-6).** En Debian y Ubuntu, el Phar de PHP es un módulo aparte que se carga desde
`conf.d/20-phar.ini`, es decir, *después* de una línea `extension=` del `php.ini` principal, así que
su hook de compilación queda por encima del de Envelock. Por eso, los loaders compilados antes del
2026-11-11 rechazaban **todos** los ficheros protegidos con la configuración propia de la distribución
cuando se instalaban como describen esta guía y el manual (medido en Ubuntu 24.04 con su PHP 8.3.6).
Los loaders actuales reconocen el hook de Phar como propio de PHP, igual que el de OPcache.

### 3.5 Ajustes que no influyen (medido)

- `disable_functions` (incluidas `exec`, `shell_exec`, `proc_open`, `system`, `passthru`, `popen`, `dl`).
- `open_basedir`: se respeta como para cualquier fichero PHP — los ficheros protegidos deben estar
  dentro, como ya debe estarlo la aplicación. Los ficheros de identidad, licencia y reloj los lee el
  loader directamente y no necesitan estarlo.
- `auto_prepend_file` (salvo que el paquete se haya creado con `--no-prepend`, §3.6).
- Acceso de red saliente: no se necesita ninguno (salvo para la hora de confianza opcional, §3.6).

### 3.6 Ajustes necesarios solo para algunas opciones del paquete

| Opción del paquete / función | Qué necesita en el servidor |
|---|---|
| `--no-ffi` | `enable_dl=Off` (está en `Off` en `php.ini-production` y `php.ini-development` de PHP, pero el valor por defecto interno, el que se usa cuando ningún `php.ini` lo fija, es `On`: <https://www.php.net/manual/en/info.configuration.php>) y FFI sin activar (`ffi.enable` distinto de `On`). |
| `--no-prepend` | Ningún `auto_prepend_file`/`auto_append_file` — algunos plugins de seguridad usan uno (el modo de cortafuegos "Extended Protection" de Wordfence, por ejemplo: <https://www.wordfence.com/help/firewall/optimizing-the-firewall/>). |
| `--sealed` | Se rechaza todo fichero PHP en claro bajo el árbol salvo que su carpeta figure en `envelock.sealed_cleartext` (`php.ini`), y se rechaza `eval()` mientras el paquete está activo. |
| `--bytecode` | La compilación de PHP **exacta** para la que se hizo el paquete, thread safety incluida (una actualización de parche del PHP del servidor, p. ej. 8.4.27 → 8.4.28, hace que el loader lo rechace hasta que se vuelva a empaquetar, salvo que se empaquetara con `--bytecode-compat minor`); la ruta de despliegue absoluta indicada al empaquetar (`--deploy-root`); en un servidor cuyo fichero de identidad confía en más de un desarrollador, también `envelock.allow_bytecode=1` (el valor por defecto `"auto"` solo permite bytecode en servidores con un único desarrollador; C-16). |
| `--include-protection` | Nada en el servidor; los ficheros protegidos solo pueden incluirlos otros ficheros protegidos del mismo proyecto, o ser el script de entrada. |
| Licencias | `envelock.licence` en `php.ini`, apuntando al fichero de licencia. |
| Protección contra el retroceso del reloj | `envelock.clock_state`: un fichero en el que pueda escribir el **worker** de PHP. |
| Hora de confianza | `envelock.trusted_time`: HTTPS saliente hacia ese host. Linux y macOS (en macOS está compilado y usa los certificados raíz del sistema, pero ningún test vigila allí su conexión: la batería la observa con strace, que macOS no tiene); en Windows no está implementado y el loader recurre al reloj local; si no se puede llegar al host, el sitio sigue funcionando. |

## 4. Tipos de hosting

### 4.1 VPS, servidor dedicado o en la nube (acceso root)

Todo está en tus manos; sigue `docs/MANUAL.md` §10 (Linux), §11 (Windows) o §12 (macOS):

1. Comprueba el sistema (§2.2) o ejecuta la comprobación previa (§1).
2. Instala el loader para tu PHP — con PIE en un solo comando (más abajo), o copiando el fichero
   adecuado de `prebuilt/loader/` fuera de la raíz web — y crea el fichero de identidad (§3.2).
3. Añade las dos líneas de `php.ini` (§3.1) al `php.ini` del PHP que sirve el sitio, y configura
   OPcache como en §3.3 (recomendado: `envelock.allow_opcache=1` + lista negra).
4. Reinicia PHP (p. ej. `sudo systemctl restart php8.4-fpm`) y vuelve a ejecutar la comprobación
   previa.

#### Instalar el loader con PIE

[PIE](https://github.com/php/pie) (el PHP Installer for Extensions, sucesor oficial de PECL) elige el
loader adecuado para el PHP al que se le apunta y lo activa:

```bash
pie install miguelenred/envelock                              # the PHP on the PATH
pie install --with-php-config=/usr/bin/php-config8.3 miguelenred/envelock   # a specific one (Linux)
```

```powershell
pie install --with-php-path=C:\php\php.exe miguelenred/envelock     # Windows
```

Las versiones hasta la 1.1.2 se publicaron en Packagist como `envelock/loader`; desde la 1.2.0 el
paquete es `miguelenred/envelock` (el mismo loader, con el nombre del repositorio de GitHub), y
`envelock/loader` es el nombre antiguo, retirado: si un servidor, script o Dockerfile todavía dice
`envelock/loader`, sustitúyelo.

- **Windows:** PIE descarga la DLL para esa versión de PHP, seguridad de hilos y compilador desde la
  Release de GitHub y la instala como `ext\php_envelock.dll`.
- **Linux x86-64 (glibc):** PIE descarga el `envelock.so` precompilado portable (§2.2). Cuando no hay
  ninguno que encaje (otra arquitectura, musl), compila el loader desde el código fuente con `phpize`,
  lo que requiere los ficheros de desarrollo de PHP, las cabeceras de OpenSSL 3, `pkg-config` y un
  compilador (`sudo apt install php8.4-dev libssl-dev pkg-config` o el equivalente con `dnf`); la
  compilación lleva el mismo endurecimiento (hardening) que la precompilada (`extension/config.m4`).
- **macOS en Apple silicon:** para un PHP NTS 8.2–8.6, PIE descarga el `envelock.so` precompilado
  (nombre de sistema/libc del asset: `arm64-darwin-bsdlibc`; §2.3). Descargado así no lleva marca de
  cuarentena, de modo que macOS lo carga tal cual. Cuando no hay ninguno que encaje (un Mac Intel, un
  PHP ZTS), compila el loader desde el código fuente como en Linux (necesita Xcode Command Line Tools y
  `brew install openssl@3 pkgconf`; no probado).
- **Procedencia del binario descargado (opcional).** Cada loader y cada recurso de PIE adjuntos a la
  Release de GitHub llevan una atestación de artefacto de GitHub; verifica que la hizo el workflow de
  release para el tag de esa versión, en los runners propios de GitHub:
  `gh attestation verify <file> --repo miguelenred/envelock --signer-workflow miguelenred/envelock/.github/workflows/release.yml --source-ref refs/tags/<version> --deny-self-hosted-runners`.
- Después, PIE añade `extension=envelock` (a un fichero de `conf.d`, mediante `phpenmod` o
  `docker-php-ext-enable`, o a `php.ini`), usando `sudo` si lo necesita.
- **Lo que PIE no hace:** el fichero de identidad y la línea `envelock.identity` (§3.1–3.2), la
  configuración de OPcache (§3.3) y el reinicio de PHP siguen siendo cosa tuya. Ejecuta después la
  comprobación previa.

PIE necesita derechos de administrador en el servidor, como cualquier instalación de extensiones, así
que no cambia la situación en un hosting compartido (§4.3). Instala el propio PIE desde sus versiones
publicadas o su paquete (`sudo dnf install pie` con EPEL, `brew install pie`), como explica su
documentación: <https://github.com/php/pie/blob/main/docs/usage.md>. Comprobado: PIE 1.5.5 encontró el
paquete a partir del `composer.json` de este repositorio, compiló el loader desde el código fuente con
los flags de endurecimiento, y el módulo se cargó en PHP 8.4 (AlmaLinux 8); la descarga de los
recursos precompilados de una Release publicada aún no se ha comprobado aquí (docs/BUILDING.md §8,
paso 7).

### 4.2 Docker y Kubernetes

Paso a paso, con Compose y Kubernetes: [DOCKER.md](DOCKER.md).

**La forma más rápida: la imagen del proyecto.** `ghcr.io/miguelenred/envelock` es la imagen oficial
de PHP CLI con el loader de la versión ya instalado y activado, y sin claves. Dale el fichero de
identidad de tu servidor como `/run/secrets/envelock-identity` y el código protegido se ejecuta; no
hay nada que configurar.

1. Crea el fichero de identidad del servidor en tu equipo de confianza (`export-identity`,
   [MANUAL](MANUAL.md) §6, o la pestaña *Identidad del servidor* del asistente).
2. Ejecuta con él el paquete protegido:

   ```bash
   docker run --rm --tmpfs /run/envelock \
     -v "$PWD/private/identity.bin:/run/secrets/envelock-identity:ro" \
     -v "$PWD/release/cliente-001/proyecto-a:/app:ro" \
     ghcr.io/miguelenred/envelock:1.2.0-php8.4 php /app/index.php
   ```

   Sin comando, el contenedor muestra el estado del loader: `Trust store => loaded` significa que la
   identidad está cargada.
3. Con Compose, como secreto:

   ```yaml
   services:
     app:
       image: ghcr.io/miguelenred/envelock:1.2.0-php8.4
       command: ["php", "-S", "0.0.0.0:8080", "-t", "/app"]   # PHP's built-in server, to try it
       ports: ["8080:8080"]
       volumes: ["./release/cliente-001/proyecto-a:/app:ro"]
       tmpfs: ["/run/envelock"]
       secrets: [envelock-identity]
   secrets:
     envelock-identity:
       file: ./private/identity.bin
   ```
4. Con Kubernetes, monta solo la clave del Secret en `/run/secrets/envelock-identity` (`subPath`; un
   Secret montado sobre todo `/run/secrets` tapa el token de la cuenta de servicio y el pod no arranca),
   con un `emptyDir` de tipo `Memory` en `/run/envelock` para la copia, y da el comando como `args:` (un
   `command:` sustituye el entrypoint): el ejemplo completo está en [DOCKER.md](DOCKER.md) §4.

**Elegir la versión de PHP.** Hay una imagen por versión menor de PHP; se elige con la etiqueta, lo que
va detrás de los dos puntos. Usa la versión que necesite tu proyecto (el `"php"` de su `composer.json`,
o el PHP de tu servidor):

| Etiqueta | PHP |
|---|---|
| `ghcr.io/miguelenred/envelock:<version>-php8.2` | 8.2 |
| `ghcr.io/miguelenred/envelock:<version>-php8.3`, también `:<version>` y `:latest` | 8.3 |
| `ghcr.io/miguelenred/envelock:<version>-php8.4` | 8.4 |
| `ghcr.io/miguelenred/envelock:<version>-php8.5` | 8.5 |
| `ghcr.io/miguelenred/envelock:<version>-php8.6` | 8.6 |

El mismo nombre va en `docker run`, en el `image:` de Compose y en una línea `FROM`, y
`docker run --rm <image> php -v` muestra la que tienes. Un paquete de código fuente funciona en
cualquiera que cumpla lo que pide tu propio código; un paquete bytecode (`--bytecode`) queda ligado a la
compilación exacta de PHP que lo generó, así que cífralo con el PHP de la imagen que vayas a desplegar.
(Las etiquetas por versión se publican a partir de la 1.2.0; la 1.1.2 solo existe para PHP 8.3.)

Cómo funciona, y qué conviene saber:
- El entrypoint de la imagen copia el fichero de identidad a una carpeta privada en memoria
  (`envelock-<uid>` en un tmpfs montado en `/run/envelock`, o si no en `/dev/shm`, que comparten todos
  los contenedores de un pod de Kubernetes: [DOCKER.md](DOCKER.md) §5), cuyo dueño es el usuario con el
  que se ejecuta el contenedor, con modo `0400`, y apunta PHP a la copia. Por eso funcionan sin cambios un bind mount que conserva el dueño y
  el modo de tu host, o una clave de un secreto de Kubernetes (un enlace simbólico): el propio loader
  (§3.2) rechazaría los dos.
- Es la configuración del propio loader: `docker exec <container> php …` también la encuentra cuando
  el contenedor se ejecuta como root (lo normal). Con `--user`, define tú `ENVELOCK_IDENTITY_PATH` para
  esos procesos, o arráncalos a través de `envelock-entrypoint`.
- Sin el secreto no se configura nada: el PHP sin cifrar funciona como siempre y los ficheros
  protegidos se rechazan ("no identity configured"). Otra ruta para el secreto:
  `ENVELOCK_IDENTITY_SECRET`. Un fichero que ya tengas colocado correctamente (un fichero normal cuyo
  dueño es el usuario del contenedor, con modo `0600` o más estricto): `ENVELOCK_IDENTITY_PATH`, que se
  usa tal cual.
- Etiquetas: `<version>-php8.2`, `-php8.3`, `-php8.4`, `-php8.5` y `-php8.6`; `<version>` es la de PHP 8.3, y
  `latest`, la de PHP 8.3 de la última versión estable. Es una imagen CLI: para un servidor web, usa
  el servidor integrado de PHP para probarla (en las imágenes `-php8.5` y `-php8.6`,
  `php -d opcache.enable=0 -S …`: PHP 8.5 y 8.6 siempre cargan OPcache, y el servidor integrado no es
  la línea de comandos) y, en producción, crea tu propia imagen sobre `php:8.x-fpm` o
  `php:8.x-apache` como se explica abajo.
- Cadena de suministro: cada imagen se compila desde el tag de su versión sobre una imagen base fijada
  por digest, el loader que lleva se comprueba contra el SHA-256 del asset de la versión cuya atestación
  (hecha por el workflow de release para ese tag) verificó la compilación, pasa una prueba de humo antes
  de publicarse, y la imagen lleva una atestación de procedencia. Compruébala antes de construir sobre
  ella:

  ```bash
  gh attestation verify oci://ghcr.io/miguelenred/envelock:1.2.0-php8.4 --repo miguelenred/envelock \
    --signer-workflow miguelenred/envelock/.github/workflows/docker.yml --deny-self-hosted-runners
  ```

  Las imágenes de la 1.2.0 las compiló una ejecución manual de `docker.yml` desde `main`, con el
  código del tag 1.2.0, así que su atestación indica `refs/heads/main`: no añadas `--source-ref`.

**Tu propia imagen.**
Añade el loader a la imagen y dale un `.ini` en la carpeta de configuración de la imagen. Con las
imágenes oficiales de `php`:

```dockerfile
FROM php:8.4-fpm
COPY envelock.so /opt/envelock/envelock.so
RUN printf 'extension=/opt/envelock/envelock.so\nenvelock.identity=/run/secrets/envelock-identity\n' \
      > /usr/local/etc/php/conf.d/50-envelock.ini
```

O con PIE, que elige el loader y lo activa (`docker-php-ext-enable`); solo queda la línea de la
identidad (en producción, fija `ghcr.io/php/pie:bin` por su digest, `@sha256:…`, como cualquier
entrada de la compilación):

```dockerfile
FROM php:8.4-fpm
RUN --mount=type=bind,from=ghcr.io/php/pie:bin,source=/pie,target=/usr/local/bin/pie \
    set -eux; apt-get update; apt-get install -y --no-install-recommends unzip; \
    pie install --no-cache miguelenred/envelock; \
    apt-get purge -y --auto-remove unzip; rm -rf /var/lib/apt/lists/*; \
    echo 'envelock.identity=/run/secrets/envelock-identity' > /usr/local/etc/php/conf.d/50-envelock-identity.ini
```

- El sistema base decide si encaja el loader precompilado (§2.2). Las etiquetas simples de las
  imágenes oficiales (`8.4`, `8.4-fpm`, `8.4-cli`) son Debian 13 "trixie" (glibc 2.41) y las etiquetas
  `-bookworm`, Debian 12 (glibc 2.36): el loader precompilado encaja en ambas; las variantes `-alpine`
  usan musl y necesitan un loader compilado en esa imagen
  (<https://github.com/docker-library/docs/blob/master/php/README.md>). Comprueba cualquier imagen con
  `docker run --rm <image> ldd --version`.
- Desde PHP 8.6 las imágenes oficiales son thread-safe (ZTS) por defecto —`8.6`, `8.6-cli`, `8.6-fpm`,
  `8.6-apache` y sus variantes `-bookworm`/`-trixie`— y solo las etiquetas `-nts` (`8.6-nts`,
  `8.6-nts-bookworm`, `8.6-nts-alpine`) no lo son. El loader precompilado de 8.6 es no thread-safe: usa una
  etiqueta `-nts` o, en una imagen ZTS, un loader compilado en esa imagen (los loaders thread-safe
  hasta la 1.2.0 solo ejecutan paquetes de código fuente; desde la versión siguiente también los de
  bytecode). Compruébalo con
  `docker run --rm <image> php -i | grep "Thread Safety"`.
- El fichero de identidad debe llegar como **fichero regular**, propiedad de root (el proceso maestro
  de FPM arranca como root en las imágenes oficiales) y con modo `0600`. Los secrets de Docker y
  Compose son ficheros regulares. **Los volúmenes de secrets de Kubernetes presentan cada clave como un
  enlace simbólico** (hacia `..data/`), que el loader rechaza (§3.2): monta la clave con `subPath` y
  `defaultMode: 0400`, o cópiala a su sitio con un init container. Comprueba el resultado dentro del
  contenedor con `ls -l`: un fichero regular, propietario root, sin permisos de grupo ni de otros
  (`-r--------` o `-rw-------`).
- Configura OPcache como en §3.3 en el mismo `.ini`.


### 4.3 Hosting compartido (cPanel, Plesk, DirectAdmin, CloudLinux)

Un **cliente** de hosting no puede hacer lo que necesita el loader: cargar una extensión, fijar
valores `PHP_INI_SYSTEM`, colocar un fichero de identidad propiedad de root ni reiniciar PHP. **Tiene
que instalarlo el proveedor**, igual que muchos instalan ionCube Loader para sus clientes. Puntos que
plantear al proveedor (en §6 hay un mensaje listo):

- **El fichero del loader** debe encajar con su sistema (§2.2): los loaders precompilados de Linux
  funcionan en el sistema operativo habitual de todos los paneles (AlmaLinux/CloudLinux/Rocky 8–10,
  Ubuntu 20.04+, Debian 11+).
- **Un fichero de identidad por proceso maestro de PHP.** Con PHP-FPM, un proceso maestro por versión
  de PHP sirve a todas las cuentas, así que todas las cuentas de ese PHP comparten un fichero de
  identidad (puede contener entradas de varios clientes, `docs/MANUAL.md` §13), y cada worker tiene
  esas claves en memoria: la separación entre cuentas depende entonces del aislamiento de cuentas del
  proveedor (CageFS, permisos de ficheros por usuario). Cuando PHP se arranca con el propio usuario de
  la cuenta (LiteSpeed LSAPI, suPHP/CGI), un fichero de identidad por cuenta solo es posible si el
  proveedor deja que esa cuenta tenga sus propias directivas de `php.ini`.
- **OPcache:** el proveedor lo configura como en §3.3 — o lo deja activado, y el cliente lo desactiva
  para el sitio protegido con `opcache.enable=0` en un `.user.ini` (los loaders actuales lo aceptan; el
  resto de la cuenta conserva OPcache).
- **ionCube / SourceGuardian** deben estar desactivados para el PHP que sirve el sitio protegido (§3.4).
- **Actualizaciones de PHP:** el proveedor debe instalar el loader para una nueva versión menor de PHP
  **antes** de mover el sitio a ella, y los paquetes `--bytecode` deben volver a empaquetarse tras
  cualquier actualización de PHP (§5).

Dónde lo pone el administrador del proveedor, según el panel (en todos ellos, solo el administrador;
`extension=` es una directiva exclusiva de `php.ini`, así que `.user.ini`/`.htaccess` no pueden
hacerlo: <https://www.php.net/manual/en/ini.list.php>):

| Panel | Dónde instala el administrador una extensión personalizada | ¿Puede hacerlo el titular de la cuenta? |
|---|---|---|
| cPanel / WHM (EasyApache 4) | El módulo en `/opt/cpanel/ea-phpXY/root/usr/lib64/php/modules/`, su `.ini` en `/opt/cpanel/ea-phpXY/root/etc/php.d/` (<https://docs.cpanel.net/ea4/php/the-cpanel-phprc-php-patch-for-easyapache4/>, <https://docs.cpanel.net/whm/software/php-pecl/>) | No hay ninguna forma documentada |
| CloudLinux PHP Selector (alt-php) | El módulo en `/opt/alt/phpXY/usr/lib64/php/modules/`, el `.ini` en `/opt/alt/phpXY/etc/php.d.all/`, y después `cagefsctl --setup-cl-selector`; las cuentas pueden entonces marcarlo en el Selector, y solo pueden cambiar las opciones de `php.ini` que el administrador incluya en la lista blanca de `/etc/cl.selector/php.conf` (<https://docs.cloudlinux.com/cloudlinuxos/cloudlinux_os_components/>) | Solo activarlo, una vez instalado |
| Plesk | `extension=…` en `/opt/plesk/php/X.Y/etc/php.d/<name>.ini`, y después `plesk bin php_handler --reread` (<https://www.plesk.com/blog/adding-custom-php-modules-in-plesk/>) | No: "available to the administrator only" (<https://docs.plesk.com/en-US/obsidian/administrator-guide/web-hosting/php-management.70668/>) |

Con LiteSpeed (suEXEC, su modo por defecto en los paneles de control) y `mod_lsapi` de CloudLinux,
cada proceso PHP se ejecuta con el propio usuario de la cuenta
(<https://docs.litespeedtech.com/lsws/extapp/php/configuration/modes/>); ese es el caso en el que es
posible un fichero de identidad por cuenta, propiedad de ese usuario.

### 4.4 Hosting gestionado de WordPress y PaaS

Envelock necesita dos cosas de una plataforma: poder cargar una extensión compilada personalizada, y
un fichero de identidad privado que cumpla §3.2. Lo que documenta cada plataforma sobre lo primero
(comprobado el 2026-11-11; no se ha probado ninguna aquí):

| Plataforma | ¿Extensión compilada personalizada? |
|---|---|
| WP Engine | **No**: los módulos del servidor "cannot be modified, removed, or added" y `php.ini` no es editable (<https://wpengine.com/support/platform-settings/>). |
| Kinsta | Una lista fija de módulos (más ionCube bajo petición); para cualquier otra cosa, contacta con su soporte (<https://kinsta.com/docs/wordpress-hosting/php/wordpress-php-modules/>). |
| Google App Engine standard (PHP) | Solo su lista documentada de extensiones (<https://cloud.google.com/appengine/docs/standard/php-gen2/runtime>). |
| Heroku | Solo mediante un "custom platform repository", que Heroku no soporta (<https://github.com/heroku/heroku-buildpack-php/blob/main/support/build/README.md>). |
| Azure App Service (Linux) | **Sí**: el `.so` guardado con la aplicación en su carpeta persistente `site/wwwroot`, un `.ini` en una carpeta añadida a `PHP_INI_SCAN_DIR` (<https://learn.microsoft.com/azure/app-service/configure-language-php?pivots=platform-linux>). |
| Upsun / Platform.sh | **Sí**: un `.so` distribuido con la aplicación y cargado con `extension:` (<https://developer.upsun.com/docs/languages/php/extensions>). |
| AWS Lambda con Bref | **Sí**: como capa personalizada de Lambda (<https://bref.sh/docs/environment/php>). |

Donde se permiten extensiones personalizadas, el segundo requisito es el que hay que probar: en
plataformas que desempaquetan la aplicación con propietarios y permisos fijos, o que guardan los
ficheros persistentes en un recurso compartido de red, puede que el fichero de identidad no pueda ser
un fichero `0600` propiedad del usuario que arranca PHP, y entonces el loader lo rechaza. Ejecuta ahí
la comprobación previa (§1) antes de confiar en ello.

### 4.5 Hosting en Windows (IIS, Apache)

- IIS ejecuta PHP mediante FastCGI con la compilación **NTS** → usa la DLL `-nts`; funcionan tanto los
  paquetes de código fuente como los de bytecode.
- Apache con PHP como módulo (WampServer, XAMPP, Apache Lounge) usa la compilación **TS** → DLL `-ts`;
  paquetes de código fuente y, desde la versión siguiente a la 1.2.0, de bytecode. Paso a paso:
  `docs/MANUAL.md` §11.
- La lista de acceso del fichero de identidad debe nombrar la cuenta con la que se ejecuta PHP (en IIS,
  la identidad del grupo de aplicaciones, `IIS AppPool\<pool>`), y nada más amplio (§3.2).

## 5. Cambios en el servidor que pueden detener un sitio que funciona

| Cambio | Efecto | Qué hacer |
|---|---|---|
| Actualización menor de PHP (8.3 → 8.4) | El loader antiguo no se carga en el nuevo PHP. | Instala primero el loader para la nueva versión; los paquetes de código fuente funcionan sin cambios; vuelve a empaquetar los paquetes `--bytecode`. |
| Actualización de parche de PHP (8.4.27 → 8.4.28) | Paquetes de código fuente: nada. Paquetes `--bytecode`: rechazados (ligados a la compilación exacta). | Vuelve a empaquetar los paquetes `--bytecode` para la nueva compilación. |
| Actualización del sistema operativo | Sin problema si el nuevo sistema sigue cumpliendo §2.2 (una glibc/OpenSSL 3 más reciente no da problemas). | Recompila el loader si el sistema ha cambiado su versión mayor de OpenSSL. |
| Fichero de identidad sustituido o editado | Se ignora hasta que PHP se reinicia. | Reinicia PHP. |
| El proveedor activa Xdebug, ionCube, SourceGuardian… para ese PHP | Ficheros protegidos rechazados (§3.4). | Desactívalos para ese PHP/cuenta. |
| OPcache activado en `php.ini`, o `file_cache`/`preload` configurados | Ficheros protegidos rechazados (§3.3). | Configúralo como en §3.3. |

## 6. Mensaje para un proveedor de hosting

> Necesito ejecutar una aplicación PHP protegida con Envelock (un encoder de código abierto; su loader
> es una extensión de PHP, como ionCube Loader). ¿Podrían, para PHP <version> (NTS) en mi cuenta:
> 1. instalar el loader `envelock.so` que les enviaré (o compilarlo en el servidor desde su código
>    fuente con `phpize`; necesita los ficheros de desarrollo de PHP y OpenSSL 3) y añadir al `php.ini`
>    de ese PHP: `extension=<path>/envelock.so` y `envelock.identity=<path>/identity.bin`;
> 2. colocar el fichero de identidad que les enviaré en esa ruta, propiedad del usuario que arranca PHP
>    (root para PHP-FPM) con modo 0600, y reiniciar PHP;
> 3. para OPcache, o bien permitirme desactivarlo para mi sitio protegido (`.user.ini` o
>    `php_admin_flag[opcache.enable] = off` del pool), o bien fijar `envelock.allow_opcache=1` con
>    `opcache.blacklist_filename` incluyendo mi carpeta protegida;
> 4. asegurarse de que ionCube Loader, SourceGuardian y Xdebug no están cargados en ese PHP?
>
> Requisitos del loader: PHP 8.2–8.6 en Linux x86-64 con glibc 2.28 o posterior (no necesita OpenSSL
> del sistema; en otros casos, puede compilarse en el servidor), en Windows x64 con la compilación
> oficial de PHP, o en macOS 13+ en Apple silicon (NTS). También puede instalarse con PIE:
> `pie install miguelenred/envelock`.

## 7. Limitaciones conocidas

- **Un cliente no puede instalarlo en un hosting compartido**: cargar una extensión y editar `php.ini`
  es tarea del proveedor (§4.3). Este es el principal límite de dónde puede funcionar Envelock, y PIE
  no lo cambia.
- **Los loaders de otros encoders en el mismo PHP** (ionCube, SourceGuardian) hacen que el loader
  rechace los ficheros protegidos, por diseño (§3.4).
- **Los volúmenes de secrets de Kubernetes** necesitan un montaje con `subPath` o un init container para
  el fichero de identidad (§4.2).
- **No hay loader precompilado** para Linux ARM64, musl (Alpine), macOS en Intel ni FreeBSD: compílalo
  en el sistema de destino (§2.3).
- **macOS:** los loaders precompilados y la app del asistente no están notarizados (a una descarga con
  navegador hay que quitarle la marca de cuarentena) y solo los ha compilado y probado la CI, no un Mac
  real (§2.3).

Los loaders compilados antes del 2026-11-11 también rechazaban los ficheros protegidos cuando OPcache
se desactivaba por sitio o cuando Debian/Ubuntu cargaban Phar después de ellos, y los precompilados de
Linux necesitaban glibc 2.38 y el OpenSSL 3 del sistema (HOST-1, HOST-6, HOST-2 en
`docs/AUDITORIA.md`). Usa los loaders actuales.
