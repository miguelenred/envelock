# Binarios precompilados

[English](../../prebuilt/README.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Formas compiladas del loader de Envelock (Linux y Windows), del asistente (Linux y Windows), de las
bibliotecas de Python que usan el encoder y el asistente, y un Python portátil listo para ejecutar los
comandos, de modo que no haya que compilar, descargar ni
instalar nada. Su código fuente está en
este repositorio (`extension/` y [`third_party/`](THIRD-PARTY.md)); cómo compilarlos
tú mismo: [docs/BUILDING.md](BUILDING.md).

> **Los loaders y los asistentes son las compilaciones de la 1.1.1 (2026-11-19).** La 1.1.1 solo
> cambia en el loader la versión que indica (`CHANGELOG.md`), así que los loaders se recompilaron a
> partir del código fuente de la 1.1.1 (commit `acaee98`; los commits posteriores solo cambian
> documentación): los cinco de Linux, aquí, en AlmaLinux 8 con el método descrito más abajo, y las
> ocho DLL de Windows, en la CI de GitHub del repositorio. Cada uno pasa `tests/test_native.py` con
> 0 fallos contra el binario distribuido, y cada uno informa a PHP de la versión 1.1.1. Son los
> mismos ficheros que los assets de la Release 1.1.1 de GitHub que instala PIE. Incluyen todas las
> correcciones de la auditoría consolidada de la 1.1, de la segunda auditoría del código fuente de
> la 1.1.0 (C-05) y de la auditoría de código que siguió (`docs/AUDITORIA.md`, Pasada 35). Los dos
> asistentes se recompilaron a partir del código fuente de la 1.1.1 (commit `16d456b`), así que
> muestran las notas sobre memoria que la 1.1.1 añade a `pack` y `recommend`; el encoder que llevan
> es idéntico byte a byte a ese código fuente. Las descripciones fechadas de compilación y pruebas
> de más abajo documentan los métodos (usados por primera vez para los binarios de la 1.0.0);
> `TEST-STATUS.md` contiene los registros de compilación y `SHA256SUMS`, los hashes de cada fichero.

Todos los ficheros están enumerados en [`SHA256SUMS`](../../prebuilt/SHA256SUMS). Compruébalo antes de usarlos:

```bash
cd prebuilt && sha256sum -c SHA256SUMS                    # Linux
cd prebuilt && shasum -a 256 -c SHA256SUMS                # macOS
```

```powershell
# Windows PowerShell: compara un fichero con su línea de SHA256SUMS
Get-FileHash prebuilt\python-wheels\win_amd64\cryptography-50.0.2-cp311-abi3-win_amd64.whl -Algorithm SHA256
```

El control de publicación (`scripts/check_release.py`) rechaza cualquier fichero de aquí que no esté
enumerado con el mismo hash, y cualquier fichero compilado en otro lugar del repositorio (la única
excepción son los binarios originales dentro de `third_party/`, bloqueados de la misma forma por
`third_party/SHA256SUMS`).

## Loader de PHP (`loader/`)

El loader es **genérico**: no contiene claves (están en el fichero de identidad de cada servidor),
así que el mismo binario sirve a todos los proyectos y clientes de esa versión de PHP. Elígelo según
el sistema, la versión de PHP y el thread safety (`php -i | findstr /C:"PHP Extension Build"` en
Windows, `php -i | grep "PHP Extension Build"` en los demás).

| Fichero | PHP | API del módulo |
|---|---|---|
| `loader/linux-x86_64/php-8.2-nts/envelock.so` | 8.2, no thread-safe | API20220829,NTS |
| `loader/linux-x86_64/php-8.3-nts/envelock.so` | 8.3, no thread-safe | API20230831,NTS |
| `loader/linux-x86_64/php-8.4-nts/envelock.so` | 8.4, no thread-safe | API20240924,NTS |
| `loader/linux-x86_64/php-8.4-zts/envelock.so` | 8.4, thread-safe | API20240924,TS |
| `loader/linux-x86_64/php-8.5-nts/envelock.so` | 8.5, no thread-safe | API20250925,NTS |
| `loader/windows-x64/php-8.2-nts/php_envelock.dll` | 8.2, NTS (VS16) | API20220829,NTS,VS16 |
| `loader/windows-x64/php-8.2-ts/php_envelock.dll` | 8.2, TS (VS16) | API20220829,TS,VS16 |
| `loader/windows-x64/php-8.3-nts/php_envelock.dll` | 8.3, NTS (VS16) | API20230831,NTS,VS16 |
| `loader/windows-x64/php-8.3-ts/php_envelock.dll` | 8.3, TS (VS16) | API20230831,TS,VS16 |
| `loader/windows-x64/php-8.4-nts/php_envelock.dll` | 8.4, NTS (VS17) | API20240924,NTS,VS17 |
| `loader/windows-x64/php-8.4-ts/php_envelock.dll` | 8.4, TS (VS17) | API20240924,TS,VS17 |
| `loader/windows-x64/php-8.5-nts/php_envelock.dll` | 8.5, NTS (VS17) | API20250925,NTS,VS17 |
| `loader/windows-x64/php-8.5-ts/php_envelock.dll` | 8.5, TS (VS17) | API20250925,TS,VS17 |

**Linux**

- **Requisitos:** Linux x86-64 con **glibc 2.28 o posterior** (Ubuntu 20.04+, Debian 11+,
  RHEL/AlmaLinux/Rocky/CloudLinux 8+, Amazon Linux 2023) y **sin OpenSSL del sistema**: OpenSSL
  3.5.9 va enlazado dentro de cada loader (estático, con sus símbolos ocultos), así que convive con
  el OpenSSL que use PHP, sea cual sea. No sirven para musl (Alpine) ni para ARM64
  ([docs/HOSTING.md](HOSTING.md) §2.2).
- **Cómo se compilaron (2026-11-19, para la 1.1.1; los conjuntos de la 1.1.0, la 1.1 y la 1.0.0
  usaron el mismo método el 2026-11-18, el 2026-11-16/17 y el 2026-11-12):** compilaciones portables
  ([PLATAFORMAS](PLATAFORMAS.md), «Compilación portable»): AlmaLinux 8.10 (glibc 2.28) con WSL1, gcc
  8.5, `scripts/build-unix.sh` con `ENVELOCK_OPENSSL_STATIC` y `ENVELOCK_MAX_GLIBC=2.28`, contra PHP
  8.2.35, 8.3.36, 8.4.27 (NTS y ZTS) y 8.5.12 compilados a partir de los tarballs de php.net. Medido
  en cada uno: solo necesitan `libc.so.6`, `libdl.so.2`, `libpthread.so.0`, como mucho GLIBC_2.25, y
  solo exportan `get_module` (más los marcadores del enlazador `__bss_start`/`_edata`/`_end`).
  Incluyen todas las correcciones hasta la Pasada 35 de `docs/AUDITORIA.md` (2026-11-17) además de
  las correcciones de hosting del 2026-11-11 (HOST-1, HOST-6). Un conjunto anterior, compilado en
  Ubuntu 24.04, necesitaba glibc 2.38 y el OpenSSL 3 del sistema (HOST-2).
- **Cómo se probaron:** TEST-STATUS.md; para este conjunto, `tests/test_native.py` contra cada `.so`
  distribuido en AlmaLinux 8 (de 986 a 992 superados, 0 fallidos); el loader 8.3 del conjunto de la
  1.1.0, también en Ubuntu 24.04 con su propio PHP 8.3.6 y OpenSSL 3.0.13; los conjuntos anteriores,
  también con el OpenSSL 1.1.1k del sistema en el mismo proceso de PHP y con peticiones reales de
  PHP-FPM. Instalación: [MANUAL](MANUAL.md) §10, o `pie install miguelenred/envelock`.

**Windows x64**

- **Requisitos:** PHP para Windows x64 de esa versión y ese thread safety (las compilaciones
  oficiales de php.net, o cualquiera compilada con la misma generación de Visual Studio, VS16 o
  VS17). La DLL solo usa lo que ese PHP ya incluye: `php8.dll`/`php8ts.dll`, su
  `libcrypto-3-x64.dll` (OpenSSL 3.x) y el runtime de Visual C++ (medido con `dumpbin /dependents`;
  [docs/HOSTING.md](HOSTING.md) §2.1). Instalación: [MANUAL](MANUAL.md) §11.
- **1.1.1 (2026-11-19): compiladas y probadas por la CI de GitHub del repositorio** (workflow
  `checks.yml`, job `windows`, ejecución 44508354072 sobre el commit `acaee98`, los 24 jobs en
  verde): en los runners `windows-2022` de GitHub, con `scripts/build-windows.ps1` y el
  `php/php-windows-builder` oficial fijado en el commit `5f63433` (PHP SDK 2.8.4), MSVC 14.29 para
  PHP 8.2/8.3 y 14.44 para 8.4/8.5: el script, las comprobaciones y los compiladores de la
  descripción de más abajo, en una máquina limpia. Cada una de las ocho pasó allí
  `tests/test_native.py`, con una identidad creada para el job y descartada con el runner: **966
  superados, 76 omitidos, 0 fallidos**. Después se comprobó aquí cada DLL: el hash que indicó el
  job, que dentro solo figura la versión 1.1.1 (`phpversion()` y la fila de `phpinfo()`), ningún
  byte de las claves públicas de demostración ni de ninguna ruta, y
  DYNAMICBASE/HIGHENTROPYVA/NXCOMPAT/CFG activados en su cabecera PE (TEST-STATUS.md). El conjunto
  de la 1.1.0 se compiló de forma nativa en Windows 11 el 2026-11-17/18 con el método de más abajo y
  pasó con 964 superados, 77 omitidos, 0 fallidos. La descripción de más abajo es la de la
  compilación del 2026-11-10, cuyo método repiten estas.
- **Cómo se compilaron (2026-11-10, de forma nativa en Windows 11 x64):** con
  `scripts/build-windows.ps1`, es decir, el módulo oficial `php/php-windows-builder`
  (`BuildPhpExtension` 1.9.0, PHP SDK 2.8.1) y el propio sistema de compilación de PHP para Windows
  (`phpize` + `extension/config.w32`), con Visual Studio Build Tools 2022 17.14: MSVC 14.29 (v142)
  para PHP 8.2/8.3 (VS16) y MSVC 14.44 (v143) para PHP 8.4/8.5 (VS17), Windows SDK 10.0.19041,
  contra el paquete de desarrollo de php.net de cada versión y la dependencia de OpenSSL que
  proporciona el builder (3.0.22 para 8.2–8.4, 3.5.9 para 8.5). Flags de `config.w32`: `/guard:cf`,
  `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/CETCOMPAT` (los cuatro primeros comprobados en la
  cabecera PE de cada DLL). Las DLL TS son solo de código fuente (la capa de bytecode no es segura
  con ZTS, ENV-2026-03). Se compilaron a partir del código fuente posterior a la auditoría del
  2026-11-10 (docs/AUDITORIA.md, Pasada 32), y no contienen ninguna ruta de la máquina de
  compilación: el código fuente y `config.w32` solo incrustan nombres relativos, y el builder
  rechaza una DLL que incruste el perfil de usuario, TEMP o la carpeta de compilación o de código
  fuente. Los conjuntos anteriores se compilaron de forma cruzada con Wine con
  `scripts/build-windows-wine.sh` ([BUILDING](BUILDING.md) §2).
- **Cómo se probaron el conjunto de la 1.1.0 y los anteriores (misma máquina, PHP oficial de php.net
  8.2.35, 8.3.36, 8.4.27, 8.5.12, NTS y TS, zips comprobados con el SHA-256 de windows.php.net):**
  `tests/test_native.py` contra cada DLL: 964 superados / 77 omitidos, **0 fallidos** en las ocho
  (la recompilación de la 1.1 del 2026-11-16/17 midió 948/68, el conjunto de la 1.0.0, 932/70 para
  8.2–8.4 y 943/59 para 8.5; el conjunto de la 1.1.1, 966/76 en la CI, arriba); los tests omitidos
  necesitan funciones POSIX, una cadena de herramientas de C o una compilación con emisor. Cada DLL
  solo exporta `get_module`, las DLL de producción no contienen
  `envelock_bc_emit`/`envelock_bc_run`/`envelock_trusted_time`, y
  DYNAMICBASE/HIGHENTROPYVA/NXCOMPAT/CFG están activados. Con la DLL 8.4 NTS, una pequeña aplicación
  empaquetada como código fuente y como bytecode, y aplicaciones reales de Laravel 13.40 y Symfony
  8.1 (bytecode), servidas con `php -S`, dieron respuestas idénticas byte a byte a las de las
  aplicaciones en claro. La protección SEH contra caídas del deserializador se puso a prueba con
  compilaciones solo para pruebas de las cuatro versiones: barridos de corrupción sobre cada palabra
  de una imagen, con un error fatal de PHP provocado tras cada rechazo, dieron 0 caídas (la primera
  ejecución nativa había descubierto que la protección dejaba el motor incapaz de lanzar el
  siguiente error fatal de forma segura: BC-1, corregido). Detalles: `TEST-STATUS.md`.

**macOS: no incluido.** Un módulo de macOS debe compilarse en un Mac (cadena de herramientas y SDK
de Apple) y, para ejecutarse en los Mac de otras personas, debe firmarse y notarizarse con una
cuenta de desarrollador de Apple registrada; un módulo firmado solo ad hoc y descargado lo bloquea
Gatekeeper. Cómo compilarlo, cómo añadir la excepción para tu propio módulo y cómo firmarlo y
notarizarlo: [docs/PLATAFORMAS.md](PLATAFORMAS.md#firma-cuarentena-y-la-excepción-de-gatekeeper).

## Ejecutables del asistente (`assistant/`)

| Fichero | Sistema |
|---|---|
| `assistant/linux-x86_64/envelock-assistant` | Linux x86-64, glibc 2.28+ (medido sobre todo lo que incluye), con una sesión de escritorio; del sistema solo necesita glibc y `libxcb.so.1` (presente en cualquier escritorio X11/XWayland) |
| `assistant/windows-x64/envelock-assistant.exe` | Windows 10/11 x64 |

Un único fichero autocontenido cada uno (con Python, Tkinter y cryptography dentro), compilado con
PyInstaller 6.22.3 a partir de `gui/envelock-assistant.spec` (docs/BUILDING.md §5). En Linux, hazlo
ejecutable (`chmod +x`); en Windows, haz doble clic. Uso: [docs/ASSISTANT.md](ASSISTANT.md). Ambos
se recompilaron el 2026-11-19 a partir del código fuente de la 1.1.1 (commit `16d456b`) con las
cadenas de herramientas de las compilaciones del 2026-11-16/17. En cada uno, el encoder, la capa de
acciones y el parser de PHP incluido que lleva son idénticos byte a byte a ese código fuente, y el
resumen del empaquetado, ejecutado con el código extraído del ejecutable, muestra las notas de la
1.1.1 (el aviso sobre `vendor/` y la estimación de memoria) en inglés y en español
(`TEST-STATUS.md`).

- **Windows:** recompilado de forma nativa en Windows 11 x64 el 2026-11-19 con el CPython 3.12.10 de
  python.org, PyInstaller 6.22.3 y cryptography 50.0.2 (el exe incluye su runtime de Visual C++).
  Pasó `--selftest` y `--e2e` (claves, cifrado, la descarga de PHP y el parser de PHP incluido
  ejecutado por el PHP 8.4.27 NTS oficial); un análisis de cada fichero incluido no encontró ninguna
  ruta de la máquina de compilación (solo texto genérico de las bibliotecas incluidas, como una ruta
  de ejemplo en un docstring de Python, y las rutas de compilación que lleva el wheel oficial de
  cryptography). La compilación del 2026-11-10 ya había añadido los imports ocultos que le faltaban
  al exe compilado con Wine (`shlex`, `calendar`, `ctypes.util`, `socket`, `types`).
- **Linux:** recompilado el 2026-11-19 en AlmaLinux 8.10 (glibc 2.28) con WSL1, con su CPython
  3.12.15 y Tk 8.6, así que funciona en los mismos sistemas que los loaders portables: en sus 63
  ficheros ELF incluidos necesita como mucho GLIBC_2.28, y del sistema solo glibc y `libxcb.so.1`.
  Pasó `--selftest` (con una pantalla X virtual) y `--e2e` con PHP 8.4.27; ninguna ruta de la
  máquina de compilación en ningún fichero incluido (aparte de la ruta de compilación propia del
  wheel oficial de cryptography). PyInstaller se instaló sin verificación de hashes (no hay fichero
  de bloqueo para Linux en `scripts/`; consulta la advertencia de `scripts/build-gui.sh`). La
  compilación anterior para Linux (Ubuntu 24.04) necesitaba glibc 2.38 y le faltaba el import
  `shlex`.

## Bibliotecas de Python (`python-wheels/`)

Wheels oficiales de PyPI, sin modificar; sus hashes son los fijados en `requirements.lock`.

| Carpeta | Sistema | Contenido |
|---|---|---|
| `win_amd64/` | Windows x64 | cryptography 50.0.2, cffi 2.1.1, pycparser 3.11/3.12, typing_extensions 4.16.0 |
| `linux_x86_64/` | Linux x86-64 (glibc 2.28+) | lo mismo |
| `linux_aarch64/` | Linux ARM64 (glibc 2.28+) | lo mismo |
| `macos_arm64/` | macOS 11+ en Apple silicon | lo mismo |

Cada carpeta cubre de Python 3.10 a 3.14 (pycparser 3.11 y typing_extensions son los que necesita Python 3.10). Se descargaron con `scripts/fetch_wheels.py`. Para instalar sin red:

```bash
python -m pip install --no-index --find-links prebuilt/python-wheels/linux_x86_64 cryptography==50.0.2
```

Los wheels de cryptography incluyen OpenSSL 4.0.3 (enlazado estáticamente). **No hay wheel oficial
de cryptography 50.0.2 para Mac con Intel (macOS x86-64)**: allí, compílalo a partir de
`third_party/` (BUILDING §4). Probado aquí: las carpetas de Windows y de Linux x86-64 se instalan
sin conexión y ejecutan el encoder (Windows con Wine), y las de Linux ARM64 se ejecutan dentro del
Python portátil con emulación (qemu); macOS no se ejecutó.

## Python portátil (`python/`)

Un Python 3.13.15 completo por sistema, con cryptography 50.0.2, cffi 2.1.1 y pycparser 3.12
ya instalados (desde `python-wheels/`), para que los comandos funcionen nada más clonar. Los lanzadores
de la raíz del repositorio eligen el adecuado:

```bash
./envelock new-project                    # Linux x86-64 / ARM64 (glibc), macOS Apple silicon
```

```bat
envelock new-project                      &rem Windows x64
```

Ejecutan `encoder/envelock.py` con `-E -s` (ignorando las variables `PYTHON*` y los site-packages
propios del usuario), así que solo se usan las bibliotecas incluidas. El mismo Python también
ejecuta el asistente desde el código fuente, Tkinter incluido:
`prebuilt\python\windows-x64\pythonw.exe -E -s gui\envelock_gui.py` (Windows) o
`prebuilt/python/<system>/bin/python3.13 -E -s gui/envelock_gui.py`.

| Carpeta | Sistema | Tamaño |
|---|---|---|
| `python/windows-x64/` | Windows 10/11 x64 | 70 MB |
| `python/linux-x86_64/` | Linux x86-64, glibc 2.28+ (Python necesita 2.17, cryptography 2.28) | 124 MB |
| `python/linux-arm64/` | Linux ARM64, glibc 2.28+ | 105 MB |
| `python/macos-arm64/` | macOS 11+ en Apple silicon | 78 MB |

No hay compilación para Mac con Intel: cryptography 50.0.2 no tiene forma compilada para él. Linux
basado en musl (Alpine) tampoco está cubierto. En esos sistemas, instala Python 3.10+ y los
requisitos (MANUAL §4).

**Origen.** Las compilaciones «standalone» oficiales de CPython (python-build-standalone, release
20260924, variantes `install_only_stripped`), comprobadas con la lista de SHA-256 publicada con esa
release:

| Archivo | SHA-256 |
|---|---|
| `cpython-3.13.15+20260924-x86_64-pc-windows-msvc-install_only_stripped.tar.gz` | `e42fa944748a50e9ff481cbb817ef8a6e3da6fbcf0cf6f29b554e1acb8c7384d` |
| `cpython-3.13.15+20260924-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz` | `d0b640eed27fbdd6f5f2bd33444aee53df2c8863f8b2a96f4094717411e3de9c` |
| `cpython-3.13.15+20260924-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz` | `5ad58156cbec94e5643c13caa792e92df72a23f33d3a6425d4cbff5c4b7a040c` |
| `cpython-3.13.15+20260924-aarch64-apple-darwin-install_only_stripped.tar.gz` | `064afb7c2fc0bbf511d886288adf98696af5105e36c138cdf2c199c0146fcf68` |

**Cambios hechos para Envelock:** cryptography, cffi y pycparser instalados en sus site-packages
(sin conexión, desde `python-wheels/`, sin cachés compiladas; eliminado el script suelto
`site-packages/bin/cffi-gen-src` que deja esa instalación); añadidos en `licenses/` los textos de
licencia de las bibliotecas incluidas; en Linux y macOS, eliminados los alias de conveniencia que
eran enlaces simbólicos (`bin/python3`, `bin/python`, `bin/python3-config`, `bin/pydoc3`,
`bin/idle3`, `lib/libpython3.13.so`, alias de páginas de manual y de pkg-config) y sustituidos por
copias los enlaces de la base de datos de terminales (`share/terminfo`), porque los enlaces
simbólicos no sobreviven a git en Windows; eliminadas las carpetas `__pycache__` incluidas (Python
las vuelve a escribir cuando se ejecuta; git las ignora); en `idlelib/News3.txt` (el registro de
cambios de IDLE), el nombre de un producto de programación con IA sustituido por una descripción
genérica, como en `third_party/` (política de publicación de Envelock).

**Bibliotecas que contiene y dónde obtener su código fuente.** Cada carpeta lleva sus textos de
licencia en `licenses/` (copiados de la compilación completa correspondiente de la misma release,
también comprobada con su hash publicado). Las versiones y los archivos de código fuente son los de
la lista de descargas del proyecto de compilación para la release 20260924
(`pythonbuild/downloads.json` en esa etiqueta); las versiones de OpenSSL, SQLite, Tcl/Tk, zlib,
expat y mpdecimal se confirmaron además ejecutando cada Python. La compilación de Windows toma
varias de ellas de las compilaciones de dependencias para Windows del propio CPython; allí no se
confirmaron las versiones de libffi, bzip2 y xz.

| Biblioteca | Versión | Licencia (en `licenses/`) | Código fuente oficial |
|---|---|---|---|
| OpenSSL | 3.5.8 | `LICENSE.openssl-3.txt` | github.com/openssl/openssl/releases/download/openssl-3.5.8/openssl-3.5.8.tar.gz |
| SQLite | 3.53.1 | `LICENSE.sqlite.txt` | www.sqlite.org/2026/sqlite-autoconf-3530100.tar.gz |
| zlib | 1.3.2 | `LICENSE.zlib.txt` | github.com/madler/zlib/releases/download/v1.3.2/zlib-1.3.2.tar.gz |
| bzip2 | 1.0.8 | `LICENSE.bzip2.txt` | sourceware.org/pub/bzip2/bzip2-1.0.8.tar.gz |
| xz (liblzma) | 5.8.4 | `LICENSE.liblzma.txt` | github.com/tukaani-project/xz/releases/download/v5.8.4/xz-5.8.4.tar.gz |
| expat | 2.8.5 (Windows: 2.8.2) | `LICENSE.expat.txt` | github.com/libexpat/libexpat/releases |
| libffi | 3.4.8 | `LICENSE.libffi.txt` | github.com/libffi/libffi/releases/download/v3.4.8/libffi-3.4.8.tar.gz |
| mpdecimal | 4.0.0 | `LICENSE.mpdecimal.txt` | www.bytereef.org/mpdecimal/ |
| Tcl/Tk | 9.0.4 (Windows: 8.6.15) | `LICENSE.tcl.txt` | prdownloads.sourceforge.net/tcl/ (tcl9.0.4-src, tk9.0.4-src) |
| Solo Linux/macOS: ncurses | 6.5 | `LICENSE.ncurses.txt` | invisible-island.net/ncurses/ |
| Solo Linux/macOS: libedit | 20240808-3.1 | `LICENSE.libedit.txt` | thrysoee.dk/editline/libedit-20240808-3.1.tar.gz |
| Solo Linux/macOS: libuuid | 1.0.3 | `LICENSE.libuuid.txt` | sourceforge.net/projects/libuuid/ |
| Solo Linux/macOS: Berkeley DB | 6.0.19 | `LICENSE.bdb.txt` | ftp.osuosl.org/pub/blfs/conglomeration/db/db-6.0.19.tar.gz |
| Solo Linux (para Tk): libX11, libXau, libxcb | 1.8.13, 1.0.12, 1.17.0 | `LICENSE.libX11.txt`, `LICENSE.libXau.txt`, `LICENSE.libxcb.txt` | www.x.org/releases/individual/lib/, xcb.freedesktop.org/dist/ |

Berkeley DB solo lo usa el módulo `dbm` de Python (`_dbm`, que Envelock no usa); su licencia pide
que se pueda obtener su código fuente y el del software que lo usa: el de Berkeley DB, en el enlace
de arriba; el de CPython, en `third_party/cpython-3.13.15/`. La compilación de Windows contiene
además el runtime de Visual C++ de Microsoft (`vcruntime140.dll`, `vcruntime140_1.dll`),
redistribuible según los términos de Microsoft. Incluye pip, cuyas bibliotecas incluidas conservan
sus licencias en `site-packages/pip-*.dist-info/licenses/`. Los scripts de compilación están en el
repositorio del proyecto de compilación (github.com/astral-sh/python-build-standalone, etiqueta
20260924).

**Probado aquí:** Linux x86-64 (`./envelock`: claves, cifrado y fichero de identidad, y después el
fichero protegido ejecutado por el loader de `loader/`); Windows x64 con Wine (`envelock.cmd`, y el
`--selftest` del asistente con este Python) y de forma nativa en Windows 11 (2026-11-10: `envelock.cmd
new-project`, y el Python incluido informa de 3.13.15 con cryptography 50.0.2 y OpenSSL 3.5.8);
Linux ARM64 con qemu (claves y cifrado). macOS no se ejecutó.
