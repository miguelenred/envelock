# Binarios precompilados

[English](../../prebuilt/README.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Formas compiladas del loader de Envelock (Linux, Windows y macOS), del asistente (Linux y Windows), de las bibliotecas de Python que usan el encoder y el asistente, y un Python portátil listo para
ejecutar los comandos, de modo que no haya que compilar, descargar ni instalar nada. Su código fuente
está en este repositorio (`extension/` y [`third_party/`](THIRD-PARTY.md)); cómo compilarlos tú mismo:
[docs/BUILDING.md](BUILDING.md).

> **Los loaders y los asistentes son las compilaciones de la 1.2.0 (2026-11-29).** Los 21 loaders
> —seis para Linux x86-64, diez para Windows x64 y cinco para macOS en Apple silicon— y el asistente
> para macOS se compilaron a partir del código fuente de la 1.2.0 (tag `1.2.0`, commit `3796216`) con el
> workflow de publicación del repositorio (`.github/workflows/release.yml`, ejecución 46318816852) en los
> runners de GitHub, que pasó `tests/test_native.py` contra cada loader (0 fallos en todos) y atestó cada
> fichero con su procedencia de compilación. Son los mismos ficheros que los assets de la Release 1.2.0
> de GitHub que instala PIE, y cada uno indica a PHP la versión 1.2.0. Compruébalo con
> `gh attestation verify <fichero> --repo miguelenred/envelock`. Los asistentes de Linux y Windows se
> compilaron aquí a partir del mismo commit, el 2026-11-29. Las descripciones fechadas de más abajo
> documentan los métodos; `TEST-STATUS.md` contiene los registros de compilación y `SHA256SUMS`, los
> hashes de cada fichero.

Todos los ficheros están enumerados en `SHA256SUMS` (solo en la distribución completa). Compruébalo antes de usarlos:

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
| `loader/linux-x86_64/php-8.6-nts/envelock.so` | 8.6, no thread-safe | API20261112,NTS |
| `loader/windows-x64/php-8.2-nts/php_envelock.dll` | 8.2, NTS (VS16) | API20220829,NTS,VS16 |
| `loader/windows-x64/php-8.2-ts/php_envelock.dll` | 8.2, TS (VS16) | API20220829,TS,VS16 |
| `loader/windows-x64/php-8.3-nts/php_envelock.dll` | 8.3, NTS (VS16) | API20230831,NTS,VS16 |
| `loader/windows-x64/php-8.3-ts/php_envelock.dll` | 8.3, TS (VS16) | API20230831,TS,VS16 |
| `loader/windows-x64/php-8.4-nts/php_envelock.dll` | 8.4, NTS (VS17) | API20240924,NTS,VS17 |
| `loader/windows-x64/php-8.4-ts/php_envelock.dll` | 8.4, TS (VS17) | API20240924,TS,VS17 |
| `loader/windows-x64/php-8.5-nts/php_envelock.dll` | 8.5, NTS (VS17) | API20250925,NTS,VS17 |
| `loader/windows-x64/php-8.5-ts/php_envelock.dll` | 8.5, TS (VS17) | API20250925,TS,VS17 |
| `loader/windows-x64/php-8.6-nts/php_envelock.dll` | 8.6, NTS (VS18) | API20261112,NTS,VS18 |
| `loader/windows-x64/php-8.6-ts/php_envelock.dll` | 8.6, TS (VS18) | API20261112,TS,VS18 |
| `loader/macos-arm64/php-8.2-nts/envelock.so` | 8.2, no thread-safe | API20220829,NTS |
| `loader/macos-arm64/php-8.3-nts/envelock.so` | 8.3, no thread-safe | API20230831,NTS |
| `loader/macos-arm64/php-8.4-nts/envelock.so` | 8.4, no thread-safe | API20240924,NTS |
| `loader/macos-arm64/php-8.5-nts/envelock.so` | 8.5, no thread-safe | API20250925,NTS |
| `loader/macos-arm64/php-8.6-nts/envelock.so` | 8.6, no thread-safe | API20261112,NTS |

**Linux**

- **Requisitos:** Linux x86-64 con **glibc 2.28 o posterior** —Ubuntu 20.04+, Debian 11+,
  RHEL/AlmaLinux/Rocky/CloudLinux 8+, Amazon Linux 2023— y **ningún OpenSSL del sistema**: OpenSSL 3.5.9
  va enlazado dentro de cada loader (estático, con sus símbolos ocultos), así que convive con el OpenSSL
  que use PHP. No sirve para musl (Alpine) ni para ARM64 ([docs/HOSTING.md](HOSTING.md) §2.2).
- **Cómo se compilaron (2026-11-29, para la 1.2.0):** con `release.yml` en un contenedor AlmaLinux 8.10
  (gcc 8.5, glibc 2.28, fijado por digest) en los runners `ubuntu-24.04` de GitHub: `scripts/build-unix.sh`
  con `ENVELOCK_OPENSSL_STATIC` (OpenSSL 3.5.9 compilado desde su tarball oficial, SHA-256 comprobado) y
  `ENVELOCK_MAX_GLIBC=2.28`, contra PHP 8.2.36, 8.3.37, 8.4.28 (NTS y ZTS), 8.5.13 y 8.6.0 compilados
  desde los tarballs de php.net (SHA-256 comprobado): la «compilación portable» de
  [PLATAFORMAS](PLATAFORMAS.md). Medido en cada uno: solo necesita `libc.so.6`, `libdl.so.2` y `libpthread.so.0` (el ZTS también el cargador dinámico), como mucho GLIBC_2.25, exporta solo `get_module` (más las marcas `__bss_start`/`_edata`/`_end` del enlazador), y lleva la versión 1.2.0 y ninguna ruta de la máquina de compilación. Los conjuntos de la 1.1.1 y anteriores se compilaron
  igual aquí, en AlmaLinux 8.10 bajo WSL1; un conjunto compilado en Ubuntu 24.04 antes del 2026-11-11
  necesitaba glibc 2.38 y el OpenSSL 3 del sistema (HOST-2).
- **Cómo se probaron:** en el mismo job, `tests/test_native.py` contra cada loader compilado, con una
  identidad creada para el job y descartada con el runner: 988 superados, 54 omitidos y 0 fallidos en cada uno. Los conjuntos anteriores también
  se probaron en Ubuntu 24.04 con su propio PHP y OpenSSL, junto al OpenSSL 1.1.1k del sistema en el
  mismo proceso de PHP, y con peticiones reales de PHP-FPM (`TEST-STATUS.md`).
  Instalación: [MANUAL](MANUAL.md) §10, o `pie install miguelenred/envelock`.

**Windows x64**

- **Requisitos:** PHP para Windows x64 de esa versión y thread safety (las compilaciones oficiales de
  php.net, o cualquiera compilada con la misma generación de Visual Studio: VS16, VS17 o VS18). La DLL
  usa solo lo que ese PHP ya incluye: `php8.dll`/`php8ts.dll`, su OpenSSL `libcrypto-3-x64.dll` (OpenSSL 3; `libcrypto-4-x64.dll`, OpenSSL 4, con PHP 8.6) y el
  runtime de Visual C++ (medido en la tabla de importaciones de cada DLL; [docs/HOSTING.md](HOSTING.md)
  §2.1). Instalación: [MANUAL](MANUAL.md) §11.
- **Cómo se compilaron y probaron (2026-11-29, para la 1.2.0):** con `release.yml`, usando
  `scripts/build-windows.ps1` y el `php/php-windows-builder` oficial fijado en el commit `5f63433`
  (PHP SDK 2.8.4): PHP 8.2–8.5 en los runners `windows-2022` de GitHub (Visual Studio 2022; MSVC 14.29
  para VS16 y 14.44 para VS17), y PHP 8.6 en `windows-2025` (Visual Studio 2026; MSVC 14.52 para VS18),
  cada una contra el paquete de desarrollo de php.net de su versión y el OpenSSL que aporta el builder
  (3.0.22 para 8.2–8.4, 3.5.9 para 8.5 y 4.0.3 para 8.6). Opciones de `config.w32`: `/guard:cf`,
  `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/CETCOMPAT`. Después, cada DLL pasó
  `tests/test_native.py` en el mismo job contra el PHP oficial de su versión y thread safety, con una
  identidad creada para el job: 966 superados, 76 omitidos y 0 fallidos en cada una. Después se comprobó aquí cada DLL: su atestación y el hash que indicó el job, `get_module` como única exportación, la versión 1.2.0 y ninguna ruta de la máquina de compilación dentro, y DYNAMICBASE, HIGHENTROPYVA, NXCOMPAT y CFG activados en su cabecera PE. Las DLL TS solo admiten código fuente
  (la capa de bytecode es solo NTS, ENV-2026-03); el builder rechaza una DLL que contenga una ruta de la
  máquina de compilación.
- **Conjuntos anteriores:** la 1.1.1, con la misma CI (`windows-2022`, 966 superados, 76 omitidos y 0
  fallidos cada una); la 1.1.0 y anteriores, compiladas de forma nativa en Windows 11 con el mismo
  script (964 superados, 77 omitidos y 0 fallidos en las ocho), donde una aplicación pequeña empaquetada
  como código fuente y como bytecode, y aplicaciones reales de Laravel 13.40 y Symfony 8.1 (bytecode),
  dieron respuestas idénticas byte a byte a las de las aplicaciones en claro, y se ejercitó la protección
  SEH del deserializador con compilaciones solo para tests (BC-1). Detalles: `TEST-STATUS.md`.

**macOS en Apple silicon**

- **Requisitos:** macOS 13 o posterior en Apple silicon (arm64) y un PHP NTS de esa versión menor (el
  `php` de Homebrew, o uno compilado desde el código fuente de php.net); **nada más**: OpenSSL 3.5.9 va
  enlazado dentro de cada loader, así que no hace falta el `openssl@3` de Homebrew. No sirve para Mac
  Intel ni para un PHP ZTS (compílalo: [docs/PLATAFORMAS.md](PLATAFORMAS.md)). Instalación:
  [MANUAL](MANUAL.md) §12, o `pie install miguelenred/envelock`.
- **Cómo se compilaron (2026-11-29, para la 1.2.0):** con `release.yml` en los runners `macos-15` de
  GitHub, con el clang de Xcode y `MACOSX_DEPLOYMENT_TARGET=13.0`: `scripts/build-unix.sh` con
  `ENVELOCK_OPENSSL_STATIC` (OpenSSL 3.5.9 desde su tarball oficial, SHA-256 comprobado) contra PHP
  8.2.36, 8.3.37, 8.4.28, 8.5.13 y 8.6.0 compilados desde los tarballs de php.net. El script rechaza un
  módulo que enlace un OpenSSL externo (comprobado con `otool -L`) o que exporte algo distinto de
  `get_module`.
- **Cómo se probaron:** en el mismo job, `tests/test_native.py` contra cada loader compilado, con una
  identidad creada para el job: 983 superados, 59 omitidos y 0 fallidos en cada uno. **Probados solo en la CI**: los autores no los han ejecutado
  en un Mac real.
- **Sin notarizar.** Solo llevan la firma ad hoc del enlazador. `pie install` descarga el loader sin la
  marca de cuarentena; una copia descargada con un navegador la lleva, y Gatekeeper se niega a cargarla
  hasta que se quita la marca (comprueba antes su hash):
  [docs/PLATAFORMAS.md](PLATAFORMAS.md#firma-cuarentena-y-la-excepción-de-gatekeeper).

## Ejecutables del asistente (`assistant/`)

| Fichero | Sistema |
|---|---|
| `assistant/linux-x86_64/envelock-assistant` | Linux x86-64, glibc 2.28+ (medido sobre todo lo que incluye), con una sesión de escritorio; del sistema solo necesita glibc y `libxcb.so.1` (presente en cualquier escritorio X11/XWayland) |
| `assistant/windows-x64/envelock-assistant.exe` | Windows 10/11 x64 |

Autocontenidos (Python, Tkinter y cryptography dentro), compilados con PyInstaller 6.22.3 a partir de
`gui/envelock-assistant.spec`, con el propio PyInstaller instalado solo desde su fichero de bloqueo con
hashes (`scripts/pyinstaller-<SO>-<arquitectura>.lock`; docs/BUILDING.md §5). En Linux haz el fichero
ejecutable (`chmod +x`) si tu copia perdió el bit; en Windows haz doble clic; en macOS abre la app (no está
notarizada: la primera vez, clic derecho → *Abrir*, o quita la marca de cuarentena como en
[docs/PLATAFORMAS.md](PLATAFORMAS.md#firma-cuarentena-y-la-excepción-de-gatekeeper)). Uso:
[docs/ASSISTANT.md](ASSISTANT.md). Los tres (con la app de macOS de abajo) se compilaron el 2026-11-29 a partir del código fuente de la
1.2.0 (commit `3796216`); el encoder, la capa de acciones y el analizador de PHP incluido que lleva cada
uno son idénticos byte a byte a ese código fuente.

- **Windows:** compilado de forma nativa en Windows 11 x64 con el CPython 3.12.10 de python.org,
  PyInstaller 6.22.3 y cryptography 50.0.2 (el exe incluye su runtime de Visual C++). Pasó `--selftest`
  y `--e2e` (claves, cifrado, la descarga de PHP y el analizador de PHP incluido ejecutado con el PHP 8.3
  oficial); ninguna de sus 1594 entradas incluidas contiene una ruta de la máquina de compilación.
- **Linux:** compilado en AlmaLinux 8.10 (glibc 2.28) bajo WSL1 con su CPython 3.12.15 y Tk 8.6, en un
  entorno virtual nuevo, así que funciona en los mismos sistemas que los loaders portables: entre sus 67
  ficheros ELF incluidos necesita como mucho GLIBC_2.28, y del sistema solo glibc (`libc`, `libm`,
  `libdl`, `libpthread`, `libutil`, el cargador dinámico) y `libxcb.so.1`. Pasó `--selftest` (con una
  pantalla X virtual) y `--e2e` con PHP 8.4; ningún fichero incluido contiene la carpeta de compilación.
- **macOS** (no está en esta carpeta: es un asset de la Release de GitHub,
  `envelock-assistant-1.2.0-macos-arm64.zip`, con `Envelock Assistant.app` comprimida con `ditto`; abre el
  zip en el Finder): compilado con `release.yml` (job `assistant-macos`, ejecución 46318816852) en los
  runners `macos-15` de GitHub con CPython 3.12 y `MACOSX_DEPLOYMENT_TARGET=13.0`, y arrancado allí una
  vez con `--selftest`; atestado como los loaders. Sin firma de desarrollador ni notarización; **probado solo en la
  CI**.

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
