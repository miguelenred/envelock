# Compilar desde el código fuente: bibliotecas y ejecutables

[English](../BUILDING.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

**El inventario depende de la distribución.** El código fuente del loader, del encoder y del asistente
de Envelock está siempre presente, igual que el parser de PHP incluido en `third_party/`. La
distribución **completa** incluye además, bajo `prebuilt/` (todo ello listado en
`prebuilt/SHA256SUMS`), los 21 loaders precompilados (los seis `.so` de Linux x86-64, las diez `.dll`
de Windows x64 y los cinco `.so` de macOS arm64 que se listan más abajo), los ejecutables del asistente
para Linux y Windows (la app de macOS solo es un asset de la Release de GitHub), las distribuciones
portables de Python y el conjunto de wheels de Python. La
distribución **solo de código fuente** no incluye ninguno de esos artefactos precompilados. Ninguna de
las dos distribuciones incluye los árboles de código fuente originales de Python, OpenSSL y las
dependencias de Python.
Consulta [third_party/README.md](THIRD-PARTY.md) y [prebuilt/README.md](PREBUILT.md).

Instala las herramientas de compilación y las dependencias para el destino, incluidos Python 3.10+ y
`python -m pip install --require-hashes -r requirements.lock`. Para el loader de PHP, usa las
herramientas de desarrollo de PHP correspondientes, un compilador de C y las bibliotecas de desarrollo
de OpenSSL (sección 2); para la GUI hacen falta también Tkinter y PyInstaller (sección 5).
`build-gui.sh` recurre a los requisitos fijados por hash cuando no existe una carpeta de wheels
adecuada, e instala siempre PyInstaller desde su fichero de bloqueo con hashes por sistema
(`scripts/pyinstaller-<OS>-<arch>.lock`); sin él, el script se detiene
(`ENVELOCK_ALLOW_UNHASHED_BUILD_TOOLS=1` solo permite una compilación de usar y tirar).

**Recetas históricas más abajo:** las secciones 3, 4 y 6 se refieren a árboles de código fuente y
conjuntos de wheels que no están en esta copia del repositorio; obtenlos y verifícalos de forma
independiente antes de intentar esas recetas. Las afirmaciones anteriores sobre artefactos o tests
describen entornos históricos, no el inventario actual ni una certificación multiplataforma actual.
Consulta [VERIFICACION.md](VERIFICACION.md) y la hoja de ruta para ver evidencias actuales y acotadas.

## 1. Antes de empezar

Trabaja sobre una copia: la compilación escribe `build/`, `target/` y carpetas similares junto al
código fuente.

```bash
mkdir -p ~/envelock-build && cd ~/envelock-build
cp -a /path/to/envelock/third_party/. .
```

```powershell
New-Item -ItemType Directory C:\envelock-build | Out-Null; Set-Location C:\envelock-build
Copy-Item -Recurse C:\path\to\envelock\third_party\* .
```

## 2. Loader de PHP

Se compila una vez por **sistema operativo + CPU + versión menor de PHP + seguridad de hilos
(NTS/ZTS)**; el binario no contiene claves. Las recetas completas están en
[PLATAFORMAS.md](PLATAFORMAS.md); en resumen:

- **Linux / macOS** — instala el paquete de desarrollo de PHP (`php-dev`), las cabeceras de OpenSSL 3
  (`libssl-dev`), `autoconf`, `make`, `pkg-config` y un compilador de C, y después:

  ```bash
  bash scripts/build-unix.sh release/linux-php84/envelock.so
  # otro PHP: selecciona sus tres herramientas
  PHP=/opt/php-8.5/bin/php PHPIZE=/opt/php-8.5/bin/phpize PHP_CONFIG=/opt/php-8.5/bin/php-config \
    bash scripts/build-unix.sh release/linux-php85/envelock.so
  ```

  El script compila con flags de endurecimiento (hardening), elimina los símbolos y carga el resultado
  en ese PHP.

  Después, ejecuta la batería completa contra tu binario:
  `ENVELOCK_TEST_EXTENSION=$PWD/release/linux-php85/envelock.so ENVELOCK_TEST_OWNER=owner.json ENVELOCK_TEST_RECIPIENT=recipient.json python -m pytest tests/test_native.py`
  (con claves desechables sin cifrar creadas con `init-owner --no-encrypt` / `init-recipient --no-encrypt`).

- **FreeBSD — a mano, SIN probar.** No hay loader precompilado para FreeBSD ni compilación de FreeBSD
  en CI (GitHub no tiene máquinas FreeBSD, y una acción de terceros con una máquina virtual dentro del
  sistema que compila los binarios de las versiones no compensaba su riesgo para esta demanda). El
  código del loader solo usa interfaces POSIX, así que debería compilar; nadie ha pasado la batería de
  pruebas sobre él, así que valida tú el resultado. Como root, con la versión de PHP que sirvas (aquí
  8.4):

  ```sh
  pkg install php84 autoconf pkgconf gmake      # phpize y php-config vienen con php84; OpenSSL 3 está en el sistema base
  cd extension && phpize && ./configure --enable-envelock && gmake
  php -d extension="$PWD/modules/envelock.so" -r 'echo phpversion("envelock"), PHP_EOL;'
  ```

  Después pasa la batería como arriba (`python -m pytest tests/test_native.py` con
  `ENVELOCK_TEST_EXTENSION`) y quédate con el loader solo si la supera. Límite conocido: una licencia
  vinculada a la **máquina** se rechaza en FreeBSD (la huella solo lee fuentes de Linux, Windows y
  macOS); las licencias vinculadas a una caducidad, un dominio o direcciones IP funcionan.

  **Seguridad — nunca actives las funciones de PoC de bytecode en una compilación para servidor.**
  Están controladas por flags explícitos de `./configure`, no por una variable de entorno
  (ENV-2026-02): `--enable-envelock-bcemit` compila el emisor `envelock_bc_emit`, y
  `--enable-envelock-bcrun-unsafe` compila el ejecutor `envelock_bc_run` (que deserializa bytes del
  llamante mediante el deserializador de OPcache — una superficie de RCE, de ahí `-unsafe`). En
  Windows, la misma separación está en `config.w32`
  (`--enable-envelock-bcemit` / `--enable-envelock-bcrun-unsafe`). Una compilación normal no pasa
  ninguno de los dos flags, así que los loaders de producción no exponen ninguna de las dos funciones;
  además, `scripts/build-unix.sh` comprueba su ausencia en tiempo de compilación. Solo
  `tests/test_native.py` compila con estos flags (elimina del entorno cualquier `ENVELOCK_BCPOC`
  residual, que el código fuente ya no lee); el encoder llama a un emisor precompilado y nunca compila
  un loader por sí mismo.

  La capa de bytecode (objetivo O1) añade una entrada: `extension/opcache/<phpmm>/` contiene el código
  de persistencia de Zend OPcache adaptado a Envelock, y `config.m4` elige el directorio que
  corresponde al PHP que se compila. Hoy se generan capas para 8.2, 8.3, 8.4, 8.5 y 8.6. Los ficheros están
  en el repositorio, así que una compilación normal no necesita nada más; para soportar una versión
  nueva de PHP, genera su capa a partir del código fuente de esa versión — los paquetes `-dev` **no**
  incluyen `ext/opcache/`, así que antes descomprime el `php-<version>.tar.gz` correspondiente de
  php.net:

  ```bash
  python3 extension/opcache/gen_persist.py /path/to/php-8.7.0 8.7
  ```

  El resultado es el recorrido de OPcache sin endurecer: porta el endurecimiento de la capa más
  reciente (como se hizo `php86` a partir de `php85`) y no lo publiques hasta que pase
  `scripts/check_bc_layers.py`; el script se niega a sobrescribir una capa existente sin `--force`.
- **Windows, en Windows** (así se compilan las DLL de `prebuilt/loader/windows-x64/`) — Visual Studio
  con el conjunto de herramientas de tu versión de PHP y el `php-windows-builder` oficial, y después
  `.\scripts\build-windows.ps1 -PhpVersion '8.4' -ThreadSafety nts -OutputDirectory release\windows-php84-nts`
  (detalles y requisitos en PLATAFORMAS.md, *Windows*). Para la 1.2.0, las diez DLL las compila así
  `.github/workflows/release.yml` en los runners de GitHub con el builder oficial fijado: VS16 para
  PHP 8.2/8.3 y VS17 para 8.4/8.5 en `windows-2022`, VS18 (Visual Studio 2026) para 8.6 en
  `windows-2025`. El conjunto de la 1.1.0 se compiló así en Windows 11 x64 con Visual Studio Build
  Tools 2022 17.14 (MSVC 14.29 / v142 para PHP 8.2 y 8.3, MSVC 14.44 / v143 para 8.4 y 8.5, Windows SDK
  10.0.19041), `BuildPhpExtension` 1.9.0 de la PowerShell Gallery y el PHP SDK 2.8.1 que este descarga. Indica `-Owner`/`-Recipient`
  (ficheros de clave desechables y privados) para ejecutar `tests/test_native.py` contra la nueva DLL
  como parte de la compilación. El script rechaza una DLL que exponga las funciones de
  emisión/ejecución de bytecode o que incruste una ruta de la máquina de compilación (perfil de
  usuario, carpeta de compilación en TEMP, carpeta del código fuente).
- **Windows, desde Linux bajo Wine** (así se compilaron las DLL de las versiones preliminares
  anteriores de la 1.0.0; se conserva como referencia).
  Necesita `wine` y `script` (util-linux). Entradas, cada una comprobada como se indica:
  1. El compilador y el SDK de Microsoft de nuget.org (paquetes firmados de Microsoft; SHA-512 según
     figura en el catálogo de NuGet): `VisualCppTools.Community.VS2017Layout` 14.11.25547
     (`qCvT3Fqskcj5jmu1M5TLS+fm02lry/Qq3C62/pxlsXHB1z1FNVPHuvcHeuqLNNsapN2VqCtJqOrdObP2PjwwAQ==`),
     `Microsoft.Windows.SDK.CPP` 10.0.22000.196
     (`+oA+2mYGdnMhOD59TBkdGkJMipZSthBGQUUOO8xt27eOk8ZIoGQayqmwthVy0mclLiMwB+1Hne3wUNuaT0AfIg==`)
     y `Microsoft.Windows.SDK.CPP.x64` 10.0.22000.196
     (`1nuJEUSYsj201IdvanA3Bj0KpWWHHIyDwW9vGiAKBy8cBAixzl0wGQZAj86Po0Mi74kamVZpE/L+88iCPPgiNA==`).
     Un `.nupkg` es un zip: extrae cada uno.
  2. PHP para Windows y su paquete de desarrollo para cada versión y modo de seguridad de hilos
     (`php-<v>[-nts]-Win32-vs16|vs17-x64.zip`, `php-devel-pack-<v>[-nts]-Win32-…-x64.zip`) de
     php.net, o de una compilación de las mismas fuentes oficiales (la 1.0.0 usó
     github.com/shivammathur/php-builder-windows, cuyas compilaciones diarias cambian de hash; el
     SHA-256 de los 16 ficheros usados está registrado en `docs/VERIFICACION.md`). Extrae ambos.
  3. Cabeceras de OpenSSL 3.0.22 configuradas para Windows x64: a partir del
     `openssl-3.0.22.tar.gz` oficial (SHA-256 `67ebca7e50d17383028045486653492195b83db95f8558709701bb47b5c1ef81`),
     ejecuta `perl Configure mingw64 no-asm` (OpenSSL rechaza el destino MSVC desde un Perl de Linux;
     mingw64 tiene el mismo modelo de tipos de Windows x64), genera las cabeceras con
     `for f in include/openssl/*.h.in; do perl -I. -Mconfigdata util/dofile.pl -oMakefile "$f" > "${f%.in}"; done`
     y fija la macro de sistema del destino MSVC:
     `sed -i 's/#  define OPENSSL_SYS_MINGW64 1/#  define OPENSSL_SYS_WIN64A 1/' include/openssl/configuration.h`.

  Después, para cada DLL:

  ```bash
  export WINEPREFIX="$HOME/.envelock-wine"
  MSVC=<VS2017Layout>/lib/native WINSDK=<SDK.CPP>/c WINSDK64=<SDK.CPP.x64>/c \
  OPENSSL=<openssl-3.0.22>/include PHPDEV=<php-devel-pack folder> PHPZIP=<PHP folder> \
    bash scripts/build-windows-wine.sh nts prebuilt/loader/windows-x64/php-8.4-nts/php_envelock.dll
  ```

  Para probarla, ejecuta la batería nativa contra ella con ese PHP de Windows bajo Wine: copia un
  `vcruntime140.dll`/`vcruntime140_1.dll` reciente, procedente de un runtime de Windows de confianza
  obtenido por separado, junto a `php.exe`, crea un envoltorio `php` que ejecute
  `WINEDLLOVERRIDES="vcruntime140,vcruntime140_1=n" wine <PHP>/php.exe -d extension_dir=<PHP>/ext "$@"`,
  ponlo el primero en el `PATH` y ejecuta
  `ENVELOCK_TEST_EXTENSION=<dll> ENVELOCK_TEST_OWNER=owner.json ENVELOCK_TEST_RECIPIENT=recipient.json python -m pytest tests/test_native.py`.
  Los tests adaptan lo que esperan (mensajes de permisos, rutas) al PHP con el que se ejecutan.

*Compilado para la 1.2.0:* los 21 loaders de `prebuilt/loader/` (que también son los assets de PIE de la
Release de GitHub) los compila y los prueba `.github/workflows/release.yml` en los runners de GitHub;
cada uno pasa por `tests/test_native.py` contra su PHP con una identidad desechable, y se atesta
(`gh attestation verify`): seis de Linux x86-64 (PHP 8.2, 8.3, 8.4, 8.5, 8.6 NTS y 8.4 ZTS;
compilaciones portables en un contenedor AlmaLinux 8.10, gcc 8.5, glibc 2.28, OpenSSL 3.5.9 estático,
PHP 8.2.36/8.3.37/8.4.28/8.5.13/8.6.0 de los tarballs de php.net), diez DLL de Windows x64 (PHP 8.2–8.6,
NTS y TS; compiladores como arriba) y cinco de macOS arm64 (PHP 8.2–8.6 NTS; runners `macos-15`, el
clang de Xcode, `MACOSX_DEPLOYMENT_TARGET=13.0`, PHP de los tarballs de php.net, OpenSSL 3.5.9
estático). Los autores no han ejecutado los loaders de macOS en un Mac real; recetas en PLATAFORMAS.md.

*Ejecutado para la 1.1.1 (histórico):* los cinco loaders de Linux x86-64 de la 1.1.1 (PHP 8.2, 8.3,
8.4 NTS/ZTS, 8.5) fueron compilaciones portables hechas el 2026-11-19 en AlmaLinux 8 con
`build-unix.sh`, `ENVELOCK_OPENSSL_STATIC` y `ENVELOCK_MAX_GLIBC=2.28` (PLATAFORMAS.md, "Compilación
portable"): glibc 2.28+ y sin necesidad de OpenSSL del sistema; cada uno pasó `tests/test_native.py`
con 0 fallidos (`TEST-STATUS.md`). Las ocho DLL de Windows x64 de la 1.1.1 (8.2–8.5, NTS y TS) las
compiló con `build-windows.ps1` la CI de GitHub del repositorio (job `windows` de `checks.yml`, runners
`windows-2022` de GitHub) a partir del código fuente de la 1.1.1, y pasaron allí `tests/test_native.py`
con 966 superados y 0 fallidos cada una; el conjunto de la 1.1.0 se compiló de forma nativa en
Windows 11 (964 superados y 0 fallidos cada una), y los conjuntos anteriores, con compilación cruzada
mediante `build-windows-wine.sh`. Los ejecutables del asistente de Linux y macOS se compilan con
`build-gui.sh`, y el de Windows con la receta de PowerShell de la sección 5 (la spec lista los imports
ocultos que necesita el código incluido; un test mantiene la lista completa). *No ejecutado en la
1.1.1:* macOS (desde la 1.2.0 lo compila y lo prueba la CI, ver arriba; PLATAFORMAS.md explica cómo
compilar, firmar y notarizar en un Mac).

## 3. OpenSSL 4.0.3

Solo se necesita para compilar cryptography por tu cuenta (el loader no lo necesita: usa OpenSSL 3 o
posterior — enlazado estáticamente en los loaders precompilados de Linux y macOS, el libcrypto del PHP
oficial en Windows, OpenSSL 4 para PHP 8.6). Se compila como bibliotecas estáticas, que es como lo
incluyen las wheels oficiales de cryptography.

**Linux / macOS** (compilador de C, `make`, Perl):

```bash
cd ~/envelock-build/openssl-4.0.3
./Configure --prefix="$HOME/openssl-4.0.3" --libdir=lib no-shared no-tests
make -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)"
make install_sw
"$HOME/openssl-4.0.3/bin/openssl" version          # OpenSSL 4.0.3 ...
```

**Windows** ("x64 Native Tools Command Prompt" de Visual Studio, Strawberry Perl y NASM en el PATH):

```bat
cd C:\envelock-build\openssl-4.0.3
perl Configure VC-WIN64A no-shared no-tests --prefix=C:\openssl-4.0.3
nmake
nmake install_sw
```

*Ejecutado para la 1.0.0:* Linux x86-64 (Ubuntu 24.04, gcc 13.3, Perl 5.38). *No ejecutado:* macOS,
Windows.

## 4. cryptography, cffi, pycparser y typing_extensions (sin conexión)

cryptography es Rust + Python. Sus 32 crates de Rust ya están en
`cryptography-50.0.2/vendor/`, y `cryptography-50.0.2/.cargo/config.toml` hace que cargo los use y
nunca acceda a la red. pip se ejecuta con `--no-index`, así que tampoco se descarga nada.

Requisitos: Rust 1.83+ (`rustc --version`), un compilador de C, Python 3.10+ con cabeceras
(`python3-dev`) y, en Linux, `libffi-dev` (Windows usa la libffi incluida en cffi). Con Python 3.10,
usa `pycparser-3.11` en lugar de `pycparser-3.12` y compila también `typing_extensions-4.16.0`
(cryptography solo lo necesita por debajo de 3.11). Las herramientas de compilación están fijadas en
las versiones usadas para la 1.0.0; `--no-build-isolation` significa que pip no las instala ni las
comprueba por sí mismo.

**Linux / macOS:**

```bash
cd ~/envelock-build
python3 -m venv .venv-build && source .venv-build/bin/activate   # maturin must be on PATH
python -m pip install maturin==1.15.0 setuptools==84.2.1 flit_core==3.12.0   # build tools (PyPI or a mirror)
PYCPARSER=pycparser-3.12          # Python 3.10: pycparser-3.11, and run the two typing_extensions lines
pip wheel --no-index --no-build-isolation --no-deps -w wheels ./$PYCPARSER
pip install --no-index wheels/pycparser-*.whl
# Solo con Python 3.10:
# pip wheel --no-index --no-build-isolation --no-deps -w wheels ./typing_extensions-4.16.0
# pip install --no-index wheels/typing_extensions-*.whl
pip wheel --no-index --no-build-isolation --no-deps -w wheels ./cffi-2.1.1
pip install --no-index wheels/cffi-*.whl
OPENSSL_DIR="$HOME/openssl-4.0.3" OPENSSL_STATIC=1 \
  pip wheel --no-index --no-build-isolation --no-deps -w wheels ./cryptography-50.0.2
pip install --no-index wheels/cryptography-*.whl
python -c "from cryptography.hazmat.backends.openssl.backend import backend as b; print(b.openssl_version_text())"
```

**Windows (PowerShell):**

```powershell
cd C:\envelock-build
py -3 -m venv .venv-build; .\.venv-build\Scripts\Activate.ps1
python -m pip install maturin==1.15.0 setuptools==84.2.1 flit_core==3.12.0
$pycparser = 'pycparser-3.12'     # Python 3.10: 'pycparser-3.11', and run the two typing_extensions lines
pip wheel --no-index --no-build-isolation --no-deps -w wheels .\$pycparser
pip install --no-index (Get-ChildItem wheels\pycparser-*.whl)
# Solo con Python 3.10:
# pip wheel --no-index --no-build-isolation --no-deps -w wheels .\typing_extensions-4.16.0
# pip install --no-index (Get-ChildItem wheels\typing_extensions-*.whl)
pip wheel --no-index --no-build-isolation --no-deps -w wheels .\cffi-2.1.1
pip install --no-index (Get-ChildItem wheels\cffi-*.whl)
$env:OPENSSL_DIR = 'C:\openssl-4.0.3'; $env:OPENSSL_STATIC = '1'
pip wheel --no-index --no-build-isolation --no-deps -w wheels .\cryptography-50.0.2
pip install --no-index (Get-ChildItem wheels\cryptography-*.whl)
```

Las wheels de `wheels/` pueden instalarse después en otras máquinas del mismo sistema, o usarlas el
encoder y la compilación del asistente (sección 5).

*Ejecutado para la 1.0.0:* Linux x86-64 con la red desactivada — cryptography se compiló en 72 s,
indica `OpenSSL 4.0.3`, y los tests del encoder, del endurecimiento y del asistente pasaron con él (151
en aquella compilación del 29 de octubre; los tests añadidos en la ronda de revisión del 31 de octubre
se ejecutan con la cadena de herramientas estándar, ver `VERIFICACION.md`); typing_extensions también
se compila sin conexión (con Python 3.12, así que la ruta de Python 3.10 en sí no se ejecutó).
*No ejecutado:* macOS, Windows. En un Mac Intel, esta sección es la forma de obtener cryptography
50.0.2 (no hay ninguna wheel oficial para él).

## 5. Ejecutables del asistente

Un ejecutable de ventana autocontenido por sistema operativo, con Python y cryptography dentro
(PyInstaller no hace compilación cruzada); en macOS es un paquete de aplicación,
`dist/Envelock Assistant.app`. La receta es `gui/envelock-assistant.spec`. Usa un Python con Tkinter:
los instaladores de python.org para Windows y macOS lo incluyen; en Linux, instala `python3-tk`.

**Linux / macOS:**

```bash
python3 -m venv .venv-gui
bash scripts/build-gui.sh .venv-gui/bin/python
./dist/envelock-assistant --selftest
./dist/envelock-assistant --e2e /tmp/envelock-e2e      # keys, encryption and PHP download, no window
```

En macOS, ejecuta en su lugar `"dist/Envelock Assistant.app/Contents/MacOS/envelock-assistant" --selftest`.

`build-gui.sh` instala cryptography desde `prebuilt/python-wheels/` cuando hay allí una carpeta para
el sistema (Linux x86-64/ARM64, macOS Apple silicon), y si no, desde PyPI comprobándolo contra
`requirements.lock`, además de PyInstaller 6.22.3 desde `scripts/pyinstaller-<OS>-<arch>.lock`. Para
usar un cryptography que hayas compilado tú, instala antes tu wheel en `.venv-gui`.

**Ficheros de bloqueo de las herramientas de compilación.** El código de PyInstaller va dentro del
ejecutable que maneja tus claves de firma, así que solo se instala comprobando el SHA-256 de cada wheel:
`scripts/pyinstaller-Linux-x86_64.lock`, `-Windows-AMD64.lock` y `-Darwin-arm64.lock` (PyInstaller
publica un wheel distinto por plataforma, y sus dependencias cambian: `pefile` y `pywin32-ctypes` en
Windows, `macholib` en macOS). Sin el fichero de su plataforma, `build-gui.sh` se detiene
(`ENVELOCK_ALLOW_UNHASHED_BUILD_TOOLS=1` permite una compilación de usar y tirar, nunca una para claves
reales). Para actualizar PyInstaller, descarga sus wheels para cada plataforma, por ejemplo
`pip download pyinstaller==<versión> --platform manylinux2014_x86_64 --python-version 3.12
--only-binary=:all: -d wheels/`, quédate solo con las dependencias de esa plataforma y escribe en el
fichero cada `nombre==versión --hash=sha256:<sha256 del wheel>`; después recompila y ejecuta
`--selftest`.

**Windows (PowerShell, desde la raíz del repositorio):**

```powershell
py -3 -m venv .venv-gui
.\.venv-gui\Scripts\python -m pip install --require-hashes -r requirements.lock
.\.venv-gui\Scripts\python -m pip install --require-hashes -r scripts\pyinstaller-Windows-AMD64.lock
.\.venv-gui\Scripts\python -m PyInstaller --clean --noconfirm --distpath dist gui\envelock-assistant.spec
.\dist\envelock-assistant.exe --selftest
```

**Ejecutable de Windows desde Linux, bajo Wine** (necesita `wine`, y `xvfb-run` para probarlo sin
pantalla). El instalador de python.org no funciona bien bajo Wine, así que usa un CPython portable de
Windows con Tkinter, p. ej. la compilación `x86_64-pc-windows-msvc-install_only` de
python-build-standalone (el Python de Windows elegido y su runtime de Visual C++ deben ser compatibles
con el sistema de destino y con el ejecutable de PHP que ejecutes). Obtenlo por separado; esta copia
del repositorio no incluye ningún Python de Windows ni ningún ejecutable del asistente.

```bash
# de https://github.com/astral-sh/python-build-standalone/releases (etiqueta 20260924)
export WINEPREFIX="$HOME/.envelock-wine"
mkdir -p "$HOME/winpython"
tar xzf cpython-3.13.15+20260924-x86_64-pc-windows-msvc-install_only_stripped.tar.gz -C "$HOME/winpython"
WINPY="$HOME/winpython/python/python.exe"
# "script" da a Wine un terminal; sin él, Python puede fallar al arrancar con "Invalid handle".
script -qefc "wine $WINPY -m pip install --require-hashes -r requirements.lock" /dev/null
script -qefc "wine $WINPY -m pip install --require-hashes -r scripts/pyinstaller-Windows-AMD64.lock" /dev/null
script -qefc "wine $WINPY -m PyInstaller --clean --noconfirm --distpath dist/win gui/envelock-assistant.spec" /dev/null
xvfb-run script -qefc "wine dist/win/envelock-assistant.exe --selftest" /dev/null
```

*Compilado para la 1.2.0:* los ejecutables de Linux y Windows de `prebuilt/assistant/`, el 2026-11-29 a
partir del código fuente de la 1.2.0 (commit `3796216`). El de Windows, de forma nativa, con el CPython
3.12.10 de python.org, PyInstaller 6.22.3 desde `scripts/pyinstaller-Windows-AMD64.lock` y cryptography
50.0.2, superando `--selftest` y `--e2e`; el de Linux, en AlmaLinux 8.10 (WSL1) con CPython 3.12.15 en
un entorno virtual nuevo y PyInstaller 6.22.3 desde `scripts/pyinstaller-Linux-x86_64.lock`, superando
`--selftest` bajo una pantalla virtual (Xvfb) y `--e2e`, con como máximo GLIBC_2.28 en sus 67 ficheros
ELF incluidos y nada del sistema salvo glibc y `libxcb.so.1`.

*Compilado para la 1.2.0:* la aplicación de macOS, `Envelock Assistant.app` (Apple silicon, macOS 13+),
por el job `assistant-macos` de `.github/workflows/release.yml` en un runner `macos-15`, con PyInstaller
desde su fichero de bloqueo con hashes `scripts/pyinstaller-Darwin-arm64.lock`, arrancada allí una vez con
`--selftest` y publicada como `envelock-assistant-1.2.0-macos-arm64.zip` (un asset de la Release de GitHub; el
guardián de la release limita `prebuilt/assistant/` a los dos ejecutables de un solo fichero). No está firmada con una identidad de
desarrollador ni notarizada: ábrela la primera vez con clic derecho → Abrir, o quita la marca de
cuarentena con `xattr -dr com.apple.quarantine "Envelock Assistant.app"`. Los autores no la han ejecutado
en un Mac real.

*Ejecutado para la 1.1.1 (histórico):* el ejecutable de Windows de forma nativa en Windows 11
(2026-11-19, CPython 3.12.10, PyInstaller 6.22.3, cryptography 50.0.2, a partir del código fuente de la
1.1.1), superando `--selftest` y `--e2e` con el PHP 8.4.27 NTS oficial; el ejecutable de Linux con
PyInstaller y esta spec en AlmaLinux 8 (2026-11-19, CPython 3.12.15, Tk 8.6, como máximo GLIBC_2.28 en
todo lo que incluye), superando `--selftest` bajo una pantalla virtual (Xvfb) y `--e2e` con PHP 8.4.27
(`TEST-STATUS.md`). Los ejecutables de la 1.1.0 se compilaron de la misma forma el 2026-11-16/17.
*No ejecutado en la 1.1.1:* macOS.

## 6. Python portable

La distribución **completa** incluye un Python portable bajo `prebuilt/python/` (Windows x64, Linux
x86-64 y ARM64, macOS Apple silicon), que usan los lanzadores `envelock` / `envelock.cmd`. La
distribución **solo de código fuente** no lo incluye, y entonces los lanzadores terminan con
indicaciones. La siguiente receta lo reconstruye desde cero; requiere obtener y verificar por separado
CPython y los conjuntos de wheels (`<target>` es p. ej.
`x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`aarch64-apple-darwin`):

1. Descarga `cpython-3.13.15+20260924-<target>-install_only_stripped.tar.gz` y el `SHA256SUMS` de la
   versión desde github.com/astral-sh/python-build-standalone/releases (etiqueta 20260924), y
   comprueba el hash del archivo contra esa lista.
2. Extráelo; copia su carpeta `python/` a `prebuilt/python/<system>/`.
3. En Linux/macOS, elimina los enlaces simbólicos fuera de `share/terminfo` (alias como
   `bin/python3`) y sustituye los de `share/terminfo` por copias de sus destinos; elimina todas las
   carpetas `__pycache__`.
4. Instala las bibliotecas sin conexión en su site-packages (`Lib/site-packages` en Windows,
   `lib/python3.13/site-packages` en los demás):
   `pip install --no-index --find-links prebuilt/python-wheels/<folder> --target <site-packages> --no-compile --no-deps --only-binary=:all: --platform <tag> --python-version 3.13 --implementation cp cryptography==50.0.2 cffi==2.1.1 pycparser==3.12`
   (los valores de `<tag>` son los de `scripts/fetch_wheels.py`), y después borra la carpeta
   `<site-packages>/bin/` que deja pip (un script auxiliar con una ruta de la máquina de compilación).
   Copia la carpeta `python/licenses/` de la compilación *full* correspondiente de la misma versión
   (`cpython-3.13.15+20260924-<target>-pgo[+lto]-full.tar.zst`, comprobada también contra
   `SHA256SUMS`) a `prebuilt/python/<system>/licenses/`.
5. Ejecuta `python scripts/check_release.py`; edita o elimina lo que señale por términos prohibidos y
   regístralo en `prebuilt/README.md`; regenera `prebuilt/SHA256SUMS` (sección 7).

**Compilar CPython por tu cuenta.** El código fuente `third_party/cpython-3.13.15/` al que se refiere
esta receta histórica no se incluye aquí; si se obtiene y verifica por separado, en Linux/macOS se
compila con el estándar `./configure --prefix=<folder> && make && make install` (con los paquetes de
desarrollo de OpenSSL, zlib, libffi, SQLite, xz, bzip2 y Tk para los módulos correspondientes), y en
Windows con `PCbuild\build.bat -p x64` (Visual Studio). Eso da un Python funcional para esa máquina;
una compilación *reubicable* como las de `prebuilt/python/` además enlaza sus bibliotecas de forma
estática y fija las rutas, que es el trabajo del proyecto python-build-standalone (sus scripts de
compilación están en ese repositorio).

*Ejecutado para la 1.0.0:* CPython 3.13.15 de `third_party/` con `./configure && make && make install`
en Linux x86-64 (Ubuntu 24.04): se compila y funciona, con `ssl`, `sqlite3`, `ctypes`, `lzma`, `bz2`
y `zlib` (`_tkinter` se omitió ahí porque no estaba instalado el paquete de desarrollo de Tk). Las
carpetas portables se montaron con los pasos 1–5 para los cuatro sistemas. *No ejecutado:* `PCbuild`
en Windows, macOS.

## 7. Actualizar `prebuilt/` y `third_party/` (mantenedores)

Ambas carpetas están bloqueadas por un `SHA256SUMS` que lista cada fichero; el control de publicación
(`scripts/check_release.py`) rechaza cualquier fichero que falte en él o que difiera de él. Regenera
las listas tras un cambio deliberado, nunca para silenciar un hallazgo inesperado:

```bash
cd prebuilt && find . -type f ! -path ./SHA256SUMS ! -path ./README.md ! -path ./.gitignore \
  ! -path ./.gitattributes ! -path '*/__pycache__/*' -print0 | sort -z | xargs -0 sha256sum | sed 's#  \./#  #' > SHA256SUMS; cd ..
cd third_party && find . -type f ! -path ./SHA256SUMS ! -path ./README.md ! -path ./.gitignore \
  ! -path ./.gitattributes -print0 | sort -z | xargs -0 sha256sum | sed 's#  \./#  #' > SHA256SUMS; cd ..
```

- **Nuevos binarios del loader:** compílalos (sección 2), ejecuta la batería nativa contra cada uno,
  cópialos a `prebuilt/loader/<os-arch>/php-X.Y-<nts|zts>/` y regenera `prebuilt/SHA256SUMS`.
- **Nueva versión de una biblioteca:** actualiza `requirements.lock`; descarga el archivo oficial de
  código fuente, compara su SHA-256 con el lock (o con el hash publicado por el proyecto) y extráelo
  en `third_party/` (en un sistema que conserve los bytes; nunca dejes que un editor o git conviertan
  los finales de línea — `third_party/.gitattributes` impide que git lo haga). Para cryptography,
  ejecuta `cargo vendor --locked vendor` dentro de él y añade `.cargo/config.toml`, `vendor/.gitignore`
  y `vendor/.gitattributes` como en la copia actual. Ejecuta `python scripts/check_release.py`, elimina
  cualquier fichero que señale por términos prohibidos, registra cada cambio en
  `third_party/README.md` y regenera `third_party/SHA256SUMS`.
- **Nuevas wheels:** `python scripts/fetch_wheels.py` descarga, para cada carpeta de sistema y Python
  3.10–3.14, las bibliotecas de ejecución fijadas en `requirements.lock`, evaluando el marcador de
  entorno de cada entrada para el Python de destino (el `--python-version` de pip no lo hace) y
  comprobando cada hash. Después, regenera `prebuilt/SHA256SUMS`.

## 8. Publicar una versión para PIE

[PIE](https://github.com/php/pie) instala el loader como el paquete de Packagist
`miguelenred/envelock` (`composer.json` en la raíz del repositorio: `type: php-ext`,
`extension-name: envelock`, `build-path: extension`). En Windows solo puede instalar una DLL adjunta a
la Release de GitHub; en Linux y macOS prefiere un `.so` precompilado adjunto a la Release y, si no lo
hay, compila desde el código fuente. Lado de los usuarios: `docs/HOSTING.md` §4.1.

1. **Etiqueta sin `v`** (`1.2.0`, no `v1.2.0`): PIE pone la versión del paquete en los nombres de los
   recursos que busca.
2. **Compila y prueba los loaders** (sección 2; Linux sobre la base AlmaLinux 8 con
   `ENVELOCK_OPENSSL_STATIC` y `ENVELOCK_MAX_GLIBC=2.28`, ver `docs/PLATAFORMAS.md`), cópialos a
   `prebuilt/loader/` y regenera `prebuilt/SHA256SUMS` (sección 7).
3. **Regenera las evidencias de auditoría y después supera el control de publicación** — tras el
   ÚLTIMO cambio en el código fuente, en Linux con el PHP que indican las evidencias (ejecuta ruff,
   bandit, pip-audit, el analizador de Clang, el ejercitador de ASan/UBSan y la batería de tests
   completa, y fija cada fichero de código fuente propio que haya cubierto en
   `docs/reports/targets.json`):

   ```bash
   bash scripts/regen-reports.sh                       # needs clang, libasan/libubsan, the dev lock
   python scripts/check_release.py --require-complete  # on the tree you will tag
   ```

   `--require-complete` rechaza un árbol cuyos ficheros fijados hayan cambiado después de generar las
   evidencias, o que contenga un fichero de código fuente que las evidencias no fijen (la 1.1.0 se
   montó primero con todas las fijaciones desfasadas en dos semanas: auditoría 2026-11-17, H-1). Para
   comprobar una copia **preparada** (sin `.git`) contra tus términos privados, pasa el fichero de
   términos desde fuera de ella — nunca lo copies dentro; un fichero de términos dentro de un árbol
   preparado se rechaza por sí mismo:

   ```bash
   python scripts/check_release.py --require-complete --terms scripts/forbidden-terms.txt <staged tree>
   ```
4. **Empaqueta los recursos** con sus nombres exactos de PIE:

   ```bash
   python scripts/package-pie-assets.py --version 1.2.0     # writes dist/pie/
   ```

   Lee `prebuilt/SHA256SUMS` en la forma de manifiesto de `sha256sum` de texto o en la binaria (con
   prefijo `*`), y rechaza cualquier binario que no figure ahí con su hash o cuyo identificador de
   compilación de PHP (`API<date>,NTS|TS[,VS16|VS17|VS18]`, lo que comprueba el propio PHP al cargarlo) no
   coincida con su carpeta; lee el compilador de cada DLL de su cabecera PE (VS16 para PHP 8.2/8.3,
   VS17 para 8.4/8.5, VS18 para 8.6) y escribe `php_envelock-1.2.0-8.4-nts-vs17-x86_64.zip` (con la DLL dentro con
   el mismo nombre) para Windows, `php_envelock-1.2.0_php8.4-x86_64-linux-glibc-nts.zip` (con
   `envelock.so` dentro) para Linux, `php_envelock-1.2.0_php8.4-arm64-darwin-bsdlibc-nts.zip` (con
   `envelock.so` dentro) para macOS en Apple silicon, LICENSE y NOTICE en cada uno, y un `SHA256SUMS` de
   los recursos. Los ZIP son deterministas.
5. **Crea la Release de GitHub** para la etiqueta y adjunta los recursos:

   ```bash
   gh release create 1.2.0 dist/pie/*.zip dist/pie/SHA256SUMS dist/assistant/*.zip --title "Envelock 1.2.0" --notes-file CHANGELOG.md
   ```

   El `.github/workflows/release.yml` automatizado hace los pasos 2 y 4 en los runners de GitHub para cada
   tag de versión: compila los 21 loaders (seis de Linux x86-64, diez de Windows x64, cinco de macOS
   arm64) y la app del asistente para macOS, ejecuta `tests/test_native.py` contra cada loader, pasa el
   guardián de la release, empaqueta los recursos de PIE y genera una **atestación** de artefacto de
   GitHub para cada loader, cada recurso de PIE y el ZIP del asistente; nunca publica (el mantenedor
   revisa su artefacto y adjunta los recursos). Así, cualquiera puede comprobar después la procedencia de un binario descargado con
   `gh attestation verify <file> --repo miguelenred/envelock`.

6. **Packagist, una sola vez:** con el repositorio público, envía su URL en
   <https://packagist.org/packages/submit> (con la sesión iniciada con la cuenta del mantenedor) y
   activa la integración con GitHub que ofrece Packagist, para que cada nueva etiqueta se recoja sola.
   Packagist toma el nombre del paquete de `composer.json` y nunca renombra un paquete: las versiones
   hasta la 1.1.2 se publicaron como `envelock/loader`; desde la 1.2.0 el paquete es
   `miguelenred/envelock`, y `envelock/loader` es el nombre antiguo, retirado: sustitúyelo donde un
   servidor, script o Dockerfile aún lo use.
7. **Comprueba** en un servidor o contenedor limpio: `pie install miguelenred/envelock`, después
   `php --ri envelock` y `scripts/envelock-preflight.php`.

La compilación desde código fuente a la que recurre PIE ejecuta un simple
`phpize && ./configure && make`, no `scripts/build-unix.sh`: por eso `extension/config.m4` lleva el
endurecimiento por sí mismo (stack protector, protección stack-clash, CET, RELRO completo, BIND_NOW,
pila no ejecutable; comprobado con PIE 1.5.5 en AlmaLinux 8, PHP 8.4), mientras que
`_FORTIFY_SOURCE`, la eliminación de símbolos y las comprobaciones posteriores a la compilación siguen
en `build-unix.sh`. Una compilación así enlaza dinámicamente el OpenSSL 3 del sistema. No se declaran
`configure-options`: los usuarios de PIE no pueden activar el emisor de bytecode ni el ejecutor
inseguro.
