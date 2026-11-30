# Compilación nativa: PHP 8.2, 8.3, 8.4, 8.5 y 8.6

[English](../PLATAFORMAS.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

El formato cifrado es común, pero tienes que compilar un loader por cada **SO + CPU + versión menor de PHP + TS/NTS + toolchain/ABI**. Un `.so` de Linux no funciona en macOS ni en Windows. El binario es genérico: no contiene claves, y el mismo módulo sirve para cualquier fichero de identidad.

Consulta `VERIFICACION.md` para distinguir los tests completados de las recetas pendientes. **Linux x86-64 y Windows x64 están compilados y probados. macOS en Apple silicon NO se ha probado en un Mac real** — los autores no tienen uno: desde la 1.2.0 sus loaders precompilados (PHP 8.2–8.6 NTS) y la app del asistente se compilan y se prueban solo en la CI (`.github/workflows/release.yml`, en los runners macOS 15 de GitHub). La receta de compilación, firma y notarización de abajo es lo mejor que podemos ofrecer; prueba el loader precompilado, o uno que compiles tú, en tu Mac antes de confiar en él. **Si encuentras un problema o un bug en macOS — o en cualquier plataforma —, abre una issue, por favor; nos alegrará recibirla y corregirlo.** Las DLL de Windows x64 de `prebuilt/loader/windows-x64/` las compila el workflow de publicación con `scripts/build-windows.ps1` en los runners Windows de GitHub, y allí se prueban con `tests/test_native.py` (sección de Windows más abajo; [BUILDING.md](BUILDING.md) §2); el conjunto de la 1.1.1 lo compiló igual la CI (`checks.yml`), el de la 1.1.0 se compiló y se probó de forma nativa en Windows 11 con las compilaciones oficiales de PHP para Windows, y `docs/WINDOWS-VALIDATION.md` es la lista de comprobación para repetir esa validación. La compilación de todos los demás componentes (OpenSSL, cryptography, los ejecutables del asistente) está en [BUILDING.md](BUILDING.md).

## Linux

Instala las herramientas de desarrollo de la versión de PHP elegida, OpenSSL 3, make, autoconf y pkg-config. Ejemplo de paquetes de Debian/Ubuntu, adaptando nombres/versiones:

```bash
sudo apt install php-cli php-dev libssl-dev pkg-config autoconf make gcc
source .venv/bin/activate
php -v
phpize --version
php-config --version
pkg-config --modversion libcrypto
bash scripts/build-unix.sh release/linux-php84/envelock.so
```

`envelock.secret_memory` (objetivo O2) es solo para Linux y necesita `memfd_secret(2)`: Linux 5.14 o
posterior **con** `CONFIG_SECRETMEM` **y** un kernel que pueda dividir su mapa directo en páginas pequeñas.
La última condición es la que suele fallar, y un kernel puede llevar `CONFIG_SECRETMEM=y` y aun así no
registrar la syscall — busca `/proc/sys/vm/secretmem_enable`, cuya ausencia significa que no está. Donde no
está disponible, la arena se degrada a un mapeo bloqueado y excluido de los volcados y
`envelock_secret_memory()` lo indica; consulta `SEGURIDAD.md`.

Para distintas versiones instaladas bajo prefijos separados, selecciona las tres herramientas explícitamente:

```bash
PHP=/opt/php-8.5/bin/php PHPIZE=/opt/php-8.5/bin/phpize PHP_CONFIG=/opt/php-8.5/bin/php-config \
  bash scripts/build-unix.sh release/linux-php85/envelock.so
```

Conserva el Python correcto del entorno virtual; no antepongas `/usr/bin` indiscriminadamente al PATH si al hacerlo también cambia el intérprete de Python.

El módulo es genérico (sin claves). El script de compilación compila con optimización/stack protector/visibilidad oculta y RELRO/NOW en Linux, elimina los símbolos locales si `strip` está disponible, prueba la carga con el PHP seleccionado y copia el resultado con creación exclusiva. Las claves del servidor van por separado, en el fichero de identidad (`envelock.identity`).

El fichero puede quedar privado por `umask 077`: después asigna el propietario/grupo/permisos mínimos que permitan leerlo al usuario del servicio PHP. No lo publiques en el webroot.

Verifica:

```bash
file release/linux-php85/envelock.so
ldd release/linux-php85/envelock.so
php -n -d opcache.enable=0 -d opcache.enable_cli=0 -d extension=/path/envelock.so --ri envelock
```

### Compilación portable (cómo se hacen los loaders de Linux precompilados)

Un loader compilado como arriba necesita la biblioteca de C y el OpenSSL de la máquina en la que se compiló,
o más nuevos. Los loaders precompilados se compilan de forma que carguen en casi cualquier servidor Linux
actual (`docs/HOSTING.md` §2.2): sobre una **biblioteca de C antigua** (AlmaLinux 8, glibc 2.28) y con
**OpenSSL 3 enlazado dentro** (estático, con sus símbolos ocultos), así que el módulo solo necesita `libc`,
`libdl` y `libpthread` y le da igual qué OpenSSL — 1.1.1 o 3.x — use el propio proceso de PHP.

1. En AlmaLinux 8 (una VM, un contenedor o WSL — el workflow de publicación usa un contenedor; para los
   conjuntos anteriores se usó WSL1):
   `dnf install gcc make autoconf pkgconf-pkg-config perl perl-IPC-Cmd perl-Pod-Html perl-Time-Piece`.
2. OpenSSL 3 (una versión LTS; comprueba su SHA-256 con el publicado por el proyecto), estático e
   independiente de la posición, sin módulos dinámicos, engines ni carga automática de configuración:

   ```bash
   ./Configure linux-x86_64 no-shared no-module no-engine no-autoload-config no-tests no-docs -fPIC \
     --prefix=/opt/envelock-openssl --openssldir=/etc/envelock-openssl --libdir=lib
   make -j2 build_libs && make install_dev
   ```

3. Un PHP de cada versión menor de destino, compilado en el mismo sistema a partir del tarball de php.net
   (solo se necesitan sus cabeceras, `phpize`/`php-config` y un `php` para probar la carga del módulo;
   basta una compilación mínima con `--disable-all --enable-cli`).
4. El loader, con las dos puertas de portabilidad:

   ```bash
   PHP=/opt/php/8.4-nts/bin/php PHPIZE=/opt/php/8.4-nts/bin/phpize PHP_CONFIG=/opt/php/8.4-nts/bin/php-config \
     ENVELOCK_OPENSSL_STATIC=/opt/envelock-openssl ENVELOCK_MAX_GLIBC=2.28 \
     bash scripts/build-unix.sh release/linux-php84/envelock.so
   ```

   `ENVELOCK_OPENSSL_STATIC` enlaza ese OpenSSL dentro con `--exclude-libs,ALL` y rechaza el módulo si aún
   necesita `libssl`/`libcrypto` o exporta algo que no sea `get_module`; `ENVELOCK_MAX_GLIBC` lo rechaza si
   necesita una glibc más nueva que la indicada.

Con OpenSSL dentro del módulo, **cada versión de seguridad de OpenSSL implica recompilar y volver a publicar
los loaders de Linux**. La hora de confianza (`envelock.trusted_time`) no puede usar entonces la carpeta de
certificados propia de ese OpenSSL, así que el loader también carga el bundle de CA del sistema desde donde lo
guarda cada familia de distribuciones (`/etc/ssl/certs/ca-certificates.crt`,
`/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`, `/etc/ssl/cert.pem`); `SSL_CERT_FILE` sigue
aplicándose.

Los seis loaders de Linux x86-64 de [`prebuilt/loader/`](PREBUILT.md) (PHP 8.2, 8.3, 8.4 NTS y ZTS, 8.5, 8.6; `loader/linux-x86_64/php-8.x-nts/envelock.so` y `php-8.4-zts`) son compilaciones portables hechas como se describe arriba por `.github/workflows/release.yml`: en un contenedor AlmaLinux 8.10 (gcc 8.5, glibc 2.28), con OpenSSL 3.5.9 estático y PHP 8.2.36, 8.3.37, 8.4.28, 8.5.13 y 8.6.0 compilados a partir de los tarballs de php.net; después cada uno se prueba allí con `tests/test_native.py` (con una identidad desechable) y se atesta. Las dos puertas de arriba rechazan cualquiera de ellos que necesite una glibc más nueva que la 2.28 o un OpenSSL del sistema, o que exporte algo que no sea `get_module`; el conjunto del 2026-11-16/17 (PHP 8.2–8.5, compilado igual bajo WSL1) midió GLIBC_2.25 como máximo. En los conjuntos anteriores compilados bajo WSL1, el loader 8.4 ZTS (compilado contra las cabeceras ZTS normales) se probó con un PHP ZTS compilado sin temporizadores de tiempo máximo de ejecución, porque WSL1 no tiene el `timer_create` que usan esos temporizadores; la opción solo cambia el final de `executor_globals`, que el loader no toca. Tests: `TEST-STATUS.md`. musl/Alpine y ARM64: compila en el destino con `scripts/build-unix.sh`.

## macOS

**Loaders precompilados (Apple silicon, desde la 1.2.0).** `prebuilt/loader/macos-arm64/php-8.x-nts/envelock.so`
para PHP 8.2, 8.3, 8.4, 8.5 y 8.6 NTS, adjuntos también a la Release de GitHub como assets de PIE
(`pie install miguelenred/envelock`; el nombre de sistema/libc de PIE para ellos es `arm64-darwin-bsdlibc`).
Los compila `.github/workflows/release.yml` en los runners `macos-15` de GitHub con el clang de Xcode y
`MACOSX_DEPLOYMENT_TARGET=13.0` (así que necesitan macOS 13 o posterior), contra un PHP compilado a partir
de los tarballs de php.net, con **OpenSSL 3.5.9 enlazado dentro de forma estática** como los de Linux: no
hace falta el `openssl@3` de Homebrew, y el módulo solo exporta `get_module`. Cada uno se prueba allí con
`tests/test_native.py` (con una identidad desechable) y se atesta. Funcionan con un PHP NTS de la misma
versión menor (el `php` de Homebrew, por ejemplo); un PHP ZTS o un Mac Intel necesitan su propia
compilación (abajo). No están notarizados (solo llevan la firma ad hoc del enlazador): una copia
descargada con un navegador lleva la marca de cuarentena, y Gatekeeper la rechaza hasta que se quita la
marca (siguiente sección); `pie install` la descarga sin esa marca. **Los autores no los han ejecutado en
un Mac real**: solo los compila y los prueba la CI.

**Compilarlo tú mismo** requiere macOS nativo, Xcode Command Line Tools, PHP de desarrollo de la versión elegida, OpenSSL 3, autoconf y pkg-config. Ejemplo orientativo con Homebrew, sujeto a la disponibilidad de las fórmulas:

```bash
xcode-select --install
brew install php@8.5 openssl@3 autoconf pkgconf
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
PHP="$(brew --prefix php@8.5)/bin/php" \
PHPIZE="$(brew --prefix php@8.5)/bin/phpize" \
PHP_CONFIG="$(brew --prefix php@8.5)/bin/php-config" \
bash scripts/build-unix.sh release/macos-php85/envelock.so
```

Repite con las herramientas de 8.2, 8.3, 8.4 y 8.6. La extensión suele conservar `.so`. Intel y Apple Silicon requieren sus propias compilaciones o un proceso universal validado explícitamente.

Revisa `file`, `otool -L`, las rutas de OpenSSL, la firma de código y la ejecución en un Mac limpio. Un módulo enlazado a tu ruta local de Homebrew no es redistribuible automáticamente; los precompilados lo evitan enlazando dentro un OpenSSL 3 estático, como en la "Compilación portable" de Linux (OpenSSL configurado para `darwin64-arm64-cc` y después `ENVELOCK_OPENSSL_STATIC`; consulta el job `macos` de `release.yml`). Los autores no han ejecutado esta receta de Homebrew (no tienen Mac).

### Firma, cuarentena y la excepción de Gatekeeper

Todo programa en Apple silicon debe llevar una firma; el enlazador da al módulo una firma *ad hoc* (sin
identidad) automáticamente. Lo que decide si macOS lo carga es de dónde vino:

- **Compilado en el mismo Mac** (la receta de arriba, o clonado con git): sin marca de cuarentena, así que
  PHP carga el módulo con firma ad hoc sin ningún aviso. Es la vía más sencilla y la recomendada para tus
  propios servidores.
- **Descargado con un navegador o copiado de un ZIP** extraído por el Finder: el fichero lleva la marca
  `com.apple.quarantine`, y Gatekeeper se niega a cargar una biblioteca con firma ad hoc (no notarizada)
  ("cannot be opened because Apple cannot check it for malicious software"). Por eso un módulo compilado en
  otro sitio y firmado solo ad hoc —los loaders precompilados incluidos— no funciona tal cual.
- **Instalado con `pie install`**: PIE descarga él mismo el loader precompilado, sin la marca de
  cuarentena, así que PHP lo carga como un módulo compilado en el mismo Mac.

**Añadir la excepción** (solo para un módulo que hayas compilado o comprobado tú; para un loader
precompilado, compara su hash con `prebuilt/SHA256SUMS` o comprueba su atestación con
`gh attestation verify`, `docs/HOSTING.md` §4.1):

```bash
shasum -a 256 envelock.so                          # compare with the hash you published
xattr -l envelock.so                               # shows com.apple.quarantine if flagged
xattr -d com.apple.quarantine envelock.so          # remove the flag from this file only
codesign --verify --verbose=2 envelock.so          # the (ad-hoc) signature is still intact
php -d extension="$PWD/envelock.so" --ri envelock
```

Como alternativa, tras el primer rechazo, abre *System Settings → Privacy & Security* y pulsa
*Allow Anyway* junto al mensaje sobre `envelock.so`, y vuelve a cargarlo. No desactives nunca Gatekeeper de
forma global (`spctl --master-disable`). Lo mismo se aplica a la app del asistente,
`Envelock Assistant.app` (que tampoco está firmada con una identidad de desarrollador ni notarizada):
ábrela la primera vez con clic derecho → *Abrir*, o quita la marca de todo el paquete con
`xattr -dr com.apple.quarantine "Envelock Assistant.app"`.

**Firmarlo como es debido con una cuenta de desarrollador registrada** (para módulos que distribuyes a los
Mac de otras personas). Necesita una suscripción de pago al Apple Developer Program y las herramientas de
línea de comandos de Xcode:

1. En la cuenta de desarrollador crea un certificado **Developer ID Application** e instálalo en el llavero
   de inicio de sesión; compruébalo con `security find-identity -v -p codesigning`.
2. Compila el módulo en el Mac (receta de arriba) y después fírmalo con esa identidad, el hardened runtime y
   una marca de tiempo segura (ambos requeridos por la notarización):

   ```bash
   codesign --force --timestamp --options runtime \
     --sign "Developer ID Application: Your Name (TEAMID)" envelock.so
   codesign --verify --strict --verbose=2 envelock.so
   codesign -dv --verbose=4 envelock.so             # shows the authority and the team ID
   ```

3. Notarízalo: guarda las credenciales una vez (una contraseña específica de app del Apple ID), envía un ZIP
   del fichero y espera el resultado:

   ```bash
   xcrun notarytool store-credentials envelock-notary \
     --apple-id you@example.com --team-id TEAMID --password <app-specific password>
   ditto -c -k --keepParent envelock.so envelock-macos.zip
   xcrun notarytool submit envelock-macos.zip --keychain-profile envelock-notary --wait
   xcrun notarytool log <submission id> --keychain-profile envelock-notary   # if it fails
   ```

4. Una biblioteca suelta no se puede *grapar* (staple) (no hay dónde adjuntar el ticket): Gatekeeper
   comprueba la notarización en línea la primera vez que se carga el fichero descargado. Para que funcione
   también sin conexión, distribúyelo dentro de un paquete instalador o una imagen de disco que firmes
   (`productsign` con un certificado **Developer ID Installer** para un `.pkg`, `codesign` para un `.dmg`),
   notariza ese contenedor y grápalo: `xcrun stapler staple Envelock.pkg`.

El PHP que carga el módulo también tiene que aceptarlo: los binarios de PHP de Homebrew y la mayoría de los
compilados por uno mismo no usan la validación de bibliotecas, así que un módulo firmado por otro equipo (o
ad hoc, sin cuarentena) carga; un PHP firmado con el hardened runtime y la validación de bibliotecas solo
carga módulos de su propio equipo. No se ha ejecutado en esta sesión (no hay Mac); sigue la documentación
actual de Apple sobre notarización.

## Windows

> **Estado (2026-11-16/17):** las ocho DLL de Windows x64 (PHP 8.2–8.5 × NTS/TS) se **compilan de forma
> nativa en Windows 11** con `scripts/build-windows.ps1` y se validan allí con las compilaciones oficiales
> de PHP para Windows: la batería nativa por DLL, la guarda SEH contra crashes del bytecode (barridos de
> corrupción sobre toda la imagen, incluido el error fatal lanzado tras cada rechazo), un ciclo completo con
> `php -S` en modo código fuente y en modo bytecode, Laravel y Symfony, y el ejecutable del asistente. Las
> DLL **NTS** llevan la capa de bytecode (O1); las DLL **TS** son solo de código fuente, porque la capa de
> bytecode es solo NTS (ENV-2026-03) — `config.w32` ahora la deja fuera de una compilación TS en vez de
> hacerla fallar. Resultados: `TEST-STATUS.md` y `docs/AUDITORIA.md` (Pasada 32). El comportamiento
> específico de Windows de los vínculos de licencia (se rechazan los vínculos a máquina, dominio e IP) se
> describe en MANUAL §14.
> macOS: el código fuente es portable (POSIX más ramas `__APPLE__`); no se compiló ni se probó aquí, y su
> validación se dejó a la CI o a un Mac real (desde la 1.2.0 la CI compila y prueba los loaders de macOS;
> todavía no un Mac real). Consulta `docs/AUDITORIA.md`.

Hay DLL ya hechas para PHP 8.2–8.6 (NTS y TS, diez en total) en `prebuilt/loader/windows-x64/php-8.x-{nts,ts}/php_envelock.dll`, adjuntas también a la Release de GitHub como assets de PIE. Para la 1.2.0, `.github/workflows/release.yml` las compila en los runners de GitHub con `scripts/build-windows.ps1` y el `php/php-windows-builder` oficial fijado, con el compilador de la compilación oficial de PHP de cada versión —VS16 para 8.2/8.3 y VS17 para 8.4/8.5 en `windows-2022`, VS18 (Visual Studio 2026) para 8.6 en `windows-2025`, que es el que usan las compilaciones oficiales de PHP 8.6 para Windows—, y cada una se prueba allí con `tests/test_native.py` (con una identidad desechable) y se atesta ([BUILDING.md](BUILDING.md) §2, que también conserva la receta anterior de compilación cruzada con Wine). Para compilarlas tú:

`scripts/build-windows.ps1` se ejecuta de forma nativa con el módulo **oficial** `BuildPhpExtension` de `php/php-windows-builder`. No usa el antiguo `setup-php-sdk`, archivado en su repositorio.

Requisitos:

- Windows y PowerShell compatibles con el builder oficial.
- El Visual Studio/toolset que requiera el PHP de destino, el SDK y las herramientas de desarrollo.
- Python 3.10+ con `python -m pip install --require-hashes -r requirements.lock`.
- Las dependencias de OpenSSL del builder (OpenSSL 3; OpenSSL 4 para PHP 8.6) y sus bibliotecas de desarrollo/runtime.
- Poder descargar y preparar las toolchains según la documentación oficial.

Referencia y código fuente que debes revisar:

- https://github.com/php/php-windows-builder
- El workflow fija una revisión concreta de ese proyecto para no seguir a ciegas una rama mutable.

Ejemplo de preparación con la misma revisión que referencia el workflow:

```powershell
git clone https://github.com/php/php-windows-builder.git C:\tools\php-windows-builder
git -C C:\tools\php-windows-builder checkout 5f63433eb2bda2ca8d0d970fe487be84f7ab195c
Import-Module C:\tools\php-windows-builder\extension\BuildPhpExtension\BuildPhpExtension.psm1 -Force
```

El mismo módulo está publicado en la PowerShell Gallery; las DLL compiladas de forma nativa en Windows 11
el 2026-11-16/17 usaron esa versión: `Install-Module BuildPhpExtension -RequiredVersion 1.9.0 -Scope CurrentUser`, y después
`Import-Module BuildPhpExtension`.

Desde la raíz de Envelock:

```powershell
.\scripts\build-windows.ps1 `
  -PhpVersion '8.5' -ThreadSafety nts `
  -OutputDirectory release\windows-php85-nts
```

El módulo de Windows también es genérico. Los parámetros `-Owner` y `-Recipient` son opcionales y solo sirven para ejecutar los tests de integración nativos después de compilar; no inyectan claves en el binario.

Repite con `8.2`, `8.3`, `8.4` y `8.6` (8.6 necesita Visual Studio 2026, VS18); usa `-ThreadSafety ts` si tu PHP de destino es TS. El script compila para x64; no se declara soporte para otras arquitecturas.

El script de compilación usa una copia temporal de las fuentes, recoge la DLL y las bibliotecas de runtime pertinentes, excluye PDB/cabeceras/JSON/logs, localiza el PHP de prueba del SDK, comprueba la carga, comprueba que la DLL de producción no expone ni `envelock_bc_emit` ni `envelock_bc_run`, y rechaza una DLL que incruste una ruta de la máquina de compilación (perfil de usuario, carpeta TEMP de compilación, carpeta del código fuente; `config.w32` compila con `OPENSSL_NO_FILENAMES` y `/PDBALTPATH:php_envelock.pdb` para que no se incruste ninguna). Si se indican `-Owner` y `-Recipient` — ambos ficheros de prueba **privados** (`init-owner`/`init-recipient --no-encrypt`); un `.pub` se rechaza —, también ejecuta `tests/test_native.py` sobre la DLL compilada; si falla un test, conserva la DLL (sin su `SHA256SUMS.txt`) y falla. El módulo oficial `BuildPhpExtension` añade sus carpetas temporales de compilación al `PATH` persistente del usuario; el script guarda y restaura el `PATH` del usuario y de la máquina alrededor de la compilación. Los tests independientes del núcleo en C pueden omitirse si falta su biblioteca de pruebas; la integración con PHP usa ese núcleo dentro de la propia DLL.

Si cambia la estructura del builder oficial, si no encuentra OpenSSL o si fallan los tests, **detiene la entrega**; no convierte una receta en un binario certificado. Lee los logs, corrige el entorno y valida antes de distribuir. Ejecutado de forma nativa en Windows 11 x64 el 2026-11-16/17 (Visual Studio Build Tools 2022 con los toolsets v142 y v143, `BuildPhpExtension` 1.9.0): las ocho DLL (8.2–8.5, NTS y TS) compilan; el conjunto de la 1.1.0 procede de esa ejecución, y para la 1.2.0 las diez DLL (8.2–8.6) las compila `release.yml` como se describe arriba (consulta `prebuilt/README.md`). Dos notas de esa ejecución: el builder oficial necesita `cmd` para ejecutar su `task.bat` relativo, lo que falla en un shell que fija `NoDefaultCurrentDirectoryInExePath=1`; y una red inestable puede truncar sus descargas (no las verifica), lo que aparece como un error al extraer un ZIP — vuelve a ejecutarlo.

Comprueba las dependencias y la ABI. No entregues `.pdb`, `.obj`, ficheros de identidad (`identity*.bin`) ni el árbol privado. Instala el VC Runtime adecuado. Si distribuyes OpenSSL u otras DLL, incluye los avisos/licencias y comprueba que se cargan desde una ubicación de confianza.

## CI nativa de demostración

`.github/workflows/checks.yml` define:

- Linux/macOS: PHP 8.2–8.6, compilación NTS nativa y tests en el runner seleccionado.
- Windows x64: PHP 8.2–8.6, NTS y TS, builder oficial y tests con un PHP externo.
- Linux ARM64 (PHP 8.3/8.4), PHP-FPM, pruebas de humo con Laravel/Symfony, un PHP estático, fuzzing del
  núcleo criptográfico del loader y del deserializador de bytecode (ASan/UBSan), análisis estático y una medición de rendimiento.
- Artefactos `DEMO-*`, con identidades deterministas públicas, no de producción.

Se ejecuta en GitHub con cada push y cada pull request (resultados: la pestaña Actions del repositorio;
las ejecuciones con las que se comprobó cada versión constan en `TEST-STATUS.md`). Revisa sus resultados
antes de cambiar la matriz de soporte. Las actions fijadas también descargan herramientas/dependencias: revisa esa cadena de suministro, no solo sus nombres.

## Criterios de aceptación antes de anunciar un destino

1. Compilación correcta con las cabeceras/toolchain del destino y dependencias conocidas.
2. Carga en el PHP exacto y en una máquina de destino limpia.
3. Dos proyectos, `include`/`require_once`, autoload, rutas, strict types y errores.
4. Rechazo de paquetes alterados y de los de otra instalación.
5. Rechazo de OPcache activo sin el opt-in, y de preload/file_cache.
6. Peticiones repetidas y concurrentes en la SAPI real.
7. Análisis de memoria/errores con las herramientas de la plataforma.
8. Revisión de los artefactos: sin claves auxiliares, código fuente original ni símbolos privados.
9. Documentar versión/ABI/TS/CPU/dependencias y no extrapolar los resultados a destinos no probados.
