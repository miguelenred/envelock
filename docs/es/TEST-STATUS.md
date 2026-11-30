# Estado de compilación y tests (ZIP completo de prueba)

[English](../../TEST-STATUS.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Instantánea de qué es, en este ZIP completo, código fuente actual de la 1.2.0 + recién compilado, y qué tiene
que regenerarse todavía en la CI o en la plataforma de destino. El **código fuente** del repositorio es siempre la
referencia; los binarios de `prebuilt/` son una comodidad y se pueden reproducir con `docs/BUILDING.md`.

Fecha: 2026-11-30 (código fuente de la 1.2.0 y sus binarios, compilados y probados; los registros más antiguos de abajo se conservan como historial).

## 1.2.0: compilaciones de la versión y comprobaciones (2026-11-29/30)

El código fuente de la 1.2.0 (tag `1.2.0`, commit `3796216`) y sus binarios. Los loaders y el asistente
para macOS los compiló, probó y atestó `release.yml` en los runners de GitHub; los asistentes de Linux y
Windows se compilaron aquí a partir del mismo commit.

| Dónde | Batería | Resultado |
|---|---|---|
| Ejecución 46318816852 de `release.yml` en GitHub (tag `1.2.0`), job `linux` ×6: contenedor AlmaLinux 8.10, PHP 8.2.36, 8.3.37, 8.4.28 (NTS y ZTS), 8.5.13, 8.6.0 | `tests/test_native.py` contra cada loader compilado (identidad desechable) | 988 superados, 54 omitidos y 0 fallidos en cada uno |
| La misma ejecución, job `macos` ×5: `macos-15`, PHP 8.2–8.6 NTS | lo mismo | 983 superados, 59 omitidos y 0 fallidos en cada uno |
| La misma ejecución, job `windows` ×10: `windows-2022` (VS16/VS17) para 8.2–8.5, `windows-2025` (VS18) para 8.6, NTS y TS | `build-windows.ps1` y después `tests/test_native.py` contra cada DLL | 966 superados, 76 omitidos y 0 fallidos en cada una |
| La misma ejecución, jobs `assistant-macos` y `package` | la app de macOS compilada y arrancada con `--selftest`; `check_release.py --require-complete`; 21 loaders preparados, versión comprobada, recursos de PIE empaquetados y atestados | todo en verde (24 de 24 jobs) |
| Windows 11, los ficheros de la ejecución | `gh attestation verify --signer-workflow …/release.yml --source-ref refs/tags/1.2.0 --deny-self-hosted-runners` sobre los 21 loaders, los 21 recursos de PIE y la app de macOS; los dos `SHA256SUMS` | 43 de 43 verificadas; todos los hashes coinciden |
| Lo mismo, los seis loaders de Linux (`objdump`, `nm`) | dependencias, símbolos de glibc, exportaciones, versión y rutas que contienen | solo `libc`, `libdl`, `libpthread` (ZTS: también el cargador dinámico); como mucho GLIBC_2.25; solo exportan `get_module`; solo "1.2.0 / offline"; ninguna ruta de compilación |
| Lo mismo, las diez DLL de Windows (cabecera PE y tabla de importaciones) | importaciones, opciones de seguridad, exportaciones, versión y rutas que contienen | `php8.dll`/`php8ts.dll`, `libcrypto-3-x64.dll` (8.2–8.5) o `libcrypto-4-x64.dll` (8.6, como la que traen los zip oficiales de PHP 8.6.0), el runtime de Visual C++, `KERNEL32`, `ADVAPI32`; DYNAMICBASE, HIGHENTROPYVA, NXCOMPAT y CFG en las diez; solo exportan `get_module`; solo "1.2.0 / offline"; ninguna ruta de compilación |
| Ejecución 46317107430 de `checks.yml` en GitHub sobre `main` (el mismo commit) | análisis estático, fuzzing (núcleo criptográfico y deserializador de bytecode con ASan/UBSan), Linux y macOS PHP 8.2–8.6, Linux ARM64 8.3/8.4, PHP-FPM, Windows 8.2–8.6 NTS/TS, Laravel/Symfony, PHP estático, medición de rendimiento | 34 de 34 jobs en verde |
| AlmaLinux 8 (WSL1), PHP 8.4.27 | `scripts/regen-reports.sh` → `docs/reports/junit-php-8.4.27.xml` | 1892 tests, 0 fallidos, 0 errores, 53 omitidos; ruff, bandit y pip-audit limpios; analizador de clang con 0 diagnósticos; `scripts/check_release.py --require-complete` pasa |
| AlmaLinux 8, PHP 8.6.0 | `tests/test_bytecode_guard.py` y después `scripts/fuzz_bytecode.py --seconds 600` (tras el arreglo del valor de cadena sin cadena, abajo) | 31 superados, 1 omitido; 47.276 imágenes mutadas, 0 fallos |
| Windows 11, CPython 3.12 | `tests/test_store.py`, `tests/test_gui_actions.py`, `tests/test_gui_smoke.py` | 103 superados, 2 omitidos (los dos tests del script de compilación POSIX), 0 fallidos |
| Lo mismo, un almacén desechable | el flujo del almacén del QUICKSTART (claves, `project new --recommend`, `set`, `pack`, exportación, fichero de identidad, contraseña maestra, copia, cambio de contraseña, restauración) tal como está escrito | todos los pasos documentados funcionan; las únicas negativas fueron las esperadas (una etiqueta ya usada, un proyecto que ya estaba en el almacén, una clave todavía en uso) |
| Windows 11, CPython 3.12.10, PyInstaller 6.22.3 (desde su fichero de bloqueo con hashes) | el asistente de Windows, compilado a partir del commit `3796216`: `--selftest`, `--e2e` con el PHP 8.3 oficial, revisión de cada entrada incluida | superado; 0 de 1594 entradas contienen una ruta de compilación |
| AlmaLinux 8.10 (WSL1), CPython 3.12.15, PyInstaller 6.22.3 (desde su fichero de bloqueo, entorno virtual nuevo) | el asistente de Linux, el mismo commit: `--selftest` con Xvfb, `--e2e` con PHP 8.4, cada fichero ELF incluido | superado; como mucho GLIBC_2.28 en 67 ficheros ELF; del sistema solo glibc y `libxcb.so.1`; ninguna ruta de compilación |
| Windows 11 | el paquete de PyPI `envelock` 1.2.0 (wheel y sdist del mismo commit): `twine check`, una instalación limpia, los comandos del README | superado; el encoder instalado es idéntico byte a byte al del commit |

**Encontrado y corregido por estas comprobaciones antes de la publicación** (cada uno con su test de
regresión cuando es código): el fuzzer del deserializador encontró en PHP 8.6 un valor de cadena cuyo
puntero a la cadena era nulo (se rechaza en todas las capas de bytecode); la primera ejecución de la
release encontró que la lista de exportación de macOS rompía el `configure` de PHP (ahora solo se pasa al
enlazar el módulo) y que el guardián de la release se ejecutaba después de colocar los loaders dentro del
checkout (ahora se ejecuta antes); la ayuda de `--store` del almacén tenía un `%` sin escapar, así que
`store --help` y `project --help` fallaban (un test muestra ahora la ayuda de cada comando); y
`project new --recommend` (y el botón Opciones recomendadas de la pestaña Proyectos) activaba
`--bytecode`, que necesita una raíz de despliegue y un loader de empaquetado que solo tiene el usuario,
así que el siguiente `project pack` rechazaba el proyecto (una recomendación ahora lo deja desactivado y
explica cómo activarlo). Un test buscaba un fragmento de 3 bytes en datos cifrados y falló una vez por
azar en la CI; sus fragmentos tienen ahora 5 bytes o más.

## Aplicaciones reales: CodeIgniter 4 y Magento 2.4 (2026-11-19, runners de GitHub)

Dos aplicaciones reales más, protegidas frente a sin proteger, comparadas petición a petición (estado, cuerpo
completo y cabeceras). Medido una vez para mostrar la compatibilidad, como los cuatro CMS, con un workflow
desechable; no forma parte de la CI. No cambió nada en el loader ni en el encoder.

| Dónde | Batería | Resultado |
|---|---|---|
| GitHub `ubuntu-22.04`, PHP 8.4, CodeIgniter 4.7.6 + fixture, bytecode + `--encode-strings --obfuscate --strip-comments --compact` | una aplicación de prueba, 7 rutas | primera ejecución: todas las peticiones `Cannot redeclare class Config\Filters` — el descubrimiento de filtros de CodeIgniter tokeniza `app/Config/Filters.php`; con ese fichero en claro: 7/7 idénticas |
| GitHub `ubuntu-24.04`, PHP 8.4, Magento Open Source 2.4.8 (git + Composer), MariaDB 11.4, OpenSearch 2.19, modo por defecto, caché de página completa desactivada | 15 sondas, todo el núcleo empaquetado (14 138 ficheros, 42.7 MB) | 15/15 idénticas solo con cifrado, como bytecode y con las opciones de recommend; por petición sin OPcache en ambos lados: bytecode igual de rápido que sin proteger, cifrado aproximadamente +20%, con ofuscación aproximadamente +28% |

## 1.1.1: la guía de memoria, aplicada por las herramientas (2026-11-18/19)

`pack` avisa ahora cuando el `vendor/` de Composer entra cifrado en un paquete e indica el techo de memoria
de lo que ha cifrado; `recommend` da la misma estimación (línea de comandos y asistente; `CHANGELOG.md`,
1.1.1). El único cambio del loader es su cadena de versión (1.1.1), definida una sola vez como
`PHP_ENVELOCK_VERSION` (la primera compilación de la 1.1.1 aún decía 1.1.0 en su fila de `phpinfo()`: esa
compilación se descartó antes de publicar la versión, y ahora dos tests fijan la versión). Los loaders de la
1.1.1 se compilaron a partir de este código fuente (commit `acaee98`) y se probaron como se registra abajo. Los
dos asistentes de `prebuilt/` se recompilaron a partir del código fuente de la 1.1.1 (commit `16d456b`) el
2026-11-19 y muestran las notas nuevas; sus registros son las últimas filas de la tabla.

| Dónde | Batería | Resultado |
|---|---|---|
| AlmaLinux 8, Laravel 13.43 bajo PHP-FPM 8.4.27 + OPcache, loader de la versión 1.1.0 | memoria por petición, en claro / código propio / código propio + `--strip-comments` / también `vendor/` | 0.99 / 1.05 / 1.05 / 22.2 MB (`/widgets`); todas las respuestas idénticas a las de la app en claro ([VERIFICACION.md](VERIFICACION.md#memoria-medida)) |
| Windows 11, CPython 3.12 | los tests nuevos y los contiguos (`pack`, `recommend`, resumen del asistente) | 21 superados, 0 fallidos |
| Ídem | comprobación por mutación: cada pieza nueva deshecha por turno | 35 de 35 detectadas (dos rondas), ficheros restaurados byte a byte |
| Ídem | toda la batería sin los tests nativos, antes de añadir la estimación de `pack` | 750 superados, 43 omitidos, 2 fallidos: `test_release_guard` (las evidencias aún sin regenerar) y el límite de 600 s del fuzzer del ofuscador bajo carga (pasa solo, 490 s) |
| AlmaLinux 8, las herramientas de desarrollo de `requirements-dev.lock` | `ruff check encoder tests gui scripts`, `bandit -q -r encoder gui scripts` | limpio |
| Ídem, PHP 8.3.6 | `scripts/regen-reports.sh` → `docs/reports/junit-php-8.3.6.xml` | 1824 tests, 0 fallidos, 0 errores, 51 omitidos (1041 casos nativos ejecutados); `scripts/check_release.py --require-complete` pasa |
| Windows 11 y AlmaLinux 8 | los dos tests de versión (`test_release_guard`, `test_native`), y después con la fila de `phpinfo()` devuelta al literal `"1.1.0 / offline"` | pasan; ambos fallan con la mutación; código fuente restaurado byte a byte |
| Ejecución 44508354072 de la CI de GitHub (`checks.yml`, commit `acaee98`) | los 24 jobs; en el job `windows`, `build-windows.ps1` y `tests/test_native.py` para cada una de las ocho DLL (8.2–8.5, NTS y TS), `windows-2022`, MSVC 14.29 (8.2/8.3) y 14.44 (8.4/8.5) | 24 en verde; cada DLL 966 superados, 76 omitidos, 0 fallidos |
| Windows 11, las ocho DLL de la CI | hashes frente al `SHA256SUMS` del job; cadenas; cabecera PE | todo coincide; la única versión que contienen es la 1.1.1 (`phpversion()` y la fila de `phpinfo()` "1.1.1 / offline"); ni un byte de las claves de demostración públicas, ninguna ruta; DYNAMICBASE, HIGHENTROPYVA, NXCOMPAT y CFG activados |
| AlmaLinux 8.10 (WSL1), gcc 8.5, OpenSSL 3.5.9 estático, `ENVELOCK_MAX_GLIBC=2.28` | `scripts/build-unix.sh` para los cinco loaders de Linux (8.2, 8.3, 8.4 NTS, 8.4 ZTS, 8.5) | cada uno informa 1.1.1 a `phpversion()` y a `php --ri`; GLIBC_2.25 como máximo; ninguna cadena de la máquina de compilación |
| Ídem, PHP 8.2.35 / 8.3.36 / 8.4.27 NTS / 8.4.27 ZTS / 8.5.12 | `tests/test_native.py` contra cada `.so` distribuido (`ENVELOCK_REQUIRE_NATIVE=1`), de uno en uno con pausas | 987/55, 987/55, 992/50, 986/56, 987/55 superados/omitidos; 0 fallidos |
| Windows 11 | `scripts/package-pie-assets.py --version 1.1.1` → los 13 assets de PIE de la Release de GitHub | cada zip contiene exactamente el binario probado (su hash en `prebuilt/SHA256SUMS`), LICENSE y NOTICE; `sha256sum -c` de los assets pasa |
| Windows 11, CPython 3.12.10 de python.org, PyInstaller 6.22.3, cryptography 50.0.2 | el asistente de Windows a partir de `gui/envelock-assistant.spec` (commit `16d456b`) | compilado; sha256 `1f4342891e15b7502acd68daf0844ee5e16266556debe697b7d7b4dcdbdea211`; `--selftest` OK; `--e2e` OK sin PHP y con el PHP 8.4.27 NTS oficial (`php-ast=ok`); `--e2e` sin carpeta sale con su línea de uso; ninguna ruta de la máquina de compilación en ninguna de sus 1587 entradas (solo texto genérico de bibliotecas y las rutas de compilación del wheel oficial de cryptography) |
| AlmaLinux 8.10 (WSL1), CPython 3.12.15, Tk 8.6, PyInstaller 6.22.3, cryptography 50.0.2 | el asistente de Linux a partir del mismo spec y commit | compilado (0 avisos de PyInstaller); sha256 `621a0ea19a3f5f7c82d64452c6d4b7f977f445eed2278e176b488639d8ca7041`; GLIBC_2.28 como máximo en sus 63 ficheros ELF incluidos, y del sistema solo glibc y `libxcb.so.1`; `--selftest` bajo Xvfb OK; `--e2e` OK sin PHP y con PHP 8.4.27 NTS (`php-ast=ok`); ninguna ruta de la máquina de compilación (aparte de la propia ruta de compilación del wheel de cryptography, idéntica al fichero del wheel) |
| Ambos asistentes, y los de la 1.1.0 como control | lo que lleva cada uno: sus ficheros incluidos frente al código fuente, las cadenas de la 1.1.1 en el código de su ventana, y el resumen del empaquetado ejecutado con el código extraído del ejecutable sobre un proyecto cuyo `vendor/` es un árbol de Composer | 1.1.1: encoder, capa de acciones, módulo e2e y parser de PHP idénticos byte a byte al código fuente (278 de 278 ficheros), las 7 cadenas nuevas presentes; el resumen muestra el aviso de `vendor/` (o, con `--include-protection`, la nota) y la nota de memoria, en inglés y en español, y solo la nota de memoria con `vendor/*` excluido. Control 1.1.0: su encoder difiere y no está presente ninguna de las cadenas |

El ensayo local aparte del comando unix de la CI no se ejecutó esta vez: la estación de trabajo se apagó
sola dos veces durante ejecuciones largas de toda la batería (sin volcado de fallo; Windows registró un
reinicio no limpio), y la ejecución de evidencias de arriba ya ejecuta toda la batería en PHP 8.3.6. La CI
de GitHub es la ejecución de referencia.

## Los hallazgos menores de la auditoría de código, y la recompilación de `prebuilt/` (2026-11-17/18)

Se corrigieron los hallazgos restantes de la auditoría de código (`docs/AUDITORIA.md` Pasada 35,
`CHANGELOG.md`): `harden_memory` y la comprobación paranoica de depuradores en Windows, un cerrojo del reloj
que nunca bloquea, los costes por fichero y por llamada (digest del paquete, búsquedas de depuradores,
mini-VM), imágenes de bytecode reproducibles (H-09), las notas del analizador sobre `envelock_vm.c`,
`-Werror=sizeof-array-argument`, la documentación de las directivas que solo se leen al arrancar, y las
descargas lentas de `build-windows.ps1`. Después se recompilaron todos los binarios de `prebuilt/`.

**Reverificación final previa a la publicación (2026-11-18, máquina sin carga).** Antes de etiquetar la
1.1.0, se ensayaron en local los propios comandos de la CI en una máquina sin otra carga y se recompiló una
vez más cada binario NTS a partir del código fuente del commit. El comando unix de la CI,
`ENVELOCK_REQUIRE_NATIVE=1 python -m pytest -q tests` en PHP 8.3, dio **1768 superados, 50 omitidos, 0
fallidos** — incluido `test_release_guard`, tras regenerar `docs/reports/`. Los cinco loaders de Linux de la
versión recompilados con `build-unix.sh` pasan `test_native.py` con **0 fallidos** cada uno (8.4 ZTS
idéntico byte a byte al loader ya probado). Las cuatro DLL NTS de Windows recompiladas con
`build-windows.ps1` pasan con **964 superados, 0 fallidos** cada una; el único timeout de carga de la DLL
8.5 NTS en la primera pasada (un arranque en frío de `php.exe` que alcanzó un límite de 3 s como cuarta
compilación seguida — un test de la VM cuya ruta `input=0` es un simple retorno en un `else`, así que no hay
falta de terminación) no se repitió al recompilar la 8.5 sola.
`scripts/check_release.py --require-complete` pasa.

| Dónde | Batería | Resultado |
|---|---|---|
| AlmaLinux 8 (WSL1), OpenSSL 3.5.9 estático, compilación de prueba del loader | `test_native.py` + `test_bytecode_guard.py` + `test_prebuilt.py`, PHP 8.2.35 NTS | 1038 superados, 28 omitidos, 0 fallidos |
| Ídem | PHP 8.3.36 NTS | 1038 superados, 28 omitidos, 0 fallidos |
| Ídem | PHP 8.4.27 NTS | 1044 superados, 22 omitidos, 0 fallidos |
| Ídem | PHP 8.4.27 ZTS (sin temporizadores de tiempo máximo de ejecución) | 1002 superados, 64 omitidos, 0 fallidos |
| Ídem | PHP 8.5.12 NTS | 1040 superados, 26 omitidos, 0 fallidos |
| Ídem, CPython 3.12 | guarda de publicación, auditoría del encoder, empaquetado PIE, comprobador de capas (tras regenerar las evidencias) | 169 superados, 12 omitidos, 0 fallidos |
| Ídem, PHP 8.3.6, código fuente final | toda la batería, `scripts/regen-reports.sh` → `docs/reports/junit-php-8.3.6.xml` | 1818 tests, 0 fallidos, 0 errores, 50 omitidos |
| Ídem, cada loader de Linux **de la versión** de `prebuilt/` (8.2, 8.3, 8.4 NTS/ZTS, 8.5) | `test_native.py` contra el `.so` distribuido | 976–981 superados, 0 fallidos cada uno; 8 errores cada uno, todos `test_core_*`, cuyo fixture compila la biblioteca criptográfica desde el código fuente y en esa ejecución no tenía la ruta de `pkg-config` del OpenSSL estático; repetidos con ella: 8 superados (8.2, 8.5) |
| Ubuntu 24.04 (WSL1), su propio PHP 8.3.6 y OpenSSL 3.0.13 | `php-8.3-nts/envelock.so` de la versión: dos proyectos empaquetados (uno con `--vault-strings`), un script en claro, un fichero manipulado | se ejecutó, se ejecutó, se ejecutó, rechazado |
| Windows 11, compilación de prueba sin conexión de la DLL 8.4 NTS (el PHP SDK y el devel pack en caché) | `test_native.py` | 964 superados, 76 omitidos, 0 fallidos |
| Windows 11, cada una de las ocho DLL **de la versión** (`build-windows.ps1`) | `test_native.py` | 964 superados, 77 omitidos, 0 fallidos cada una (8.5 NTS: repetido en una máquina sin carga, ver abajo) |
| Windows 11, CPython 3.12.10, PHP 8.3.33 ZTS CLI, código fuente final | toda la batería (los tests nativos se omiten sin una DLL compilada) | 775 superados, 1055 omitidos, 1 fallido (ver abajo); ese test repetido: superado |

Dos resultados necesitaron una segunda ejecución, ambos por la carga, no por el código: con tres trabajos
pesados a la vez (la batería de Windows, las compilaciones de los loaders de Linux y los tests de una DLL) un
`php -r` de un test de la VM superó su límite de 10 s con la DLL 8.5 NTS (la ejecución tardó 52 minutos en
vez de 15) y el fuzzer del ofuscador su límite de 600 s en la batería de Windows (36 minutos en vez de 15).
La DLL 8.5 NTS se recompiló y se probó en una máquina sin carga (964 superados, 0 fallidos) y el fuzzer pasa
solo (293 s). Una ejecución anterior con la DLL de prueba de Windows perdió su PHP a partir de la mitad (el
propio `php.exe` devolvía STATUS_DLL_NOT_FOUND, incluso sin Envelock cargado); no se encontró la causa, y el
PATH del usuario, en el que unas compilaciones detenidas a mano habían dejado seis carpetas de compilación,
se restauró a su valor guardado; las ejecuciones siguientes, con un vigilante sobre `php.exe`, salieron
limpias.

Cada corrección nueva se comprobó con la corrección deshecha (una compilación temporal por mutación en C, 14
en total): todos los tests que la cubren fallaron, la de `sizeof` detuvo la compilación (`-Werror`), y las
dos correcciones solo de Windows se comprobaron con la DLL anterior, donde sus tests fallan. Tres mutaciones
pasaron inadvertidas al principio y mostraron huecos en los tests, no en las correcciones: el test de
reproducibilidad incorporó tipos unión de clases y parámetros variádicos, un test de valgrind pregunta ahora
a memcheck por cada byte de una imagen escrita, y el test del cerrojo del reloj falla a los 30 s en vez de
quedarse colgado. H-09 también se comprobó con código real: los 103 ficheros `.php` compilables del árbol de
código fuente de PHP 8.4 dan la misma imagen en procesos separados y después de otro fichero.
`clang --analyze` sale limpio en las fuentes propias del loader; ruff y bandit salen limpios;
`docs/reports/` se regeneró con el código fuente final y `scripts/check_release.py --require-complete` pasa.

Los binarios recompilados: los cinco loaders de Linux con `build-unix.sh` en AlmaLinux 8 (gcc 8.5, OpenSSL
3.5.9 estático, `ENVELOCK_MAX_GLIBC=2.28`; cada uno necesita GLIBC_2.25 como máximo, tiene prueba de carga y
no lleva ninguna cadena de la máquina de compilación), las ocho DLL de Windows con `build-windows.ps1` (las
mismas toolchains que la recompilación de la 1.1 de abajo). Los dos asistentes se recompilaron el 2026-11-17
tras el último cambio del encoder y del asistente (ambos pasan `--selftest`). Hashes: `prebuilt/SHA256SUMS`.

## Auditoría del código de la 1.1.0 (2026-11-17, más tarde): código fuente corregido y probado, `prebuilt/` sin recompilar

La auditoría interna (`docs/AUDITORIA.md` Pasada 35, `CHANGELOG.md`) cambió el loader, la capa de bytecode,
el encoder, el asistente y los scripts; `prebuilt/` es anterior a todo ello y hay que recompilarlo antes de
publicar la 1.1.0. Lo que se ejecutó sobre el código fuente corregido:

| Dónde | Batería | Resultado |
|---|---|---|
| AlmaLinux 8 (WSL1), OpenSSL 3.5.9 estático, compilación de prueba del loader | `test_native.py` + `test_bytecode_guard.py` + `test_prebuilt.py`, PHP 8.2.35 NTS | 1033 superados, 25 omitidos, 1 fallido (ver abajo) |
| Ídem | PHP 8.3.36 NTS | 1033 superados, 25 omitidos, 1 fallido (ver abajo) |
| Ídem | PHP 8.4.27 NTS (tiene php-cgi y session) | 1039 superados, 20 omitidos, 0 fallidos |
| Ídem | PHP 8.4.27 ZTS (sin temporizadores de tiempo máximo de ejecución) | 999 superados, 58 omitidos, 2 fallidos (ver abajo) |
| Ídem | PHP 8.5.12 NTS | 1035 superados, 24 omitidos, 0 fallidos |
| Windows 11, compilación de prueba de la DLL con `build-windows.ps1` (PHP 8.4 NTS) | `test_native.py` | 960 superados, 74 omitidos, 0 fallidos |
| AlmaLinux 8, CPython 3.12 | guarda de publicación, auditoría del encoder, empaquetado PIE, comprobador de capas | 168 superados, 12 omitidos, 1 fallido (las evidencias desfasadas, antes de regenerarlas) |
| Ídem, PHP 8.3.6, código fuente final | toda la batería, `scripts/regen-reports.sh` → `docs/reports/junit-php-8.3.6.xml` | 1811 tests, 0 fallidos, 0 errores, 48 omitidos |
| Windows 11, CPython 3.12.10, PHP 8.3.33 ZTS CLI, código fuente final | toda la batería (los tests nativos se omiten sin una DLL compilada) | 776 superados, 1048 omitidos, 0 fallidos |

Los fallos estaban en dos tests, no en el loader: el test nuevo de sesiones necesita la extensión session,
con la que no están compilados los PHP de prueba 8.2/8.3/ZTS, y un test basado en gdb suponía un PHP NTS y se
ejecutó en ZTS solo cuando se instaló gdb (como dependencia de valgrind). Ahora ambos se omiten ahí;
repetidos en 8.2 y en 8.4 ZTS tras el cambio: omitidos como se esperaba. El resto de la matriz no se volvió
a ejecutar por ese cambio que solo afectaba a los tests.

Tras la matriz, las evidencias regeneradas mostraron un diagnóstico del analizador de Clang en `envelock.c`
(un falso positivo en la nueva ruta de bail-out: el analizador no podía relacionar `ZVAL_UNDEF` con el tipo
leído después de `setjmp`). La ruta se reestructuró para que el manejador del bail-out lea un indicador
`volatile` explícito y una bóveda en claro a medio construir la borre su propio parser; Clang vuelve a salir
limpio, los 168 tests de bóveda, sesiones y literales pasan en PHP 8.4, y toda la batería pasa en PHP 8.3.6
(fila de arriba, regenerada después de ese cambio). La DLL de prueba de Windows se compiló antes de este
último cambio, independiente de la plataforma. `docs/reports/` se regeneró con el código fuente final (ruff,
bandit y pip-audit limpios, sin diagnósticos de Clang, sin errores de ASan/UBSan, OpenSSL y nombre del host
registrados correctamente) y `scripts/check_release.py --require-complete` pasa.

Cada corrección se comprobó con la corrección deshecha: las diez correcciones en C con una compilación
temporal del loader por mutación (todos los tests que la cubren fallaron), las de Python, del asistente, de
la puerta de publicación y del preflight editando el fichero y restaurándolo byte a byte. Velocidad, medida
con el loader de antes y de después (WSL1, PHP 8.4, php-cgi, un paquete por defecto de 300 ficheros): con
una licencia vinculada a máquina+IP, 84 → 44 ms por petición en caliente (llamadas al sistema de cuatro
peticiones 39 682 → 9 381); sin licencia, ningún cambio medible del tiempo real (verificaciones Ed25519 5 →
2 en cuatro peticiones, 0.8 % menos instrucciones).

## Segunda auditoría del código de la 1.1.0 (2026-11-17): código fuente corregido y probado, `prebuilt/` sin recompilar

Las correcciones de la segunda auditoría (`CHANGELOG.md`: C-05 corregido en el emisor y en el loader,
H-1…H-6) cambian el loader y el encoder **después** de la recompilación de la 1.1 de abajo, así que los
binarios de `prebuilt/` son anteriores a ellas: su capa de bytecode aún tiene la primera corrección,
incompleta, de C-05 (un paquete `--bytecode` que llama a un método estático interno provoca un crash en PHP
8.3.6). Hay que recompilarlos a partir de este código fuente (`docs/BUILDING.md` §8) antes de publicar la
1.1.0. Lo que se ejecutó sobre el código fuente corregido:

| Dónde | Batería | Resultado |
|---|---|---|
| AlmaLinux 8 (WSL1), OpenSSL 3.5.9 estático, compilación de prueba del loader | `test_native.py` + `test_bytecode_guard.py` + `test_prebuilt.py`, PHP 8.2.35 NTS | 1016 superados, 22 omitidos, 0 fallidos |
| Ídem | PHP 8.3.36 NTS | 1016 superados, 22 omitidos, 0 fallidos |
| Ídem | PHP 8.4.27 NTS | 1018 superados, 20 omitidos, 0 fallidos |
| Ídem | PHP 8.4.27 ZTS (compilado sin temporizadores de tiempo máximo de ejecución, que WSL1 no tiene) | 985 superados, 53 omitidos, 0 fallidos |
| Ídem | PHP 8.5.12 NTS | 1017 superados, 21 omitidos, 0 fallidos |
| Ídem, PHP 8.3.6 (la versión en la que C-05 provocaba el crash) | toda la batería, `scripts/regen-reports.sh` → `docs/reports/junit-php-8.3.6.xml` | 1757 tests, 0 fallidos, 0 errores, 43 omitidos |
| Windows 11, CPython 3.12.10, PHP 8.3.33 ZTS CLI | toda la batería (los tests nativos se omiten sin una DLL compilada) | 738 superados, 1030 omitidos, 0 fallidos |

En 8.4 ZTS la primera ejecución tuvo un fallo, en el test y no en el loader:
`test_server_loader_exposes_no_bytecode_emit_or_run_surface` suponía un PHP NTS (corregido, `CHANGELOG.md`).
C-05 se demostró en una compilación de PHP 8.3.6: con el código fuente de la 1.1.0 los tests de regresión
sufren un crash (SIGSEGV); con solo el emisor corregido, una imagen emitida a la manera antigua sigue
provocando el crash; con ambas correcciones pasan. `docs/reports/` se regeneró (ruff, bandit y pip-audit
limpios, sin diagnósticos del analizador de Clang, sin errores de ASan/UBSan) y
`scripts/check_release.py --require-complete` pasa; un byte añadido a un fichero fuente fijado hace que
falle por desfasado.

## Recompilación de la 1.1 (2026-11-16/17)

Todos los binarios de `prebuilt/` se recompilaron a partir del código fuente de la 1.1, que cierra la
auditoría consolidada de segunda pasada (36 hallazgos; `CHANGELOG.md`). El loader cambió por **C-10**
(rechazo+avance del reloj bajo un único `flock`), **C-11** (rechazada la mezcla de versiones a través de un
enlace simbólico de directorio), **C-16** (`envelock.allow_bytecode` vale "auto" por defecto), **C-29**
(SHA-256 de la identidad, `ENVLKID4`) y **C-31** (stub que falla en cerrado (fail-closed): HTTP 500, código
de salida distinto de cero), así que todos los hashes de loaders y asistentes difieren del registro de la
1.0.0 de abajo. La toolchain de compilación no cambia (AlmaLinux 8 / gcc 8.5 / OpenSSL 3.5.9 estático para
los cinco loaders de Linux; VS Build Tools 2022 — MSVC 14.29 para 8.2–8.3, 14.44 para 8.4–8.5 — y Windows
SDK 10.0.19041 para las ocho DLL de Windows). Cada una de las ocho DLL de Windows pasa
`tests/test_native.py` (**948 superados, 68 omitidos, 0 fallidos** en 8.4 NTS); los cinco loaders de Linux
se recompilan y pasan las puertas de prueba de carga y de seguridad/portabilidad de `build-unix.sh`
(exportan solo `get_module`, símbolo más alto GLIBC_2.25, sin OpenSSL del sistema); los dos asistentes se
recompilaron (PyInstaller 6.22.3) y pasan `--selftest` (el de Linux bajo Xvfb). Los hashes de referencia
por fichero están en `prebuilt/SHA256SUMS`.

## Registro de compilación de la 1.0.0 — correcciones de la auditoría externa y recompilación (2026-11-12, `docs/AUDITORIA.md` Pasada 34)

El loader y el encoder cambiaron por los hallazgos H-01…H-08 de una auditoría externa (`CHANGELOG.md`).
Todos los binarios de `prebuilt/` se recompilaron a partir de ese código fuente: los 13 loaders y los dos
asistentes (los asistentes incluyen el encoder).

**Tests de regresión nuevos, cada uno ejecutado primero contra el código fuente sin cambios, donde falló:**
- el arnés de fork de H-01 (un hijo que terminaba borraba las claves de su padre);
- el arnés de fechas HTTP de H-06 (el parser antiguo aceptaba 10 fechas mal formadas).

Después, ejecutados contra el código fuente nuevo: ambos pasan.

**Linux** (AlmaLinux 8, glibc 2.28, OpenSSL 3.5.9 estático; WSL1). Loaders:

| Loader | Hash |
|---|---|
| 8.2 | `76c32562` |
| 8.3 | `7418641d` |
| 8.4 NTS | `8eebea19` |
| 8.4 ZTS | `225b2e02` |
| 8.5 | `5ee20ca7` |

Los cinco tienen como símbolo más alto GLIBC_2.25, solo necesitan libc, libdl y libpthread, y solo exportan
`get_module`.

| Ejecución | Resultado |
|---|---|
| `tests/test_native.py`, compilación del fixture, PHP 8.4 NTS | 993 superados, 14 omitidos, 3 fallidos — ver abajo |
| Ídem, los 3 de nuevo tras la corrección | 84 superados, 3 omitidos, 0 fallidos (en una ejecución de los tests que fallaban y los nuevos) |
| Dirigidos (OPcache, pre-flight, O3, identidad, manifiesto, sellado, licencia, reloj, protección de includes, manipulación, depuradores, hooks, endurecimiento (hardening), hora de confianza, memoria secreta, bóveda, comprobaciones del loader de la VM), PHP 8.2 / 8.3 / 8.5 NTS | 105 superados, 8 omitidos, 0 fallidos cada uno |
| Ídem, PHP 8.4 ZTS | 102 superados, 11 omitidos, 0 fallidos |
| `scripts/fpm_smoke.py` con los loaders **de la versión**, PHP 8.4 (OPcache real) y 8.5 | ALL PASS |
| Asistente de Linux `dcf59758` (glibc 2.28; necesita `libxcb.so.1`) | `--selftest` y `--e2e` OK |

Los tres fallos de la primera ejecución:
- Uno fue el `fork: Invalid argument` de WSL1 bajo presión de memoria; el test pasa por sí solo.
- Dos eran tests desfasados. Trataban el loader de `prebuilt/` como uno anterior a la VM v2. Como
  `prebuilt/` se recompila a partir del código fuente actual, no lo es. Antes pasaban sin probar nada: ese
  loader no cargaba en glibc 2.28, y la CI no tiene binarios de `prebuilt/`. Ahora se ejecutan solo contra
  un loader anterior a la v2 que se pueda cargar, y en otro caso se omiten con ese motivo.

**Windows** (PHP oficial 8.2.35, 8.3.36, 8.4.27, 8.5.12; la misma toolchain que abajo). Las ocho DLL
pasaron las puertas de `build-windows.ps1`.

| Ejecución | Resultado |
|---|---|
| `tests/test_native.py`, 8.4 NTS | 946 superados, 64 omitidos, 0 fallidos |
| Dirigidos (las áreas de Linux menos hooks, endurecimiento y las comprobaciones del loader de la VM), 8.2 NTS/TS, 8.3 NTS/TS, 8.4 TS, 8.5 NTS/TS | 84 superados, 21 omitidos, 0 fallidos cada una |
| **Flujo `--bytecode` real** (primera vez en Windows), PHP 8.4 NTS | ver abajo |
| Asistente de Windows `c310e737` | `--selftest` y `--e2e` OK |

El flujo `--bytecode` real: una DLL emisora para el momento de empaquetar (`--enable-envelock-bcemit`, nunca
distribuida) empaqueta una app pequeña — clases, un enum, propiedades readonly, un generador, closures con
estado estático, excepciones, `match`, `__DIR__`. La DLL de **producción** la sirve; esa DLL no expone ni
`envelock_bc_emit` ni `envelock_bc_run`. La salida es idéntica a la del código fuente en claro ejecutado por
el mismo PHP. Una copia movida fuera de su raíz de despliegue falla, como está documentado.

El análisis de los ejecutables no encuentra ninguna cadena de la máquina de compilación: las únicas
coincidencias son texto dentro de las propias bibliotecas de Python y de Tcl/Tk.

**CI de GitHub** sobre ese código fuente (commit `c1549cf`, el repositorio ya público): **los 24 jobs en
verde**. Ubuntu 22.04 PHP 8.2 y 8.4: 1671 superados, 30 omitidos; macOS 15 PHP 8.4 y 8.5: 1656 y 1657
superados; ARM64 PHP 8.4: 1671 superados. El arnés de fork de H-01 y el de fechas de H-06 se ejecutan allí
en un kernel con `memfd_create`.

**No ejecutado en esta ronda:**
- Todo el árbol `pytest tests` en Windows. Solo se ejecutó `tests/test_native.py`, más los tests del
  encoder, del asistente, de PIE y de `prebuilt`, que pasan.
- `tests/test_bytecode_guard.py` con las DLL de Windows solo para tests. La capa de bytecode no cambió en
  esta ronda, y la CI ejecuta ese fichero en Linux y macOS.

## CI de GitHub — en verde en todas las plataformas (2026-11-12)

El código fuente se subió a su repositorio de GitHub (privado al principio, público desde el 2026-11-12:
<https://github.com/miguelenred/envelock>) y el workflow completo (`.github/workflows/checks.yml`) se
ejecutó de principio a fin. Tras cuatro ejecuciones — las tres primeras corrigiendo la portabilidad del
**arnés de tests** y del workflow, nunca del loader — **pasan los 24 jobs** (commit `ebbd326`): `static`,
`fuzz`, `static-php`, `bench`, `fpm`, `frameworks`; `unix` en **ubuntu-22.04** y **macOS 15** para PHP
8.2/8.3/8.4/8.5; `linux-arm64` para 8.3/8.4; y `windows` para 8.2–8.5 × NTS/TS. Es la primera vez en este
proyecto que se compila el loader y se ejecuta la batería en **macOS** y en **ARM64**.

Lo que encontraron las ejecuciones de la CI (todo cuestiones del arnés de tests o de la plataforma, con el
loader comportándose correctamente — cada una reproducida antes de cambiar un test):
- **Compilación en macOS:** las capas de bytecode incluidas en el árbol (vendored) usaban
  `madvise(MADV_DONTDUMP)`, que macOS no tiene; ahora pasan por una única macro `ENVELOCK_DONTDUMP` (que no
  hace nada donde falta el indicador). El número de líneas no cambia, y un loader de Linux 8.4 NTS recompilado es idéntico byte a byte al que había entonces en `prebuilt/` (`a8ced333…`; recompilado después para la Pasada 34).
- **Tests antidepurador y de hora de confianza en Linux:** ambos dependen de ptrace (el segundo a través de
  `strace`). Los runners de GitHub restringen ptrace, y el loader vuelve el proceso no volcable
  (non-dumpable) al arrancar, así que `strace` pierde visibilidad del `connect()` posterior. El test
  antidepurador se omite con ptrace restringido; el test de hora de confianza se ejecuta con el
  endurecimiento de memoria desactivado (como hace su hermano de O3) para que `strace` pueda observar la
  conexión. Comprobado en AlmaLinux 8 que el loader publicado sí intenta la consulta al arrancar.
- **Licencia vinculada a la máquina en macOS:** la huella de la máquina lee fuentes que solo existen en
  Linux, así que macOS (como Windows) no informa de ninguna identidad y rechaza una licencia vinculada a la
  máquina por falta de ella — la vinculación a la máquina es solo para Linux (`docs/MANUAL.md`,
  `docs/SEGURIDAD.md`). Una licencia sin vincular funciona en todas partes.
- **Portabilidad de la batería:** el test de virtualize carga `ext/tokenizer` cuando PHP lo trae como módulo
  compartido; los tests de identidad, TracerPid, colisión de mayúsculas/minúsculas y guarda de publicación
  ya no suponen Linux ni Windows. Lint (Ruff, Bandit) limpio. Workflow: FPM en ubuntu-24.04, el job de bench
  compila el loader emisor, el job de Windows usa una identidad desechable (el encoder rechaza las claves de
  demostración públicas).

## Correcciones de hosting y recompilación (2026-11-11/12)

El loader cambió después de la validación nativa en Windows de abajo: OPcache desactivado por sitio y el
Phar de Debian/Ubuntu ya no hacen que rechace los ficheros protegidos (HOST-1, HOST-6), la hora de confianza
también carga el bundle de CA del sistema, y `config.m4` lleva el endurecimiento para las compilaciones
desde código fuente de PIE (`docs/AUDITORIA.md`, Pasada 33). Todos los binarios de `prebuilt/loader/` se
recompilaron a partir de ese código fuente.

**Windows** (las ocho DLL que ahora están en `prebuilt/loader/windows-x64/`, la misma toolchain que abajo,
todas las puertas de `build-windows.ps1` superadas — exportaciones, símbolos prohibidos, flags de
endurecimiento, ninguna ruta de la máquina de compilación), PHP oficial de php.net 8.2.35, 8.3.36, 8.4.27,
8.5.12:

| Ejecución | DLL | Resultado |
|---|---|---|
| Toda la batería (`pytest tests`) | 8.4 NTS | 1589 superados, 105 omitidos, 3 fallidos — los tres fallos conocidos de `test_prebuilt`/`test_release_guard` por los 55 ficheros que faltan en este árbol (abajo) |
| `tests/test_native.py` | 8.2 NTS | 946 superados, 60 omitidos, 0 fallidos |
| Dirigidos: OPcache, pre-flight, open_basedir, O3, identidad, manifiesto, sellado, licencia, reloj, protección de includes, manipulación, depuradores, multibyte | 8.2 TS, 8.3 NTS/TS, 8.4 TS, 8.5 NTS/TS | 69 superados, 17 omitidos, 0 fallidos cada una |
| `tests/test_bytecode_guard.py` (DLL solo para tests) | 8.2, 8.3, 8.4, 8.5 NTS | 12, 12, 12, 13 superados, 0 fallidos |
| Parte de bytecode/VM de `tests/test_native.py` (DLL solo para tests) | 8.4 NTS | 856 superados, 3 omitidos, 0 fallidos |

La batería nativa completa no se repitió con las seis DLL que tuvieron la ejecución dirigida: la máquina
tiene una CPU compartida con las compilaciones de Linux. El job de Windows de la CI la ejecuta para cada versión y modo de thread safety con las DLL que compila él mismo.

## Validación nativa en Windows y auditoría adversarial (2026-11-10)

La primera ejecución en un Windows real (Windows 11 x64, una CPU), seguida de una auditoría hostil en cinco
partes cuyos hallazgos se corrigieron todos y se volvieron a probar con binarios recién compilados. Cada
hallazgo, con su estado, está en `docs/AUDITORIA.md` (Pasada 32) y `CHANGELOG.md`.

**Loaders de Windows** (`prebuilt/loader/windows-x64/`, 8 DLL): compilados de forma nativa con
`scripts/build-windows.ps1` a partir del código fuente posterior a la auditoría — Visual Studio Build Tools
2022 (MSVC 14.29 para PHP 8.2/8.3, 14.44 para 8.4/8.5), `BuildPhpExtension` 1.9.0, PHP SDK 2.8.1.
Comprobado en cada DLL: solo exporta `get_module`; las DLL de producción no contienen
`envelock_bc_emit`/`envelock_bc_run`/`envelock_trusted_time`; DYNAMICBASE, HIGHENTROPYVA, NXCOMPAT y CFG
están activados; el registro de depuración nombra solo `php_envelock.pdb`; no hay incrustada ninguna ruta de
la máquina de compilación (nombre de usuario, perfil, TEMP o carpeta del código fuente) — el script de
compilación rechaza ahora una DLL que tenga alguna. Las DLL NTS llevan la capa de bytecode; las DLL TS son
solo de código fuente (ENV-2026-03).

**`tests/test_native.py` contra cada DLL de producción**, PHP oficial de php.net 8.2.35, 8.3.36, 8.4.27,
8.5.12:

| DLL | Superados | Omitidos | Fallidos |
|---|---|---|---|
| 8.2 NTS, 8.2 TS, 8.3 NTS, 8.3 TS, 8.4 TS | 932 | 70 | 0 |
| 8.4 NTS | 932 | 70 | 0 (y toda la batería, abajo) |
| 8.5 NTS, 8.5 TS | 943 | 59 | 0 |

Los omitidos son tests que necesitan lo que Windows no tiene aquí (permisos POSIX, FIFOs, `/proc`, `strace`,
un compilador de C y `phpize` para compilar módulos de prueba, root, una identidad de máquina) o que
necesitan un emisor (los tests de emisión de bytecode se omiten con una DLL de producción, como deben; se
ejecutan con las DLL de prueba de abajo).

**Toda la batería** (`pytest tests`, DLL 8.4 NTS): 1572 superados, 115 omitidos, **3 fallidos** — los tres
son `test_prebuilt.py`/`test_release_guard.py` informando de los mismos 55 ficheros que `SHA256SUMS` lista
pero que faltan en el ZIP completo del que procede este árbol (Makefiles, `install-sh`, ficheros `.o` y
archivos de test de CPython bajo `third_party/` y `prebuilt/python/`). Se restauran, por hash, cuando se
generan los ZIP de la versión.

**Capa de bytecode y su guarda contra crashes** (DLL solo para tests compiladas con
`--enable-envelock-bcrun-unsafe`, nunca distribuidas, 8.2–8.5 NTS): `tests/test_bytecode_guard.py` 12–13
superados por versión, la parte de bytecode/VM de `tests/test_native.py` 856 superados por versión, 0
fallidos. Barridos de corrupción que fuerzan cada palabra de 4 bytes de una imagen de bytecode a
`0x7fffffff` (y `0xffffffff` en 8.4), con un error fatal de PHP lanzado tras cada rechazo: 3514–3831
imágenes por ejecución, **0 crashes** en todas las versiones; los cuatro offsets que provocaban un crash en
el siguiente fatal antes de BC-1 terminan ahora en el fatal de PHP esperado (exit 255).

**Fuzzers** (semilla 20261110): semántica de la VM 500 programas / 8000 entradas, flujo de control de la VM
500 / 3,500, VM malformada 5,000, ofuscador 500 (todas las combinaciones de flags), renombrado del AST 2 ×
300 paquetes, observadores de nombres 300 — **0 divergencias, 0 crashes**.

**De extremo a extremo** (sirviendo la DLL de producción 8.4 NTS): una app pequeña empaquetada como código
fuente y como `--bytecode --deploy-root`, servida por `php -S`, idéntica byte a byte a la app en claro;
Laravel 13.40 real (10 rutas, traspaso de la sesión a través de despliegue y rollback) y Symfony 8.1 (7
rutas) empaquetados como bytecode, idénticos. El comando sugerido por el recomendador de opciones,
empaquetado tal como se imprime a través de la CLI en ambas apps (código propio y carpeta completa de la
aplicación): todas las rutas web y la consola (`artisan route:list`, `bin/console debug:router`) coinciden
con la app sin proteger, con la única diferencia de los números de línea de las closures que `--compact`
colapsa (documentado).

**Ejecutable del asistente** (`prebuilt/assistant/windows-x64/`): recompilado de forma nativa con CPython
3.12.10 y PyInstaller 6.22.3 a partir de `gui/envelock-assistant.spec`; `--selftest`, `--e2e` y `--e2e` con
un PHP 8.4 real pasan; un análisis de todos los ficheros incluidos no encuentra ninguna ruta de la máquina de
compilación.

**Tests de Python**: incluidos en la ejecución de toda la batería de arriba; los ficheros del encoder, del
asistente y del recomendador se repitieron tras el último cambio (199 superados, 10 omitidos).

**Después de estos recuentos (2026-11-11):** se corrigió el helper de tests de OPcache — los 11 tests de
OPcache contados arriba entre los omitidos en 8.2–8.4 nunca habían encontrado `php_opcache.dll` bajo
`php -n` — y se añadieron dos tests de pre-flight (`docs/HOSTING.md`).
`-k "preflight or opcache or open_basedir"`: **14 superados, 0 omitidos, 0 fallidos en cada una de las ocho
DLL.** Toda la batería no se repitió tras este cambio.

## Linux: loaders portables, compilados y probados (2026-11-12)

**Compilación.** AlmaLinux 8.10 (glibc 2.28) bajo WSL1 en esta máquina (una CPU), gcc 8.5, OpenSSL 3.5.9
enlazado estáticamente, PHP 8.2.35, 8.3.36, 8.4.27 (NTS y ZTS) y 8.5.12 compilados a partir de los tarballs
de php.net; `scripts/build-unix.sh` con `ENVELOCK_OPENSSL_STATIC` y `ENVELOCK_MAX_GLIBC=2.28`. Medido en cada
uno de los cinco loaders: solo necesita `libc`, `libdl`, `libpthread`; GLIBC_2.25 como máximo; solo exporta
`get_module`; carga (`php --ri envelock`) y no expone ninguna función de emisión/ejecución de bytecode.

**Tests** (`tests/test_native.py` y `tests/test_bytecode_guard.py` compilan su propio módulo de prueba a
partir del mismo código fuente con el mismo OpenSSL estático, más las funciones de test de bytecode):

| Ejecución | PHP | Resultado |
|---|---|---|
| Batería nativa completa + guarda de bytecode | 8.4 NTS | 1002 superados, 13 omitidos, 4 fallidos — los cuatro son límites de WSL1 (abajo); repetidos después de que los tests aprendieran a detectarlos: 3 superados, 4 omitidos, 0 fallidos |
| Dirigidos (OPcache, pre-flight, O3/hooks, identidad, manifiesto, sellado, licencia, reloj, protección de includes, manipulación, depuradores, endurecimiento, hora de confianza) | 8.2, 8.3, 8.5 NTS | 87 superados, 0 fallidos cada uno (8.2: 2 fallos de WSL1 antes de la detección, igual que arriba) |
| Ídem | 8.4 ZTS | 85 superados, 7 omitidos, 0 fallidos |
| `tests/test_bytecode_guard.py` | 8.2, 8.3, 8.5 NTS | 10, 10, 11 superados, 0 fallidos |
| `scripts/fpm_smoke.py` (peticiones reales a PHP-FPM, proceso maestro como root + pool `nobody`, casos de OPcache, incluido OPcache activado en el proceso maestro y desactivado en el pool) | 8.4, 8.5 NTS | ALL PASS |
| PHP de distribución: Ubuntu 24.04, su propio PHP 8.3.6 y OpenSSL 3.0.13, loader en el `php.ini` principal (Phar, OPcache, openssl desde `conf.d`), CLI y `php-cgi` | 8.3 NTS | los ficheros protegidos se ejecutan; OPcache desactivado en tiempo de ejecución aceptado (CLI y CGI); OPcache activado sin opt-in rechazado; la extensión `openssl` de PHP funciona en el mismo proceso; comprobación pre-flight correcta |

**Lo que WSL1 no puede ejecutar, y por qué** (cada uno se omite ahora con su motivo en vez de fallar): el
bloqueo de memoria de `envelock.harden_memory` se concede pero WSL1 siempre informa `VmLck: 0 kB`; WSL1 no
tiene `PTRACE_SEIZE` (test del tracer), ni `memfd_create` (el arnés que sustituye a `memfd_secret`), y no
entrega el temporizador de `max_execution_time` de PHP (comprobado solo con PHP, sin el loader). Necesitan
un kernel Linux normal y no se ejecutaron en uno en esta ronda; los jobs de Linux de la CI los ejecutan.

**ZTS.** A WSL1 también le falta el `timer_create` que usan los temporizadores de tiempo máximo de ejecución
de PHP 8.4 ZTS, así que ese PHP ni siquiera arranca allí. El loader ZTS se compila contra las cabeceras ZTS
normales y se le hicieron pruebas de carga y tests con un PHP ZTS compilado con
`--disable-zend-max-execution-timers`; esa opción solo cambia el final de `executor_globals`, después de
todos los campos que usa el loader (comprobado en el código fuente de la 8.4).

**Encontrado y corregido al hacerlo.** Dos arneses de tests: el test de regresión del estado del reloj
(`test_o8_watermark_persists_under_a_long_lived_worker`) llamaba a `envelock_clock_advance` con 3 de sus 4
argumentos y se omitía en silencio en todas partes — ahora compila, se ejecuta y pasa; al mock de
`memfd_secret` le faltaba el número de syscall en cabeceras antiguas (el propio loader lo tiene).

## Historial anterior (entorno Linux, antes de la ejecución nativa en Windows)

Una segunda auditoría externa (33 hallazgos, todos reproducidos y corregidos con tests de regresión;
`docs/AUDITORIA-EXTERNA-ENV2026.md`) y una auditoría interna de endurecimiento precedieron a esta ejecución;
cuatro CMS (Drupal 11, Joomla 5, PrestaShop 9, WordPress) se validaron de extremo a extremo con el loader de
entonces (`docs/AUDITORIA.md`, Pasadas 19–31). Esas ejecuciones de los CMS no se repitieron después de esta
auditoría: su código fuente no está en esta máquina.

## Solo en la CI (no se puede compilar ni probar en este entorno)

- Loader de **macOS**: no hay SDK/toolchain en esta máquina, así que se compila y se ejecuta la batería
  completa **en la CI** (el job `unix` en macOS 15 para PHP 8.2–8.5, ahora en verde). Para distribuir un
  loader de macOS firmado y notarizado y los wheels desde un Mac, consulta `docs/PLATAFORMAS.md`.
- Loader de **ARM64**: igualmente compilado y probado **en la CI** (`linux-arm64`, PHP 8.3/8.4, en verde);
  aquí no hay ningún host ARM64.
