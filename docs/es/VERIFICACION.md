# Verificación (formato v2)

[English](../VERIFICACION.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

> **Checkout actual, noviembre de 2026:** la matriz de abajo es un registro histórico, no una
> validación multiplataforma reciente. La distribución completa incluye, bajo `prebuilt/` (todo en
> `prebuilt/SHA256SUMS`), los 21 loaders de la 1.2.0 (seis de Linux x86-64, diez de Windows x64, cinco
> de macOS en Apple silicon; cada uno compilado y pasado por `tests/test_native.py` por
> `.github/workflows/release.yml` en los runners de GitHub), los asistentes de Linux y Windows (el de macOS es un asset de la Release),
> las distribuciones portables de Python y el paquete de wheels; la distribución solo con código fuente
> no incluye ninguno. Los loaders y el asistente de macOS solo los ha probado la CI, no un Mac real. Consulta [prebuilt/README.md](PREBUILT.md) y la
> [hoja de ruta](ROADMAP-PROTECCION.md) del proyecto para ver los resultados de tests actuales y
> acotados, y los objetivos abiertos.

**Entorno histórico:** 24 de octubre de 2026 (actualizado el 1 de noviembre). Ubuntu 24.04 x86-64 (glibc 2.39), OpenSSL 3.0.13, Python 3.13, gcc/clang 18. PHP 8.3.6 de la distribución, y PHP 8.2.35, 8.4.27 (NTS y ZTS) y 8.5.12 compilados desde php-src.

Todas las evidencias de `docs/reports/` se **regeneran** ejecutando `scripts/regen-reports.sh` (no se editan a mano). Qué produce esta máquina y qué corresponde a la CI está en `docs/reports/README.md`.

**Procedencia de los artefactos publicados.** Todo loader y todo asset de PIE adjuntos a una GitHub Release desde la 1.1.2 llevan una **atestación** de artefacto de GitHub, generada por `.github/workflows/release.yml` (que además compila y prueba los 21 loaders —Linux x86-64, Windows x64, macOS arm64— y la app del asistente para macOS, cuyo ZIP también atesta). Comprueba la procedencia de un binario descargado frente al repositorio con `gh attestation verify <file> --repo miguelenred/envelock` antes de confiar en él; esto se suma a los hashes por fichero de `prebuilt/SHA256SUMS` y al propio `SHA256SUMS` de los assets.

## Verificación de la arquitectura anti-root (5 de noviembre de 2026)

Tras adoptar la continuación anti-root independiente (véase `docs/AUDITORIA.md`, pasada 15), se volvió a
ejecutar la batería de tests en este entorno. Estado honesto, nombrando explícitamente lo que no se pudo
verificar aquí.

| Comprobación | Herramienta / PHP | Resultado |
|---|---|---|
| Batería nativa completa (compilación + descifrado real) | `pytest ENVELOCK_REQUIRE_NATIVE=1`, PHP 8.3.6 (el único PHP de aquí con el tokenizer) | **985 passed / 0 failed / 9 skipped** (noviembre de 2026, tras la auditoría interna de endurecimiento — añade el fuzz de robustez frente a caídas del deserializador de bytecode y las regresiones del re-anclaje de `script->size`, y las regresiones de la guarda de publicación y de `__halt_compiler` en la parte de Python; 975 antes, tras la autoauditoría más dura — añade el barrido de truncamientos, el barrido de inversión de bytes de la carga útil, el test de barra final/varias entradas de sealed_cleartext y dos tests de estrés de reutilización de workers (50 sealed+vault en NTS, 40 sealed en ZTS). El subconjunto de seguridad del loader también pasa en **8.2, 8.4, 8.4-ZTS y 8.5** (35/35 cada uno). 970 después de que la primera ronda de autoauditoría añadiera `test_php_sealed_cleartext_allowlist_respects_path_boundary`, la regresión del bypass del límite de prefijo de sealed_cleartext; 969 después de que la ronda de la matriz de CMS añadiera `test_php_sealed_cleartext_allowlist` para la directiva `envelock.sealed_cleartext`; 968 tras las dos rondas de auditoría externa, con las regresiones de `clock_tolerance` negativo y de la marca de agua en workers de larga duración; 966/965/964/963/962/960 antes, el 8–9 de noviembre, y 956 el 5 de noviembre). Incluye la combinación ofuscación de AST→bytecode, ahora que 8.3.6 tiene a la vez el tokenizer y una capa de bytecode. (Ejecución anterior, antes de la capa de 8.3: 941/3/22, y los 3 fallos eran exactamente esa combinación.) Los cinco loaders de producción de Linux exportan cero símbolos `envelock_*` y no contienen ni `envelock_bc_emit` ni `envelock_bc_run` (las funciones de bytecode de la PoC, condicionadas a los flags explícitos de `./configure` `--enable-envelock-bcemit` / `--enable-envelock-bcrun-unsafe`, que una compilación de producción nunca pasa). |
| Encoder + batería de Python | `pytest --ignore=tests/test_native.py`, PHP 8.3.6 | **486 passed / 5 skipped** (9 de noviembre; añade `test_recommend_options_is_conservative_and_matches_the_cms_matrix` y los dos tests de acciones del asistente para el nuevo comando `recommend`, además de las regresiones de la auditoría externa para ENV-02/03/04 y NU-02/04/05, los detectores de `preflight` de cabecera FSE de WordPress y de `reads-own-docblock`, los tests del nonce de la bóveda y de los temporales de bytecode, y `test_project_url_allowed_but_other_personal_refs_flagged` para la URL de atribución de la página del proyecto) |
| Ida y vuelta de bytecode O1 (pack→cifrar→descifrar→deserializar→ejecutar, sin código fuente en el paquete) | nativo, PHP 8.2.35 / 8.3.6 / 8.4.27 / 8.5.12 | **13 / 13** de ida y vuelta de bytecode en cada una de las cuatro (capas por versión `extension/opcache/php8{2,3,4,5}/`); más 16/16 de bytecode+AST→bytecode en 8.3.6. En 8.2/8.5 no puede ejecutarse `test_bytecode_refuses_the_literal_vault` (su paso `--vault-strings` necesita el tokenizer, ausente en esas compilaciones de `/opt`); pasa en 8.3.6 |
| O2 manejo de secretos + O3 anti-rehook + O8 licencias/hora de confianza | nativo, PHP 8.4.27 | **27 / 27** |
| Fuzzer diferencial de la ofuscación global O6 | `scripts/fuzz_obfuscator.py`, PHP 8.3.6 | **0 divergencias** (salida original frente a transformada) |

**Verificación pendiente (bloqueada por el entorno, a cerrar en la CI / el entorno de Miguel):**

- **Combinación AST→bytecode.** *Resuelta el 5 de noviembre*: se añadió una capa de bytecode por
  versión para 8.3.6, que ya tiene el tokenizer, así que ahora ambos coexisten y la combinación pasa.
- **Capas de bytecode por versión.** *Hechas para 8.2, 8.3, 8.4 y 8.5* (5 de noviembre): las cuatro
  compilan y superan la ida y vuelta de bytecode. Diferencias por versión resueltas:
  `get_class_name_map_ptr` es `uint32_t` en 8.3 y `void` en 8.2/8.4/8.5; 8.5 dividió el cargador de
  SHM en `..._load_ex` (añadido al conjunto DROP del generador). Pendiente: ejecutar la combinación
  AST→bytecode en 8.2/8.5 en la CI (un PHP con el tokenizer y la capa de bytecode a la vez), ya que
  los 8.2/8.5 de `/opt` de aquí no tienen tokenizer. La capa de 8.6 (`extension/opcache/php86`) se
  añadió en la 1.2.0.
- **Laravel/Symfony reales de extremo a extremo (O11).** *Ejecutado el 2026-11-10* en Windows 11 nativo (PHP 8.4.27 NTS):
  Laravel 13.40 (10 rutas más un traspaso de sesión a través del despliegue y el rollback) y Symfony 8.1 (7 rutas)
  empaquetados como bytecode son idénticos a las aplicaciones en claro, y también lo es el comando sugerido por el
  recomendador de opciones ejecutado tal como se imprime (rutas web y consola). `scripts/framework-smoke.py`; `TEST-STATUS.md`.
- **CodeIgniter 4 y Magento 2.4 (aplicaciones reales).** *Ejecutado el 2026-11-19* en los runners de GitHub.
  CodeIgniter 4.7.6 con un fixture (7 rutas) empaquetado como bytecode es idéntico a la aplicación en claro siempre que
  `app/Config/Filters.php` se quede en claro (CodeIgniter lo tokeniza en tiempo de ejecución). Magento Open Source 2.4.8, con todo su núcleo empaquetado (14 138 ficheros), es idéntico en 15
  sondeos (12 páginas HTTP, llamadas REST y GraphQL y 3 comandos `bin/magento`) solo con cifrado, como
  bytecode y con las opciones de recommend, sobre MariaDB y OpenSearch. Medido una vez para mostrar la compatibilidad,
  como los cuatro CMS; no forma parte de la CI. `docs/DEPLOYING-APPS.md`.
- **Validación en tiempo de ejecución de las DLL de Windows.** *Hecha el 2026-11-10* en Windows 11 nativo con las
  compilaciones oficiales de PHP para Windows: las 8 DLL de entonces se compilaron allí (`scripts/build-windows.ps1`) y superaron
  `tests/test_native.py` con 0 fallos; véanse `TEST-STATUS.md` y `docs/AUDITORIA.md` (pasada 32). Desde la 1.2.0, las diez
  DLL (8.2–8.6) las compila y prueba `release.yml` en los runners de GitHub (966 superados, 76 omitidos, 0 fallidos cada una).
- **Loaders y asistente de Linux.** *Recompilados el 2026-11-12 y el 2026-11-19 (1.1.1)* a partir del
  código fuente de entonces como compilaciones portables (AlmaLinux 8, glibc 2.28+, OpenSSL enlazado) y probados ahí
  (los conjuntos anteriores, también en Ubuntu 24.04 con su propio PHP); los resultados, y lo que WSL1 no pudo ejecutar, en
  `TEST-STATUS.md`. *Para la 1.2.0*, los loaders los compiló y probó `release.yml` el 2026-11-29 en un contenedor
  AlmaLinux 8.10 (988 superados, 54 omitidos, 0 fallidos cada uno), y el asistente se compiló en AlmaLinux 8.10 bajo
  WSL1 (superó `--selftest` con Xvfb y `--e2e`).

## Lo que se ejecutó aquí

| Comprobación | Herramienta | Resultado | Informe |
|---|---|---|---|
| **Windows 11 nativo, tras la auditoría del 2026-11-10** (PHP oficial de php.net 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12, NTS y TS) | `scripts/build-windows.ps1` (8 DLL de producción + 4 DLL de test con `--enable-envelock-bcrun-unsafe`); `tests/test_native.py` por DLL; la batería completa en 8.4 NTS; `tests/test_bytecode_guard.py`; barridos de corrupción; los fuzzers; `scripts/framework-smoke.py`; el `--e2e` del asistente | batería nativa **0 failed** en las ocho DLL (932/70 skipped en 8.2–8.4, 943/59 en 8.5); batería completa 1572 passed / 115 skipped / 3 failed (los 55 ficheros que faltan en el ZIP completo, restaurados al construir los ZIP de la versión); guarda de bytecode y tests de bytecode 0 failed en 8.2–8.5; barridos 0 caídas; fuzzers 0 divergencias; Laravel y Symfony idénticos; las DLL solo exportan `get_module` y no incrustan ninguna ruta de compilación | `TEST-STATUS.md`, `docs/AUDITORIA.md` pasada 32 |
| Batería completa (compilación nativa + descifrado real) | pytest, `ENVELOCK_REQUIRE_NATIVE=1` (29 de octubre; repetida el 1 de noviembre, y de nuevo el 2 de noviembre tras las tres auditorías externas de la pasada 14 — el mínimo vinculado al desarrollador y el formato `ENVLKID3`, la protección de inclusión indexada por desarrollador, la ruta sellada normalizada léxicamente, la apertura del manifiesto en rutas UNC y las correcciones de E/S de la identidad en Windows) | **0 failed**: batería completa en PHP 8.3.6 — 372 recogidos, 367 passed, 5 skipped. La batería nativa `tests/test_native.py` (compilación de la extensión + descifrado real): **81 passed / 3 skipped** en PHP 8.3.6, incluidos los casos de `--vault-strings` (se ejecuta igual, las tablas por fichero no se cruzan, sin efecto sin el flag, una tabla de bóveda malformada pero firmada se rechaza limpiamente), el rechazo de `--no-ffi`, los cuatro casos de `--sealed` (PHP en claro bajo el árbol rechazado, `eval()` rechazado, ambos permitidos cuando el paquete no está sellado, y el PHP en claro fuera de la carpeta sellada sigue ejecutándose), los cinco casos de `--enforce-manifest` (se ejecuta intacto, rechaza un manifiesto borrado/ausente/manipulado, sin efecto sin el flag) y `test_php_eval_runs_without_any_protected_file` (regresión del fallo de inicialización a cero de `sealed_active` en ZTS descrito más abajo). Omitidos: los tests de ventanas (no hay Tkinter en ese Python; pasan por separado con pantalla: 33 tests del asistente), los casos exclusivos de Windows y los tests de strip/obfuscate en compilaciones de PHP sin el tokenizer | `junit-php-8.3.6.xml` (ya no se conserva; evidencia actual: `junit-php-8.4.27.xml`, 1892 tests, 0 fallidos, 2026-11-29) |
| Peticiones reales a PHP-FPM | `scripts/fpm_smoke.py` (como root: también proceso maestro root + pool `nobody`) | todas las comprobaciones pasan en PHP 8.2, 8.4 y 8.5 | — |
| Loaders incluidos en el repositorio (`prebuilt/loader/`, Linux x86-64; conjuntos preliminares de la 1.0.0, 2 de noviembre) | `tests/test_prebuilt.py` (comprueba `SHA256SUMS`, que los loaders incluidos no exportan símbolos `envelock_*`, y ejecuta el loader incluido que corresponde al PHP local) | **4 passed**. Los cinco loaders de Linux se recompilaron el 2 de noviembre a partir de las fuentes de la pasada 14 y ejecutan un fichero protegido con la identidad `ENVLKID3`; `SHA256SUMS` regenerado y verificado. Los loaders incluidos se compilan a partir de las mismas fuentes que la extensión compilada localmente y probada con 81/3 arriba | — |
| Loaders de Windows x64 (`prebuilt/loader/windows-x64/`; conjuntos preliminares de la 1.0.0, 2 de noviembre) | compilados con MSVC 14.11 + Windows SDK 10.0.22000 bajo Wine (`scripts/build-windows-wine.sh`, con `/CETCOMPAT`); `tests/test_native.py` con `ENVELOCK_TEST_EXTENSION` y PHP para Windows bajo Wine | las ocho DLL se recompilaron de nuevo el 2 de noviembre a partir de las fuentes de la pasada 14 (mínimo vinculado al desarrollador / `ENVLKID3`, protección de inclusión indexada por desarrollador, ruta sellada normalizada léxicamente, apertura del manifiesto en rutas UNC). Cada una es un módulo PE32+/x64 válido que exporta `get_module`. **La validación en tiempo de ejecución bajo Wine no pudo repetirse en esta sesión**: el Wine del entorno no tiene el runtime de VS2022 (14.44), así que las compilaciones de PHP para Windows no arrancan (PHP por sí solo falla igual, con independencia del loader) — la matriz de ejecución en Windows la valida el job de CI de Windows. La ejecución del 1 de noviembre descrita a continuación es la última matriz completa bajo Wine: las ocho DLL se ejecutaron el 1 de noviembre para los flags `--no-ffi`, `--sealed`, `--enforce-manifest` y `--vault-strings`, cada una con la batería nativa completa bajo Wine con su PHP para Windows correspondiente (los cuatro casos nativos de la bóveda se ejecutan y pasan en las ocho; la matriz de Wine también detectó un fallo exclusivo de PHP 8.5 en el que la CLI de la compilación imprimía un nuevo aviso de obsolescencia en stdout y corrompía el JSON de la transformación — corregido forzando `display_errors=stderr`): **0 failed en las ocho** (8.2.35, 8.3.36, 8.4.27 × NTS/TS → 59 passed, 19 skipped; 8.5.12 × NTS/TS → 70 passed, 8 skipped), NTS y TS idénticos por versión. La única diferencia entre versiones son 11 tests de coexistencia con OPcache que se omiten donde OPcache no está disponible bajo Wine (8.2–8.4) y se ejecutan (y pasan) en 8.5.12, donde se carga; los demás omitidos son idénticos entre versiones (phpdbg de la misma compilación, ACL de Windows, `VirtualLock` sin `/proc`, compilar una segunda extensión y el test de ruta de identidad no ASCII — su unidad Z: no puede presentar un nombre de fichero Linux no ASCII como el nombre UTF-16 que busca el loader, así que ENV-14 sigue siendo una comprobación para un Windows real). El rechazo de `--no-ffi`, los cuatro casos de `--sealed` y los cinco de `--enforce-manifest` se ejecutan y pasan en las ocho. **Esta matriz de Wine detectó una regresión de la variante thread-safe (ZTS) en la primera compilación de `--sealed`**: TSRM no inicializaba a cero el contador por petición `sealed_active`, así que en las DLL TS un worker que no había compilado ningún fichero protegido rechazaba `eval()` sin motivo y luego fallaba cuando un include en claro recorría la tabla de raíces sin inicializar (fallos de página no deterministas en las compilaciones TS; NTS y el ZTS nativo de Linux estaban limpios porque sus globales resultan empezar a cero). Corregido inicializando a cero `sealed_active` en GINIT y reiniciándolo en RINIT (como `request_ready`); test de regresión `test_php_eval_runs_without_any_protected_file`, y después las ocho DLL pasan. Entradas de PHP (SHA-256): php-8.2.35-nts `dcde2389…82d7`, -ts `188dc95c…1d25`, devel nts `490e2a13…744c`, ts `a3ec27c8…7162`; 8.3.36 nts `7c949fe8…f78f`, ts `c2bc745d…082d`, devel nts `c5634c64…3736`, ts `9250c338…acd4`; 8.4.27 nts `b4c0b797…22c3`, ts `ab56b5e4…6fb0`, devel nts `cb788965…d949`, ts `80984af3…db3`; 8.5.12 nts `768dfb66…82c`, ts `c073ba7b…add4b`, devel nts `7c1b6eb0…505c`, ts `bc90870e…c68a` (compilaciones de las fuentes oficiales, no los ficheros de php.net byte a byte). Los paquetes NuGet de Microsoft coincidían con el SHA-512 de su catálogo | — |
| Ejecutables del asistente (`prebuilt/assistant/`) | `--e2e` (con `ENVELOCK_E2E_PHP`: ejecuta un PHP real desde el ejecutable) | Linux x86-64 de forma nativa y Windows x64 bajo Wine: `--e2e` pasa (crear claves, empaquetar, reabrir, descarga de PHP). Los ejecutables de la 1.1.1 (2026-11-19) lo pasan de forma nativa en Linux y en Windows 11, con un PHP 8.4.27 real ejecutado desde el ejecutable (la comprobación de la ruta de búsqueda heredada). Los ejecutables de la 1.2.0 (2026-11-29, commit `3796216`) superan `--selftest` y `--e2e` de forma nativa en Windows 11 (CPython 3.12.10, PyInstaller 6.22.3 desde su fichero de bloqueo con hashes) y en AlmaLinux 8.10 bajo WSL1 (CPython 3.12.15, `--selftest` con Xvfb). El ejecutable de Windows incluye el runtime de Visual C++ 14.44 y `ctypes.wintypes` (necesario para el endurecimiento de las ACL de los ficheros nuevos en Windows). La corrección de la ruta de búsqueda heredada y las ACL de Windows no pueden reproducirse por completo bajo Wine: confírmalo en un Windows real | — |
| Bibliotecas compiladas desde `third_party/` con la red desactivada | OpenSSL 4.0.3 (`./Configure no-shared`), cffi 2.1.1, pycparser 3.12, cryptography 50.0.2 (crates incluidos en el proyecto, rustc 1.97) | 29 de octubre: cryptography compilado en 72 s, informa `OpenSSL 4.0.3`; los tests del encoder, de endurecimiento y del asistente pasaron con él (**151** en esa fecha); typing_extensions 4.16.0 también se compila sin conexión. Las fuentes de `third_party/` no han cambiado desde entonces; los tests de revisión añadidos entre el 31 de octubre y el 1 de noviembre se ejecutan con la cadena de herramientas estándar de arriba (encoder+endurecimiento **161**, transformación incluida **190**, asistente **32**), más el fuzzer diferencial del ofuscador `scripts/fuzz_obfuscator.py` (salida original frente a transformada en programas generados con combinaciones aleatorias de flags, que ahora incluyen `--obfuscate-flow` y la bóveda de literales `--vault-strings`; 0 divergencias en 1500 programas × 3 semillas; se ejecuta en la CI y desde `test_fuzz_obfuscator_finds_no_divergence`) | — |
| Python portable (`prebuilt/python/`) | los lanzadores `envelock` | Linux x86-64: claves, `pack`, fichero de identidad y el fichero protegido ejecutado por el loader incluido; todos los equivalentes de línea de comandos de `docs/ASSISTANT.md` mediante `./envelock`; Windows x64 bajo Wine: `envelock.cmd` y el `--selftest` del asistente; Linux ARM64 bajo qemu: claves y `pack`. macOS no se ejecutó. Los archivos coinciden con los hashes publicados por su versión | — |
| Ida y vuelta por el repositorio | `git init/add/commit/clone`, sin más y con `core.autocrlf=true`, y después todos los `.cargo-checksum.json`, `third_party/SHA256SUMS` y `prebuilt/SHA256SUMS`, la guarda de publicación y `./envelock new-project` en el clon | 0 discrepancias en ambos clones; `envelock.cmd` conserva CRLF (sin los `.gitattributes` de las carpetas: 504 ficheros de `third_party/` y ~1250 de `prebuilt/` alterados por la conversión de fin de línea, todos señalados por la guarda de publicación) | — |
| Wheels oficiales en `prebuilt/python-wheels/` | `pip install --no-index` sin conexión | Linux x86-64 y Windows x64 (bajo Wine) instalan y ejecutan el encoder; ARM64 y macOS no se ejecutaron | — |
| Análisis estático del código C | Clang Static Analyzer | sin diagnósticos | `clang-crypto.txt`, `clang-file.txt`, `clang-zend.txt` (vacíos) |
| Seguridad de memoria del núcleo en C | gcc ASan + UBSan (ejercitador acotado) | sin errores | `fuzz-asan-ubsan.txt` |
| Fuzzing guiado por cobertura del núcleo en C | libFuzzer + ASan + UBSan, detección de fugas (`scripts/audit-native.sh`) | 5 000 000 ejecuciones, sin caídas, sin fugas | — |
| Fuzzing continuo del deserializador de bytecode | `scripts/fuzz_bytecode.py` bajo ASan + UBSan en todos los PHP soportados, un job permanente de CI (`.github/workflows/checks.yml`) | una imagen mutada siempre se rechaza — nunca una caída ni un acceso fuera de su buffer | — |
| Análisis estático del encoder/scripts | bandit 1.9.4 | 0 hallazgos | `bandit.json` |
| Estilo/lint | ruff 0.17.2 | sin incidencias | `ruff.json` (`[]`) |
| Dependencias (lock completo fijado por hash) | pip-audit 2.10.1 | 0 vulnerabilidades conocidas | `dependencies.json` |
| Hashes de las fuentes auditadas + entorno | SHA256 | — | `targets.json` |

El ejercitador de ASan/UBSan recorre un contenedor válido pequeño con **mutación de cada byte**, **todos los truncamientos** y un añadido al final, un contenedor válido de 100 KiB y 200 000 entradas pseudoaleatorias, tanto por la ruta que verifica primero la firma como por la ruta posterior a la firma (`envelock_decrypt_verified`), de modo que las entradas mutadas también llegan al código de búsqueda en la tabla, de acuerdo de claves y de GCM.

## Resultados funcionales relevantes

- Descifrado real por destinatario (X25519+HKDF+AES-GCM) y verificación Ed25519 antes de descifrar.
- **Descifrado cruzado imposible:** un paquete destinado a un destinatario no lo abre otro.
- **Anti-downgrade:** el loader rechaza el formato v1 (`ENVLK01`).
- **Almacén de confianza:** firmante no fiable rechazado; clave de recuperación aceptada solo si está en el almacén; fichero de identidad malformado, par de claves que no casa, permisos laxos o propietario ajeno rechazados **con el motivo** (aviso de arranque y error de compilación).
- **Varios proyectos con claves distintas en el mismo proceso/host.**
- `require_once`, autoload, `include_path`, `__FILE__`/`__DIR__`, `strict_types`, plantillas, números de línea, valor de retorno por defecto de include, recuperación de `ParseError`, 2000 inclusiones repetidas.
- **OPcache** (todas las comprobaciones usan `opcache.file_update_protection=0`; de lo contrario, OPcache se salta los ficheros modificados en los últimos 2 s y un resultado de "no cacheado" no demuestra nada):
  - Caché SHM activa y sin opt-in ⇒ el fichero protegido falla en cerrado (fail-closed); el PHP en claro no se ve afectado.
  - Si está activa se decide exactamente como lo hace OPcache: `opcache.enable` interpretado como booleano (un `"On"` entre comillas cuenta) y, para CLI/phpdbg, también `opcache.enable_cli`. La CLI con los valores por defecto de serie (`enable=1`, `enable_cli=0`, siempre presentes en PHP 8.5) ejecuta ficheros protegidos, porque OPcache no guarda en caché ahí.
  - `envelock.allow_opcache=1` + `opcache.blacklist_filename` sobre el árbol protegido ⇒ el fichero protegido se ejecuta y `opcache_get_status()` muestra que **no** está en caché, mientras que un fichero en claro de la misma ejecución **sí** lo está (lo que demuestra que OPcache está activo y que solo se excluye el árbol protegido). Con el opt-in pero **sin** la blacklist, el loader ahora **falla en cerrado** (detecta que OPcache está a punto de guardar el fichero en caché), en lugar de dejar que se guarde en caché en silencio.
  - `opcache.file_cache`/`file_cache_only`/la precarga se rechazan siempre.
- **Disposición de producción de PHP-FPM** (proceso maestro root, pool `nobody`): el fichero de identidad `root:0600` funciona y el worker no puede leerlo; un fichero de identidad propiedad del usuario del pool se rechaza.
- **Rotación de claves** a través del loader real: tras `promote-recovery`, los paquetes nuevos se ejecutan en un servidor que no se actualizó; tras `developer set` + `developer remove`, se rechazan los paquetes firmados con la clave robada.
- **PHP-FPM** (2 workers, varias peticiones cada uno): los ficheros protegidos se ejecutan, el PHP en claro no se ve afectado, un fichero manipulado se rechaza y el pool sigue sirviendo, y los casos de OPcache anteriores se mantienen entre peticiones.
- **Encoder:** los secretos se rechazan como assets por nombre y por contenido (magic de identidad, nombres de campos de clave privada en cualquier codificación, incluida UTF-16, claves PEM); se rechazan los enlaces o junctions que salen del árbol de código fuente; los enlaces dentro de carpetas excluidas se omiten.
- `inspect` solo emite datos públicos (verificado: nunca claves privadas).

## Rendimiento medido

Máquina: Intel Xeon @ 2.1 GHz (2 vCPU). 300 ficheros PHP de ~1.9 KB incluidos en un proceso, OPcache desactivado para los ficheros protegidos, mínimo de 7 ejecuciones (`python scripts/bench.py <envelock.so> [php]`):

| PHP | En claro (µs/fichero) | Protegido (µs/fichero) | **Sobrecoste (µs/fichero)** |
|---|---:|---:|---:|
| 8.2.35 | 25 | 262 | **237** |
| 8.3.6 | 27 | 245 | **218** |
| 8.4.27 | 24 | 250 | **226** |
| 8.5.12 | 26 | 256 | **230** |

La firma se verifica una vez por include y cada par de claves de destinatario una vez al arrancar; medido con el mismo script en la misma máquina, esto redujo el sobrecoste de ~404 a ~230 µs por fichero (alrededor de −43 %). Como OPcache no guarda en caché los ficheros protegidos, el coste se paga en cada petición: cargar 300 ficheros protegidos añade unos 70 ms.

Ese coste por fichero lo domina la verificación de la firma Ed25519 (en un host más rápido — este contenedor, `openssl speed` — la verificación Ed25519 midió 87 µs). Para los paquetes con `--enforce-manifest`, la vía rápida del manifiesto (`envelock.manifest_fastpath`, ahora **activada por defecto**) sustituye la Ed25519 por fichero por la firma única del manifiesto, que el loader comprueba de todos modos en cada petición para aplicarlo (desde el 2026-11-17, su verificación Ed25519 se ejecuta una vez por worker para los mismos bytes). A/B en este host (400 ficheros, mínimo de 9, PHP 8.3.6, descontado el arranque): primera compilación ~127 µs/fichero sin ella, **~24 µs/fichero con ella (unas 5×)**, con salida idéntica; `envelock.manifest_fastpath=0` restablece la verificación por fichero (~121 µs/fichero). En su momento se revisó el cambio como algo que no añadía confianza nueva; la auditoría del 2026-11-10 demostró que eso solo es cierto cuando el servidor confía en un único desarrollador (de lo contrario, el manifiesto de un desarrollador de confianza podría avalar el fichero de otro desarrollador), así que la vía rápida queda ahora desactivada siempre que se confíe en dos o más desarrolladores, y los digests solo se cargan después de que se valide el manifiesto completo (`docs/AUDITORIA.md`, pasada 32). Menos ficheros y más grandes reducen el número de descifrados; mide con tu aplicación real.

## Memoria medida

Proyecto sintético grande: 2000 ficheros de clase (40 métodos cada uno), 11.0 MB de código fuente, **todo cargado en cada petición** (el peor caso; con autoload, una aplicación real carga solo las clases que usa). PHP 8.4.27 NTS, Linux x86-64.

**Envelock en sí no añade casi nada.** Sin OPcache, en claro y protegido usan la misma memoria de PHP:

| Sin OPcache | Memoria de PHP (pico) | RSS del proceso | Tiempo |
|---|---:|---:|---:|
| En claro | 102.0 MB | 108.1 MB | 342 ms |
| Protegido | 102.0 MB | 111.9 MB | 837 ms |

Para cada fichero protegido, el loader descifra **in situ**, dentro del buffer en el que PHP leyó el fichero cifrado, y entrega ese mismo buffer al compilador: el fichero está en memoria una sola vez (como texto cifrado y luego como texto en claro), nunca dos, y el buffer se limpia y se libera en cuanto se compila el fichero. No se conserva nada entre peticiones. El tamaño máximo de código fuente por fichero protegido es de 16 MiB.

RSS máximo de un proceso PHP que carga un fichero protegido grande (11.4 MB, 10 000 métodos con docblocks de 22 líneas), PHP 8.4 NTS, OPcache desactivado, la mejor de 5 (`memory_limit=-1`):

| Loader | RSS máximo | Con `pack --strip-comments` |
|---|---:|---:|
| Fichero en claro, sin loader (referencia) | 46.9 MB | — |
| Loader anterior (buffer de descifrado aparte) | 72.6 MB | 31.0 MB |
| Descifrando en el buffer de PHP | 61.8 MB | 29.9 MB |
| **Descifrando in situ (actual)** | **50.8 MB** | **28.9 MB** |

`--strip-comments` elimina los docblocks que, de lo contrario, PHP conservaría en el código compilado (en el proyecto de 2000 clases con docblocks: 134 → 100 MB de memoria de PHP, −25 %). Tests de regresión: `test_php_protected_file_is_not_held_twice_in_memory`, `test_php_strip_comments_runs_and_saves_memory` y `test_php_later_compile_hook_cannot_orphan_the_plaintext`.

Las protecciones adicionales (vinculación a la ruta, coherencia de versión, serie mínima, protección de inclusión, no-prepend, rechazo de FFI/`dl()`, árbol sellado, aplicación del manifiesto en tiempo de ejecución, rechazo de depuradores) se comprueban una vez por fichero a partir de la cabecera ya verificada, antes del descifrado, y no cambian las cifras medidas (las comprobaciones del árbol sellado y de `eval()` solo se ejecutan mientras haya un paquete sellado activo en esa petición, así que un paquete sin `--sealed` no paga nada): en un A/B en la misma máquina (PHP 8.4, `scripts/bench.py`) el sobrecoste por fichero coincide con el de la versión anterior, y el RSS máximo para el fichero de 11.4 MB se mantiene en 50.6 MB (versión anterior: 50.8 MB). Tests de regresión `test_php_file_bound_to_its_packaged_path`, `test_php_no_mixed_releases_in_one_folder`, `test_php_minimum_serial_refuses_old_releases`, `test_php_include_protection`, `test_php_include_protection_entry_under_web_sapi`, `test_php_include_protection_survives_userspace_stream_wrapper`, `test_php_include_protection_not_bypassed_by_another_developer`, `test_php_no_prepend`, `test_php_no_ffi_refuses_only_when_ffi_reachable`, `test_php_sealed_refuses_plain_php_under_tree`, `test_php_sealed_refuses_eval`, `test_php_enforce_manifest_detects_missing_file`, `test_php_enforce_manifest_bound_to_release`, `test_php_vault_runs_and_keeps_literals_out_of_the_source`, `test_php_vault_rejects_malformed_table`, `test_php_vault_runs_under_web_sapi_across_requests`, `test_php_rejects_zend_multibyte`, `test_php_opcache_without_blacklist_fails_closed`, `test_php_harden_memory_locks_keys`, `test_php_refuses_debugging_extensions`, `test_php_refuses_phpdbg`, más `tests/test_transform.py` para `--obfuscate`; cada uno falla si se elimina su protección (comprobado mediante mutación).

**Sin fugas.** 20 000 includes de un fichero protegido en un proceso: memoria de PHP 0.42 MB y RSS del proceso 12.4 MB desde el include número 100 hasta el 20 000. PHP-FPM, un worker, 30 peticiones que cargan cada una los 2000 ficheros protegidos: RSS del worker 108.9 MB, sin cambios de la petición 10 a la 30.

**La diferencia real es OPcache**, que no puede guardar en caché los ficheros protegidos (PHP-FPM, OPcache activado con el opt-in + blacklist, un worker):

| Petición | En claro (servido desde la memoria compartida de OPcache) | Protegido (compilado en cada petición) |
|---|---:|---:|
| 1.ª | 24.0 MB | 100.0 MB |
| 2.ª | 12.0 MB | 100.0 MB |
| 3.ª | 6.0 MB | 100.0 MB |

Sin la ayuda de OPcache, el código compilado de los ficheros protegidos vive en la memoria propia de cada petición: cuenta para `memory_limit` y cada worker de FPM retiene esa memoria. Consulta las recomendaciones de `MANUAL.md` (secciones 14 y 19).

**En una aplicación real (2026-11-18).** Laravel 13.43 (33 ficheros PHP propios; 8207 en `vendor/`, 64 MB), PHP 8.4.27 NTS bajo PHP-FPM con OPcache activado y los ficheros protegidos en la blacklist, el loader de la versión 1.1.0, un worker, 15 peticiones por ruta. Todas las respuestas fueron idénticas a las de la aplicación sin proteger. Memoria de PHP por petición (`memory_get_peak_usage()`, en régimen estable):

| Variante | Ficheros protegidos cargados por petición | `/widgets` (consulta Eloquent) | `/ping` | RSS del worker |
|---|---:|---:|---:|---:|
| Sin proteger | 0 | 0.99 MB | 0.85 MB | 30 MB |
| Solo el código de la aplicación (lo que empaqueta `recommend`: se dejan fuera `vendor/`, las cachés de tiempo de ejecución y las plantillas Blade) | 18 (46 KB de código fuente) | 1.05 MB | 0.87 MB | 31 MB |
| Lo mismo con `--strip-comments` | 18 | 1.05 MB | 0.87 MB | 31 MB |
| Todo, `vendor/` incluido | 549 (6.3 MB de código fuente) | 22.2 MB | 20.7 MB | 39 MB |

Proteger solo el código de la aplicación no cuesta nada medible. Cifrar `vendor/` multiplica por unas 22 la memoria de cada petición, porque el framework pasa entonces a compilarse en cada petición en lugar de servirse desde OPcache. Ese código compilado ocupó unas 3.4 veces el tamaño de su código fuente (21 MB para 6.3 MB), frente a 9.3 veces en el proyecto generado denso de arriba; `recommend` usa ese rango de 3–9 para su estimación. `--strip-comments` no supuso ninguna diferencia medible aquí, donde el código propio de la aplicación es pequeño. No se informan los tiempos: bajo WSL1 tenían demasiado ruido para compararlos.

`envelock recommend` y la pestaña Recomendar del asistente ya empaquetan así — dejan fuera del cifrado el `vendor/` de Composer, las cachés de tiempo de ejecución y las plantillas Blade — e indican el tamaño de lo que cifran junto con la memoria extra por petición en el peor caso; `pack` indica ese mismo techo para lo que acaba de cifrar y avisa cuando el `vendor/` de Composer entra cifrado en un paquete.

## No verificado aquí / pendiente de CI

| Alcance | Estado |
|---|---|
| DLL NTS/TS de Windows x64 | **Compiladas y probadas** de forma nativa en Windows 11 (1.1.0) y por la CI (1.1.1: `checks.yml`; 1.2.0: `release.yml`, 966 superados, 76 omitidos, 0 fallidos cada una); este entorno Linux no puede compilarlas. La comprobación de ACL de Windows del loader se compiló con mingw-w64 y se ejercitó parcialmente bajo Wine (que sintetiza las DACL a partir de los permisos Unix). El código de Windows del encoder se ejecutó con CPython para Windows bajo Wine (3.12 el 29 de octubre, 3.13.15 repetido el 31 de octubre tras el cambio de `--no-ffi`: pasan 143 tests del encoder/endurecimiento, 5 omitidos, fallan los 2 tests de symlink/junction) y la sustitución del fichero de identidad funciona; Wine no emula los reparse points de NTFS ni DACL reales, así que esos dos tests de symlink/junction y los tests de ACL se dejan al job de CI de Windows |
| macOS en Apple silicon | **Solo CI**: los loaders de la 1.2.0 (PHP 8.2–8.6 NTS) se compilan y pasan `tests/test_native.py`, y la app del asistente pasa `--selftest`, en `.github/workflows/release.yml` en los runners macOS 15 de GitHub; no se ha ejecutado en un Mac real ni se compilaron binarios aquí |
| Linux ARM64, musl, macOS en Intel | **CI**/pendiente; aquí no se compilaron binarios |
| ZTS con hilos concurrentes reales (servidor web multihilo) | no verificado; la compilación ZTS supera la batería en la CLI de un solo hilo |
| SAPI de Apache, carga de producción concurrente | no verificado |
| Aplicaciones comerciales reales de terceros | no verificado |
| Auditoría externa / prueba formal | no realizada |

## Interpretación correcta

Estas evidencias reducen la incertidumbre dentro de un alcance concreto. No demuestran la ausencia de errores, no certifican todos los entornos y no impiden que el administrador del servidor capture el código fuente descifrado o lea el fichero de identidad. Las limitaciones no se sustituyen por una "seguridad máxima".
