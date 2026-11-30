# Prompt de validación nativa en Windows (para un agente de programación con IA en una máquina Windows real)

[English](../WINDOWS-VALIDATION.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Este prompt dirige una validación nativa completa de los binarios de Windows x64. Se escribió cuando
las DLL todavía se compilaban de forma cruzada con Wine y la **protección contra caídas del loader
de bytecode (SEH de Windows, `__try`/`__except`)** nunca se había ejecutado en un Windows real. Se
ejecutó el 2026-11-10 en Windows 11 x64: las DLL de `prebuilt/loader/windows-x64/` se compilan ahora
de forma nativa con `scripts/build-windows.ps1`, y los resultados (incluido un defecto de la
protección que solo las ejecuciones nativas sacaron a la luz, BC-1) están en `TEST-STATUS.md` y
`docs/AUDITORIA.md` (Pasada 32). Consérvalo para repetir la validación: pégalo en tu agente de
programación con IA de terminal, en la máquina Windows que tenga este repositorio.

---

Estás en una máquina Windows x64 real con el repositorio de Envelock (una herramienta de código
abierto para proteger el código fuente PHP). Valida los binarios de Windows **de forma nativa**, con
especial atención a la nueva protección contra caídas del deserializador de bytecode, que está
implementada con SEH (`__try`/`__except`) y nunca se ha ejecutado en Windows. Sé riguroso: no
inventes nunca resultados y, si algo falla, dilo con el error exacto y detente en lugar de taparlo.

Datos del repositorio: la compilación nativa en Windows es `scripts/build-windows.ps1` (usa el
módulo oficial `BuildPhpExtension` de `php/php-windows-builder`). Los tests están en
`tests/test_native.py` y se ejecutan contra una DLL mediante las variables de entorno
`ENVELOCK_TEST_EXTENSION`, `ENVELOCK_TEST_OWNER`, `ENVELOCK_TEST_RECIPIENT`. Guía de compilación:
`docs/BUILDING.md` §2. Las funciones de la PoC de bytecode se activan en `extension/config.w32` con
`--enable-envelock-bcemit` / `--enable-envelock-bcrun-unsafe`; una DLL de **producción** se compila
**sin ninguna** de las dos.

Requisitos previos (compruébalos primero; si falta alguno, dime cuál y dónde conseguirlo; no sigas a ciegas):
- PHP para Windows x64, **paquetes de desarrollo Y binarios**, para 8.2, 8.3 (VS16), 8.4, 8.5 (VS17) y 8.6 (VS18, Visual Studio 2026), cada uno en NTS y TS.
- Visual Studio Build Tools con el conjunto de herramientas de C++ correspondiente (VS16 para 8.2/8.3, VS17 para 8.4/8.5, VS18 para 8.6).
- OpenSSL para Windows x64 (de desarrollo): 3.x para 8.2–8.5 y 4.x para 8.6 (lo proporciona el `-Libraries openssl` del builder).
- Python 3.11+ con pip; instala las dependencias de los tests (`pytest`, etc.) desde `requirements.lock`.
- El módulo de PowerShell `BuildPhpExtension` importado.

Fase A — las diez DLL de producción:
1. Crea claves desechables: `python encoder\envelock.py init-owner --no-encrypt --out test_owner.json`,
   `... init-recipient --no-encrypt --label test --out test_recip.json`,
   `... export-public --recipient test_recip.json --out test_recip.pub`.
2. Para cada (versión, TS) de {8.2,8.3,8.4,8.5,8.6}×{nts,ts}, ejecuta
   `scripts\build-windows.ps1 -PhpVersion X -ThreadSafety Y -OutputDirectory out\X-Y -Owner test_owner.json -Recipient test_recip.json`.
   Con Owner/Recipient (ambos ficheros PRIVADOS: la batería de tests deriva de ellos la identidad;
   un `.pub` se rechaza), también ejecuta `tests/test_native.py` contra la DLL recién compilada; si
   falla un test, la DLL se conserva y el script falla.
3. Exige que la batería de tests nativa pase. Los tests de la PoC de emisión/ejecución de bytecode
   se **omiten** (skip) en una DLL de producción, y eso es lo correcto. Informa de los tests
   superados/omitidos/fallidos de cada motor. Ante cualquier FAILED, detente y muéstrame el error.
4. Confirma que ninguna DLL de **producción** exporta ni contiene los símbolos `envelock_bc_emit` /
   `envelock_bc_run` / `envelock_trusted_time` (usa `dumpbin /exports` y una búsqueda de cadenas).
   Debe dar 0.

Fase B — la protección contra caídas del deserializador (la ruta SEH específica de Windows, lo principal):
5. Compila UNA DLL de **prueba** con la PoC de bytecode activada: una compilación con
   `--enable-envelock-bcrun-unsafe` (define `ENVELOCK_BCRUN`; consulta `config.w32`). Usa
   `phpize`+`configure` del SDK de PHP para Windows, o el builder con ese flag. Esta DLL es SOLO
   para pruebas y nunca se distribuye.
6. Apunta `ENVELOCK_TEST_EXTENSION` a esa DLL de prueba (además de OWNER/RECIPIENT) y ejecuta en concreto:
   - `test_bytecode_deserializer_never_crashes_on_a_corrupted_image` (fuzz: fuerza cada campo de una
     imagen de bytecode a un valor hostil y exige que el loader NUNCA se caiga; SEH debe convertir
     cada caso en un rechazo limpio).
   - `test_bytecode_loader_reanchors_a_corrupted_script_size`
   - `test_bytecode_roundtrip_matches_source`, `test_bytecode_package_runs_identically_to_source`,
     `test_bytecode_refuses_a_tampered_image`, `test_bytecode_loader_requires_empty_interned_region`.
   - todo `tests/test_bytecode_guard.py`, en particular
     `test_fatal_error_after_a_rejected_image_does_not_crash`: un rechazo también debe dejar el
     motor capaz de lanzar limpiamente el SIGUIENTE error fatal (exit 255), sin caerse al hacerlo
     (`0xC0000409`).
7. El test de protección contra caídas DEBE pasar en Windows: confirma que el proceso de PHP nunca
   muere con un código de excepción de Windows (p. ej., 0xC0000005, violación de acceso) con ninguna
   imagen corrupta. Si se cae, SEH no lo está capturando: informa del desplazamiento (offset) y del
   código de salida del proceso.

Fase C — un recorrido real de extremo a extremo:
8. `export-identity --recipient test_recip.json --owner test_owner.json --out identity.bin`. Cifra
   un pequeño proyecto PHP de ejemplo (2–3 ficheros) con `pack ... --recipient test_recip.pub`.
   Sírvelo con `php -d extension=<production_dll> -d envelock.identity=identity.bin -S 127.0.0.1:8080`
   y confirma que la salida cifrada es idéntica a la del código fuente en claro. Después repítelo con
   `--bytecode --deploy-root <path>` en una DLL de producción NTS (que lleva la capa de bytecode).

Fase D — el asistente gráfico:
9. Compila el `.exe` del asistente (consulta `docs/ASSISTANT.md` / `BUILDING.md`) y ejecútalo con
   `--selftest` y `--e2e <empty work folder>` (otra vez con `ENVELOCK_E2E_PHP` apuntando a un
   `php.exe`, para que el ejecutable también ejecute un PHP real); confirma que ambos pasan.

Cuando termines:
- Dame una tabla: por DLL (10 de producción + 1 de prueba) → superados/omitidos/fallidos y símbolos prohibidos = 0.
- Indica explícitamente si la protección SEH contra caídas funciona en Windows (sí/no), con las evidencias.
- Si una DLL de producción recompilada difiere de `prebuilt/loader/windows-x64/`, infórmalo; no la
  sustituyas: las DLL precompiladas son las que compila y atesta `release.yml` (los assets de PIE).
  Tampoco edites `prebuilt/SHA256SUMS`. Ejecuta
  `python scripts\check_release.py --require-complete .`: debe pasar en un checkout de git activo o
  en un árbol preparado limpio; en NTFS, los grupos que
  colisionan por mayúsculas/minúsculas (los ficheros terminfo de Linux que solo se distinguen por
  ellas) se informan como NOTE, no como fallos.
- Borra las claves desechables (`test_owner.json`, `test_recip.*`, `identity.bin`) antes de
  terminar: nunca deben incluirse en un commit ni distribuirse.
- Sé honesto: si algo no se puede probar (falta una versión de PHP, etc.), dilo; nunca marques como OK
  nada que no hayas ejecutado de verdad.
