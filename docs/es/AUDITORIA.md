# Revisiones de código y de seguridad — formato v2 (desde la 1.0.0)

[English](../AUDITORIA.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

**Fecha:** 24 de octubre de 2026 (primera revisión; las pasadas posteriores llevan su fecha). **Tipo:** revisión interna del equipo que implementó el código, con herramientas y tests ejecutados, **más revisiones independientes** de agentes que no escribieron el código (una por cada cambio grande, una integral y una segunda auditoría completa con verificación de sus correcciones). **No es una auditoría externa acreditada, ni una certificación, ni una garantía de cero fallos.**

Los resultados cubren los ficheros y el entorno descritos. No demuestran una resistencia avanzada a la ingeniería inversa, ni confidencialidad frente a root, ni la seguridad de sistemas no probados. Las evidencias medidas están en `docs/reports/` (regeneradas con `scripts/regen-reports.sh`, no editadas a mano).

> **Nota sobre la numeración de versiones.** La capa de bytecode anti-root y el trabajo de ofuscación completa se desarrollaron internamente con el **nombre en clave "2.0"**, y varias pasadas de más abajo siguen hablando de "la arquitectura / el árbol / los loaders 2.0". Este trabajo se publicó en Envelock **1.0.0, la primera versión** (todas las capacidades anti-root/de ofuscación son opcionales y están desactivadas por defecto). "2.0" en este fichero es ese nombre en clave de desarrollo, no una versión publicada.

## Pasada 1: modelo de amenazas y criptografía (v2)

Se revisaron el flujo de claves, la separación firmar≠cifrar, el orden de verificación, los dominios/AAD, los nonces, los límites, la firma y la ausencia de red en el loader.

Conclusiones:

- La clave de contenido se envuelve **por destinatario** con X25519 + HKDF-SHA256 + AES-256-GCM (un par efímero por envoltura). El `info`/AAD vincula dominio, versión, proyecto, release, clave efímera y clave del destinatario: una entrada no sirve para otro destinatario ni para otra release.
- **Solo descifra quien tiene la clave privada X25519.** El loader es genérico y público; tener el motor o las claves de otro desarrollador no abre los paquetes de terceros. La restricción depende de tener la clave, no de un `if`.
- Ed25519 se verifica **antes** de cualquier acuerdo de claves o descifrado. El contenedor no es maleable (la firma cubre todo excepto los 64 bytes finales).
- **Anti-downgrade:** el loader v2 solo acepta `ENVLK02`/versión 2; el magic y la versión van firmados.
- **Almacén de confianza por instalación** (nunca procedente del paquete), con `developer_id = SHA256(public key)` y una clave de recuperación opcional (se verifica con la principal o con la de recuperación).
- No hay anti-replay/anti-rollback, caducidad, vinculación al hardware ni manifiesto global cerrado. El administrador puede sustituir el loader o los ficheros por PHP normal. El AAD del contenido no vincula la ruta del fichero (ver "Riesgos abiertos").

## Pasada 2: revisiones independientes por cambio

Cada cambio grande lo revisó un agente que no había escrito el código, comparándolo con el modelo de amenazas. Resumen (detalle en el registro de cambios y en `VERIFICACION.md`):

- **KEM + formato `ENVLK02` (obj 6):** sin hallazgos de severidad alta. Corregido: reservar el búfer de Zend antes de descifrar (no dejar texto en claro sin limpiar ante un *bailout* por OOM) y exigir la propiedad del fichero de identidad. La falta de vinculación a la ruta está documentada.
- **Almacén de confianza `ENVLKID2` + recuperación (obj 7):** sin hallazgos de severidad alta/media. Corregido: rechazo de un firmante principal todo a ceros; verificación de la firma una sola vez para elegir el firmante (evita la amplificación de CPU); decodificador de referencia alineado con el loader.
- **CLI `inspect`/`recipient add`/`keygen` (obj 8):** sin fugas de secretos a través de `inspect` y sin hallazgos de severidad alta/media. Corregido: `inspect` valida la longitud exacta del paquete; `recipient add` usa lectura acotada y rellena una clave de recuperación que faltaba.

## Pasada 3: análisis estático y dependencias

Ejecutado sobre el código v2 (informes en `docs/reports/`):

- **Clang Static Analyzer** sobre `envelock_crypto.c`, `envelock_file.c` y el adaptador de Zend: ningún diagnóstico.
- **bandit 1.9.4** sobre el encoder y los scripts: 0 hallazgos.
- **ruff 0.17.2**: ningún problema.
- **pip-audit 2.10.1** sobre el lock completo fijado por hash (`requirements.lock`, todas las dependencias transitivas): 0 vulnerabilidades conocidas (no cubre vulnerabilidades desconocidas, ni el PHP/OpenSSL del sistema, ni toda la cadena nativa).
- Compilación estricta del núcleo en C y de `envelock_file.c` con `-Wall -Wextra -Wconversion -Wsign-conversion -Wshadow`: ningún aviso (la parte Windows de `envelock_file.c` se compiló con mingw-w64, con las mismas opciones).

## Pasada 4: tests dinámicos y sanitizers

- Ejercitador del núcleo en C con **gcc AddressSanitizer + UndefinedBehaviorSanitizer**: contenedor válido con mutación de cada byte, todos los truncamientos y añadidos al final, un contenedor de 100 KiB y 200 000 entradas aleatorias, tanto por la ruta que verifica primero la firma como por la ruta posterior a la firma (`envelock_decrypt_verified`). Ningún error de memoria.
- Campaña **libFuzzer + ASan + UBSan** (`scripts/audit-native.sh`), con detección de fugas, sobre un corpus que incluye payloads firmados válidamente pero rotos: **5 000 000 de ejecuciones, ninguna caída, ninguna fuga**.
- Batería nativa (compilación real de la extensión + descifrado) en **PHP 8.2.35, 8.3.6, 8.4.27 y 8.5.12** (Linux x86-64): **144 tests, 0 fallos en cada una**. Incluye descifrado cruzado imposible, anti-downgrade, almacén de confianza/recuperación, fichero de identidad malformado, permisos, rechazo/opt-in de OPcache con un control que demuestra que la sonda de la caché funciona.
- **PHP-FPM real** (`scripts/fpm_smoke.py`) en PHP 8.2, 8.4 y 8.5: ficheros protegidos entre workers y peticiones, PHP plano, fichero manipulado, rechazo de OPcache, opt-in + blacklist sin cachear, y un control que muestra que sin la blacklist el fichero protegido *sí* se cachea.
- **Los sanitizers cubren el núcleo criptográfico, no una compilación instrumentada completa de Zend/PHP.** Windows, macOS y ARM64 solo se ejecutan en CI.

## Pasada 5: endurecimiento (hardening) del binario

`scripts/build-unix.sh` compila la extensión genérica (sin claves) con: `-O2`, `-fstack-protector-strong`, `-fvisibility=hidden`, `-D_FORTIFY_SOURCE=2`, y en Linux además `-fstack-clash-protection`, `-fcf-protection=full` (CET, x86-64), enlazada con `-Wl,-z,relro,-z,now,-z,noexecstack,-z,separate-code`, `-ffile-prefix-map` (sin rutas de compilación incrustadas) y `strip` de los símbolos locales. Comprobado en los binarios Linux entregados con `readelf`/`nm`: RELRO completo + BIND_NOW, pila no ejecutable, CET (IBT, SHSTK), protector de pila presente. No aparecen llamadas FORTIFY `_chk` porque el tamaño de cada búfer es demostrable en tiempo de compilación; se verificó que la opción llega al compilador. Eliminar símbolos y endurecer el binario aumenta la dificultad del análisis; **no** constituye una barrera criptográfica.

## Pasada 6: revisión independiente integral

Un agente que no había escrito el código auditó todo v2 (ciclo de vida de las claves y texto en claro de extremo a extremo, interacción loader↔cripto↔Zend, análisis de entradas no confiables, endurecimiento del binario, encoder y coherencia modelo↔implementación), verificando además que los hashes de `targets.json` coinciden con las fuentes vigentes. **Veredicto: sin hallazgos de severidad alta ni media**; el conjunto es coherente, sin estados a medias, dobles liberaciones ni confusión de longitudes, y falla en cerrado (fail-closed) en todas las rutas. Cuatro observaciones bajas/informativas, de las que se aplicaron tres:

- **[aplicado]** El loader reservaba el búfer de Zend con un tamaño tomado de la cabecera (hasta 16 MiB) antes de verificar, sin contrastarlo con el tamaño real del fichero: un fichero diminuto que mentía sobre su tamaño forzaba una reserva transitoria grande. Ahora la longitud total declarada se contrasta con el blob real antes de reservar.
- **[aplicado]** `build-unix.sh` sustituía el endurecimiento si el entorno traía `CFLAGS`/`LDFLAGS`; ahora concatena (FORTIFY/stack-protector/RELRO… nunca se pierden) y se añaden `-Werror=format-security` y `-Wl,-z,separate-code`.
- **[aplicado]** El encoder fija `umask(0o077)` para que los directorios padre de los ficheros secretos no dependan del umask del operador (los ficheros ya eran `0600`).
- **[informativo, opcional]** `_FORTIFY_SOURCE=3` donde esté disponible y equivalentes de endurecimiento para macOS si se distribuyen binarios nativos; anotado para el objetivo 11.

No se detectó ninguna fuga de secretos (tampoco a través de `inspect`), ninguna forma de eludir el almacén de confianza ni el incumplimiento de ninguna garantía del modelo de amenazas.

## Pasada 7: segunda auditoría independiente y verificación de sus correcciones

Un agente nuevo, sin acceso a la auditoría anterior, revisó todo el código frente al modelo de amenazas y confirmó sus hallazgos con pruebas de concepto. **Sin hallazgos de severidad crítica ni alta.** Todos los hallazgos se corrigieron, cada uno con un test que falla sin la corrección, y después el mismo agente volvió a ejecutar sus pruebas de concepto sobre el código corregido:

- **[media, corregido]** Las directivas de OPcache se leían como enteros; un `"On"` entre comillas en `php.ini` OPcache lo lee como activado, pero aquí se leía como 0, así que los opcodes descifrados podían cachearse sin el opt-in. Ahora se analizan con `zend_ini_parse_bool`, exactamente igual que OPcache.
- **[media, corregido]** `pack` reconocía los secretos solo por el nombre exacto del fichero; un fichero de identidad o un descriptor de clave renombrado se copiaba en claro como asset. Ahora también por contenido (magic `ENVLKID2`, nombres de campos de clave privada en cualquier codificación, incluida UTF-16, claves privadas PEM, cualquier descriptor JSON) y por patrones de nombre.
- **[baja, corregido]** No había comprobación de permisos del fichero de identidad en Windows. Ahora hay una lista de permitidos sobre el propietario y la DACL (cuenta de servicio de PHP, SYSTEM, Administrators, OWNER RIGHTS); cualquier otra cosa se rechaza.
- **[baja, corregido]** Encoder en Windows: para `is_symlink()` una junction no es un symlink y no existe `O_NOFOLLOW`. Ahora se rechaza todo aquello cuya ruta real salga del árbol de fuentes.
- **[baja, corregido]** La CI instalaba dependencias sin hashes. Ahora, locks universales fijados por hash con `--require-hashes`, y checkouts sin credenciales persistidas.
- **[informativo, corregido]** La firma se volvía a verificar por cada destinatario probado; ahora una vez por include, y cada par de claves una vez al arrancar (además, un −42 % de sobrecoste por fichero).
- **[informativo, corregido]** Un fichero de identidad rechazado no daba ningún aviso; ahora hay un aviso al arrancar y un error de compilación con el motivo.
- **[informativo, corregido]** Un JSON muy anidado hacía caer el encoder con un traceback; el paso de FPM en la CI solo ejecutaba `php-fpm -t`; el fuzzer apenas alcanzaba el código posterior a la firma; los enlaces dentro de carpetas excluidas (pnpm) abortaban `pack`; la caché TSRM ahora también se refresca en MINIT.
- **[informativo, documentado]** Con `zend.multibyte=1` el escáner de Zend guarda una copia sin limpiar del código fuente, y un `ParseError` puede contener fragmentos de ella (solo alcanzable por quien lea la memoria del proceso o los logs).
- **[informativo, corregido tras la decisión del propietario]** Las claves privadas no se cifraban por defecto, y la CLI no podía eliminar un desarrollador, sustituir una clave de recuperación, ni siquiera firmar con la clave de recuperación. Ahora las claves se cifran por defecto (`--no-encrypt` es explícito), y `owner new-recovery`, `owner promote-recovery`, `export-developer`, `developer set` y `developer remove` implementan la rotación, con un test de extremo a extremo a través del loader real.

## Pasada 8: tercera revisión completa (tras el cifrado por defecto y la rotación de claves)

Un agente nuevo revisó todo lo que se distribuye (C, encoder, scripts, CI, tests y la documentación frente al código). **Sin hallazgos de severidad crítica ni alta.** Corregido, cada uno con un test donde se puede probar aquí:

- **[media]** El manual indicaba a los operadores que el fichero de identidad perteneciera al usuario del servicio de PHP (el del pool), algo que PHP-FPM rechaza (su proceso maestro lee el fichero al arrancar como root) y que además permitiría a los workers leer las claves. Ahora: propiedad del usuario que arranca PHP, `0600`. `scripts/fpm_smoke.py` cubre la disposición de producción cuando se ejecuta como root (proceso maestro root, pool `nobody`): los ficheros protegidos se ejecutan y el worker no puede leer el fichero de identidad.
- **[media]** Los cambios en el fichero de identidad solo surten efecto tras reiniciar PHP; esto no estaba documentado. Ahora está documentado, y cada comando que toca el fichero de identidad imprime el recordatorio.
- **[media]** En Windows, reescribir el fichero de identidad con el encoder le daba la ACL heredada de la carpeta. Ahora se sustituye con `ReplaceFileW`, que conserva la ACL original (test solo de Windows en la CI).
- **[baja]** `owner new-recovery` escribía una clave privada nueva en claro en un fichero owner sin cifrar; `recipient add` conservaba en silencio una clave de recuperación obsoleta; `developer set` sustituía o descartaba una en silencio; la comprobación de release pasaba sin comprobar nada cuando el árbol escaneado estaba bajo una carpeta llamada `release`/`private`/`build`; las escrituras de ficheros de clave no hacían fsync.
- **[baja, encontrado al verificar las correcciones]** En Windows el fichero de identidad temporal tenía durante un instante los permisos de la carpeta, y no se conservaba el propietario: ahora el fichero se crea ya con la DACL original (`CreateFileW` con un descriptor de seguridad) y después recibe el propietario original (activando `SeRestorePrivilege` cuando hace falta) antes de escribir ninguna clave. La comprobación de release se saltaba `build/`, no detectaba secretos `.key`/`.bak`/`.env`/UTF-16 y daba todo paquete protegido como ilegible: corregido, con tests.
- **[informativo]** Un FIFO como fichero de identidad bloqueaba el arranque de PHP; un desarrollador duplicado con dos claves de recuperación se resolvía en silencio; no había `recipient remove`; tests que podían pasar por el motivo equivocado; el analizador estático de la CI no hacía fallar el job ni analizaba el adaptador de Zend; y una lista de discrepancias entre documentación y código.

## Pasada 9: revisión de los cambios de CPU y memoria

Revisión independiente de las cachés por worker (firmas verificadas y claves de paquete, nunca código) y del descifrado in situ, contrastada con las fuentes de Zend de PHP 8.2 y 8.5. No se encontró ninguna forma de que un fichero manipulado pase las cachés; se confirmó que AES-GCM in situ, los tamaños de búfer y la aritmética de longitudes son correctos. Hallazgos:

- **[media, corregido]** El código descifrado se compilaba a través de un handle nuevo de tipo filename. Un hook de compilación al que Envelock encadena y que reabre ese tipo de handles (como hace OPcache) lo descartaría, volvería a leer el stub del disco y dejaría el búfer descifrado en memoria sin limpiar hasta el final de la petición (seguía fallando en cerrado). Envelock ahora descifra y compila el handle original y limpia el búfer justo después de compilar. Test de regresión con una extensión de hook solo para tests (`tests/reopen_hook/`), que falla con el loader anterior.
- **[baja, documentado]** Con `zend.multibyte=1` el escáner de Zend hace su propia copia sin limpiar del código fuente (ya recogido en `SEGURIDAD.md`).
- **[informativo]** Un fichero sin firma válida cuesta una verificación Ed25519 por cada firmante de confianza (solo CPU).

## Pasada 10: revisiones de seguridad externas (29 de octubre)

Se reprodujeron en código seis revisiones externas (dos auditorías hechas con IA, una auditoría de 18 hallazgos y tres notas de mejora); solo se aplicó lo que se reprodujo, cada cosa con un test que falla sin ella (comprobado por mutación contra una compilación limpia). Una afirmación recurrente de los informes era errónea: la ruta relativa del fichero ya está en el AAD de AES-GCM, así que "añadir la ruta al AAD" ya estaba hecho. Aplicado:

- **[alta, corregido]** La protección de includes se podía eludir con un stream wrapper de espacio de usuario que falsificaba el `opened_path` del fichero compilado con la ruta del script principal, de modo que un fichero incluido pasaba por punto de entrada. El fallback de punto de entrada ahora exige además que no se esté ejecutando ningún frame de usuario (`EG(current_execute_data) == NULL`). Test de regresión con un wrapper de ese tipo.
- **[alta, corregido]** Con varios desarrolladores de confianza en un mismo fichero de identidad, uno podía empaquetar un contenedor con el id de proyecto de otro (firmado con su propia clave de confianza) y cargar los ficheros de ese proyecto protegidos contra includes. El desarrollador que verifica queda ahora vinculado en el seguimiento por carpeta/por fichero, así que `called_from_project` exige el mismo proyecto **y** el mismo firmante.
- **[media, corregido]** La SHM de OPcache ahora se autocomprueba: con `allow_opcache=1` pero un `opcache.blacklist_filename` ausente o incorrecto, el loader ve `ZEND_COMPILE_IGNORE_OTHER_FILES` (que solo se activa cuando OPcache está a punto de cachear el fichero) y falla en cerrado en la primera petición, en lugar de cachear en silencio opcodes descifrados. Sustituye a la nota "no se puede verificar la blacklist desde dentro".
- **[media, corregido]** `zend.multibyte` ahora hace que los ficheros protegidos fallen en cerrado (sustituye a la nota "documentado" de la Pasada 9): sus filtros de codificación son una vía de análisis léxico ambigua para el código protegido. La revelación de código fuente comunicada mediante `zend.multibyte` + `zend.script_encoding` **no** se reprodujo en 8.2–8.5; la protección es defensa en profundidad.
- **[media, corregido]** Corrupción del ofuscador: `new readonly class` / `new #[Attr] class` ahora se reconocen como ámbitos de clase (sus propiedades públicas no se renombran como locales); se sigue un alias `use function compact as …`; un fichero con `__halt_compiler()` se deja pasar intacto.
- **[media, corregido]** El escaneo de assets rechaza más PHP legible y más secretos: etiquetas PHP en el texto decodificado (UTF-16, `<?` corta), más extensiones PHP (`.php5/.php7/.phps/.phar/.ctp`) y bases de datos / credenciales locales (`.sqlite/.sql/.htpasswd/.ppk`).
- **[media, corregido]** Los ficheros secretos de Windows recién creados reciben una ACL protegida (SYSTEM, Administrators, el usuario que los crea) en lugar de heredar la de la carpeta; si falla, el fichero se elimina y el comando pide elevar privilegios.
- **[baja, añadido]** `envelock.harden_memory` opcional: bloquear las claves privadas en la RAM, excluirlas de los volcados, marcar el proceso como no volcable. Validar la cabecera antes de reservar en `open_alloc`. Rechazar una clave de recuperación igual al firmante principal. La longitud de la contraseña en la GUI cuenta caracteres. `/CETCOMPAT` en los loaders de Windows; el loader de Linux se distribuye con `0644`.
- **No reproducido / fuera de alcance:** la RCE comunicada en el análisis de la cabecera (sin PoC; los límites del parser y la campaña libFuzzer/ASan siguen en pie); el anti-depuración (`ptrace`/`IsDebuggerPresent`), la vinculación a hardware/IP y OLLVM en el loader ya se habían descartado antes (fáciles de parchear, o incompatibles con un motor abierto y auditable).
- **Pendiente (próxima ronda):** ampliar la detección de depuradores/hooks de compilación a `zend_extensions` (FFI, pcov, SG Optimizer); verificar la firma de las cabeceras en `minimum set --package`; `CreateFileW` (UTF-8, sin UNC/pipes) para abrir la identidad en Windows; comprobación de la cadena Authenticode del instalador del VC redist; los pequeños puntos restantes de la GUI/CLI.

## Pasada 11: correcciones de la revisión y endurecimiento (31 de octubre)

Actuando sobre las revisiones externas de la Pasada 10 (el informe de más valor y los hallazgos menos costosos), con un test que falla por cada cambio (comprobado por mutación sobre una compilación `phpize` limpia), sin regresión medida y con la documentación actualizada.

- **[media, corregido]** La compilación endurecida podía distribuir en silencio un módulo sin endurecer: en GCC ≥ 14, `-Werror=format-security` sin `-Wformat` es un error fatal que abortaba la compilación y recurría a un módulo simple que exportaba ~23 símbolos `envelock_*`. Ahora se añade `-Wformat` en Unix; la compilación con el SDK de Windows (`config.w32`) aplica los mismos `/guard:cf /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /CETCOMPAT` que la compilación con Wine. Un test comprueba que los loaders de Linux incluidos en el repositorio no exportan ningún símbolo `envelock_*`.
- **[media, corregido]** `envelock.harden_memory` ahora está **activado** por defecto (`1`) y se vuelve a aplicar en `RINIT`, así que la protección no volcable/`mlock` sobrevive a un worker que cede privilegios tras arrancar; las claves de contenido por fichero cacheadas también se bloquean en memoria, no solo la identidad. Pon `0` para permitir un profiler o un core dump.
- **[media, corregido]** La detección de depuradores/hooks de compilación se amplía a más `zend_extensions` de instrumentación (xhprof, tideways, ddtrace, spx, pcov, blackfire, memprof) y a cualquier hook `zend_ast_process` registrado (cierra el punto "próxima ronda" de la Pasada 10).
- **[baja, corregido]** Robustez del encoder: `parse_package` convierte una ruta incrustada no UTF-8 o no relativa en un error limpio en lugar de un traceback en bruto (M-05); la salida del paquete tiene permisos deterministas (directorios `0755`, ficheros `0644`) sea cual sea el umask de quien lo invoca, nunca `0666` (M-06); el directorio padre de un secreto se crea con `0700` (L-01); la longitud de la contraseña en la CLI se mide en caracteres, igual que en la GUI (L-04); el lanzador `./envelock` sale con `2` y con indicaciones cuando no hay un Python portable, en lugar de un fallo críptico de `exec` (L-10).
- **[baja, corregido]** `pack` rechaza las claves de demostración PÚBLICAS (sus mitades privadas están publicadas, así que un paquete hecho con ellas no protege nada) salvo que se pase `--allow-demo` para pruebas.
- **Documentación:** se corrigió el manual — `envelock.identity` es `PHP_INI_SYSTEM` y un `php_admin_value[envelock.identity]` por pool se ignora (se lee una vez al arrancar); usa un fichero de identidad con varias entradas, o procesos maestros FPM separados. `harden_memory` documentado como activado por defecto.

## Pasada 12: reproducir ENV-10/11/14 y una nueva caza de fallos (31 de octubre)

Retomando los hallazgos restantes de los informes externos y buscando activamente defectos nuevos. Cada fallo confirmado tiene un test que falla sin la corrección.

- **[media, corregido] ENV-14 — ruta de la identidad en Windows:** en Windows el loader abría el fichero de identidad con `fopen()`, que lee el valor de `php.ini` en la página de códigos ANSI y falla con cualquier ruta no ASCII (reproducido con Wine: una identidad en `…\idéñ.bin` se rechazaba con "cannot be opened", mientras que el mismo fichero en una ruta ASCII cargaba). Ahora convierte la ruta UTF-8 con `MultiByteToWideChar(CP_UTF8)` y abre mediante `_wfopen`, y rechaza los espacios de nombres UNC y de dispositivo (`\\server\share`, `\\?\`, `\\.\`): la identidad debe ser un fichero local con control de acceso, nunca un recurso compartido remoto ni un dispositivo/pipe. Verificado con Wine que las rutas ASCII siguen cargando y que UNC se rechaza; el éxito con rutas no ASCII se comprueba en un Windows real (la unidad Z: de Wine no puede presentar el nombre no ASCII como UTF-16).
- **[baja, corregido] Paridad del lanzador de Windows:** `envelock.cmd` ahora sale con `2` y con indicaciones cuando falta el Python portable, en lugar de un críptico "cannot find path" (la misma red de seguridad que recibió el lanzador `./envelock` como L-10).
- **ENV-10 — no reproducido:** el núcleo criptográfico no puede escribir fuera de límites — `envelock_parse_header` exige que la longitud del blob sea exactamente `header + path + table + size + tag + signature`, y `open_blob` rechaza cuando el tamaño declarado supera la capacidad de salida; el descifrado in situ escribe exactamente `size` bytes dentro del propio búfer del handle. El ejercitador con AddressSanitizer/UndefinedBehaviorSanitizer (todas las mutaciones de un solo byte, todos los truncamientos, 200 000 entradas aleatorias, en un búfer del llamante e in situ) no informa de ningún error.
- **ENV-11 — no reproducido:** el encoder ya rechaza todo enlace simbólico (a un fichero fuera del árbol, a un directorio y a otro fichero dentro del árbol) y toda colisión de rutas de Windows/macOS, incluidos los duplicados Unicode NFC frente a NFD (la clave de colisión se normaliza a NFC y se le aplica case-folding). Confirmado con una reproducción directa de los cuatro casos.
- **Caza de fallos (ningún defecto nuevo):** se revisaron las cachés de firmas y de claves de contenido (la firma se verifica antes de cada descifrado, incluso con acierto en caché; las cachés se indexan por SHA-256, tienen un tamaño máximo, y `pemalloc` aborta en lugar de devolver NULL), las mutaciones del almacén de identidad (`build_identity_store` aplica los límites de 1–64 y ≤256 antes de escribir nada, y `write_store` es atómico), `inspect` y la gestión de errores de la CLI (cada parser comprueba longitudes; todas las salidas pasan por `ValueError`/`KeyError`/`TypeError`, sin ningún `struct.error` suelto) y el esquema de nonces por paquete (clave de contenido nueva por cada empaquetado, nonce de fichero monótono, efímera por destinatario y nonce de envoltura aleatorio — sin reutilización).

## Pasada 13: bóveda de literales (`--vault-strings`) (1 de noviembre)

Tres agentes independientes de solo lectura (loader en C / encoder en Python / GUI, tests, documentación) revisaron la bóveda de literales; los hallazgos se reprodujeron antes de aplicarlos.

- **Loader en C — sin hallazgos.** El parser del prefijo `envelock_parse_vault` se extrajo literalmente a un arnés ASan+UBSan y se ejercitó con todos los casos límite, una fuerza bruta exhaustiva de entradas pequeñas y 2 000 000 de entradas aleatorias — sin accesos fuera de límites, desbordamientos ni `source_len` incorrectos; el ciclo de vida de `litvault` por petición no tiene fugas bajo Valgrind (las rutas de bailout, de `result->filename` NULL y de éxito liberan cada una la tabla exactamente una vez); `__envelock_lit` es seguro con un índice negativo/fuera de rango, un fichero no registrado y una petición sin tabla (devuelve `""`, nunca provoca un fallo).
- **[alta, corregido] Encoder — se podía producir un fichero roto.** `_vault_pass` podía devolver un fichero que no compilaba: un literal guardado en la bóveda dentro del valor por defecto de una propiedad o de un caso de enum **multilínea** hacía que `php -l` diera un error fatal, pero el lint anclaba el error en la primera línea de la declaración mientras que la pasada excluía por la línea del literal, así que nunca convergían y el bucle devolvía el fichero roto. Corregido de dos maneras: la pasada de la bóveda ahora informa de las líneas que realmente guardó en la bóveda y la exclusión apunta al primer literal guardado en la línea del error o después de ella (converge), y antes de devolver, cada fichero se vuelve a pasar por el lint y un fichero que siga roto aborta el empaquetado (fail-closed — nunca se puede distribuir un fichero roto). Reproducido y verificado en casos multilínea de propiedad/enum.
- **[baja/media, corregido] Corrupción de stdout en PHP 8.5.** La matriz de Wine detectó que en una compilación de PHP 8.5 cuya CLI tiene `display_errors` activado por defecto, un nuevo aviso de obsolescencia "null as array offset" se imprimía en stdout y corrompía el JSON de la transformación (también afectaba a `--strip`/`--obfuscate`). Los helpers de transformación ahora se ejecutan con `display_errors=stderr` (stdout es solo del JSON) y silencian sus propios avisos de obsolescencia; el comportamiento no cambia (comprobado con el fuzzer diferencial en todas las versiones).
- **Validación en SAPI web:** la bóveda se confirmó con el servidor integrado (SAPI cli-server, como mod_php) con peticiones intercaladas, con ZTS y 40 peticiones concurrentes, y con PHP-FPM real — la tabla por petición es correcta en workers reutilizados. Test de regresión `test_php_vault_runs_under_web_sapi_across_requests`.
- **GUI/tests/documentación:** sin hallazgos graves; se aplicaron tres correcciones menores de documentación.

## Pasada 14: tres auditorías externas, reproducidas y corregidas (2 de noviembre)

Se procesaron tres informes externos (uno centrado en Windows, una ejecución completa con la toolchain de Debian y un conjunto de recomendaciones para la 2.0) con la regla permanente: **reproducir en código cada afirmación antes de aplicarla, aplicar solo lo que se reproduce y dejar constancia de lo descartado con el motivo.** Cada corrección aplicada lleva un test que falla sin ella; los puntos exclusivos de Windows se ejercitaron con Wine donde el mecanismo lo permite.

Reproducido y corregido:

- **[A1/ENV-AUD-08] `--manifest` + `--enforce-manifest` producía un paquete no verificable.** El manifiesto binario ahora se escribe antes que el manifiesto JSON, para que el JSON lo incluya en su inventario; `verify_package` da un error claro cuando solo está presente el manifiesto binario.
- **[A4] Los assets de configuración con credenciales incrustadas** se rechazan salvo que se pase `--allow-secret-assets`.
- **[ENV-AUD-01] `madvise(MADV_DONTDUMP)` EINVAL** por un rango no alineado: las páginas de las claves se alinean a página antes de `mlock`/`madvise`; la garantía real (proceso no volcable mediante `prctl`) ya estaba en vigor.
- **[ENV-AUD-02/03/04] comprobaciones de rutas del manifiesto/sellado:** se rechaza un fichero de manifiesto que no sea regular; una comprobación de manifiesto fallida ya no envenena la tabla de raíces por petición; un paquete sellado rechaza un symlink cuya ruta solicitada está dentro del árbol; se permite un include legítimo con `../` que se resuelve fuera del árbol sellado (normalización léxica, sin seguir el sistema de ficheros ni los symlinks).
- **[ENV-AUD-07] las claves de demostración** las rechaza el propio `pack_tree` (CLI, GUI y API), no solo la CLI.
- **[ENV-AUD-09/10/12] exactitud del ofuscador:** las llamadas estáticas dinámicas `Class::$method()` siguen funcionando; las pasadas de propiedades y de métodos reservan todos los miembros de clase y se saltan las clases con padre, así que no hay `Cannot redeclare`/error fatal.
- **[ENV-AUD-13] la bóveda nunca distribuye un fichero roto** (nuevo lint + fail-closed; ver la Pasada 13).
- **[ENV-AUD-14] DoS por rollback entre desarrolladores.** Un mínimo queda ahora vinculado al desarrollador que lo fijó (su clave principal se guarda en la entrada); el loader solo lo aplica a paquetes firmados por ese mismo desarrollador. El formato de identidad sube a `ENVLKID3`; el formato antiguo se sigue leyendo.
- **[ENV-AUD-17] protección de includes entre clave principal y de recuperación.** El loader vincula un paquete al DESARROLLADOR (la clave principal y la de recuperación de un desarrollador son equivalentes), no a la ranura del firmante, así que un hotfix firmado después de `promote-recovery` sigue siendo "su propia aplicación".
- **[ENV-AUD-18] ZTS/UNC:** la reafirmación por petición del estado no volcable ya no usa un `static int` con condición de carrera (syscall idempotente en cada petición); el manifiesto de ejecución se abre con una función de apertura de rutas que acepta rutas UNC/de longitud extendida (su integridad procede de su firma, no de ACL locales), mientras que el fichero de identidad mantiene su rechazo de UNC.
- **[ENV-AUD-16] asistente/GUI/compilación:** `promote-recovery` en la GUI ahora siempre ofrece cifrar el nuevo fichero owner (claves privadas nuevas) y solo escribe en claro con confirmación explícita; `install_vc_redist` verifica la firma y lanza en un único proceso de PowerShell (sin TOCTOU) con un RDN anclado de organización Microsoft, el EKU de Code Signing y una raíz de Microsoft; `pack` acepta un destinatario público o tu propio destinatario privado y rechaza uno cifrado con un mensaje que indica qué hacer; la herramienta de compilación PyInstaller se fija por hash cuando hay un lock por sistema operativo.
- **[A2/A3/B1/B2 — Windows, validado con Wine] E/S del fichero de identidad:** actualizar una identidad cuya DACL no concede `DELETE` al usuario actual ya no falla con `WinError 5` (el temporal se crea con una DACL protegida que concede acceso a quien actualiza, conservando el propietario del modelo); la petición de contraseña detecta una consola real con `GetConsoleMode`, de modo que un `NUL` redirigido falla en cerrado en lugar de quedarse colgado; la comprobación de release normaliza las rutas Windows con `\`; el test de ACL compara identidades de ACE, no una subcadena de la ruta temporal.
- **[ENV-AUD-15] seguro por defecto:** un `pack` sin opciones (solo cifrado base + firma, todas las capas opcionales desactivadas) ahora imprime un aviso que nombra las opciones de endurecimiento; los valores por defecto no cambian (invertirlos rompería despliegues existentes).
- **[ENV-AUD-19] higiene del árbol de fuentes:** el test de símbolos de los binarios precompilados se omite cuando no existe `prebuilt/`; `bandit` escanea `fuzz_obfuscator.py` y los comentarios `# nosec` usan la forma `# nosec <id> # reason` (sin avisos del parser).

Descartado al no poder reproducirse, con el motivo registrado:

- **[ENV-AUD-05] exfiltración de la bóveda — falso.** `array_map('__envelock_lit', …)` desde un fichero plano devuelve `""`: `zend_get_executed_filename_ex()` devuelve el propio fichero del atacante, que no tiene bóveda. El informe confundía un mal uso de un callable a nivel de aplicación con un fallo de la bóveda.
- **[ENV-AUD-19.3] documentación ausente — falso.** `docs/MANUAL.md` y `docs/BUILDING.md` existen con esos nombres; el informe suponía nombres de fichero en español (`MANUAL.es.md`, `COMPILACION.md`) que este árbol no usa. Las referencias son correctas.
- **[ENV-AUD-15.2] detectar `zend_observer`/`zend_execute_ex`/handlers de opcodes personalizados — no aplicado.** `envelock_debugger()` hace que los ficheros protegidos fallen en cerrado; rechazarlos siempre que haya un observer impediría que el código protegido se ejecutara con los APM de producción habituales (New Relic, Datadog, Elastic APM, OpenTelemetry, Sentry), una regresión grave de disponibilidad para una capa que es explícitamente de mejor esfuerzo y que no pretende vencer a un operador capaz de cargar una extensión de PHP. En su lugar, se documentó como límite conocido en `SEGURIDAD.md`.

## Pasada 15: continuación independiente revisada, portada y verificada (5 de noviembre)

Se recibió como archivo comprimido una continuación independiente del proyecto (un intento aparte
de la hoja de ruta 2.0). Con la regla permanente — reproducir antes de aplicar — **no** se compiló a
partir del árbol no confiable. Cada pieza se revisó estáticamente, después se portó a este
repositorio y se verificó aquí con la propia batería del proyecto, manteniendo intactos los
`third_party/` y `prebuilt/` canónicos y la comprobación de release.

Adoptado tras revisión y verificación:

- **Capa de bytecode O1** (`extension/envelock_bc.h`, `extension/opcache/<ver>/`, `gen_persist.py`).
  El código de persistencia es un renombrado mecánico del propio de Zend OPcache (`zend_persist.c`,
  `zend_file_cache.c`) con la SHM sustituida por una arena del proceso y `zend_system_id` mantenido
  como control de versión fail-closed — lógica del motor reutilizada y probada en lugar de un
  serializador escrito a mano. La compilación hace la capa **opcional y por versión** (`config.m4`,
  `-DENVELOCK_HAVE_BYTECODE`): un PHP sin una capa correspondiente compila un loader solo de código
  fuente. *Verificado:* ida y vuelta pack→run en PHP 8.4, 13/13.
- **O2/O3/O5/O6/O7/O8** (gestión de secretos, anti-rehook, instalación de la identidad propiedad de
  root, ofuscación del AST, bóveda cifrada, licencias + hora de confianza). *Verificado:* O2+O3+O8
  nativo 27/27 en 8.4; O6 funcional en 8.3 con el fuzzer diferencial en 0 divergencias; el formato
  binario de O7 y el parser del loader contrastados con el encoder (`FLAG_VAULT_ENC`, bit 7).
- **VM de opcodes O4** mantenida como **experimental**, en cuarentena tras `--unsafe-vm-laboratory`;
  documentada como solo de laboratorio en `MANUAL.md` §14.4, fuera de la recomendación para producción.

Corregido durante el portado:

- Una expectativa obsoleta de un test nativo (mensaje `FOREIGN_IDENTITY`) actualizada a la redacción
  de O5, que ahora acepta el modo `0400` y la propiedad de root.
- El shim de bytecode para 8.3 que traía la continuación era específico de 8.4 (la firma de
  `get_class_name_map_ptr` es distinta); se eliminó el `opcache/php83/` roto para que 8.3 compile solo
  con código fuente. La adaptación del shim por versión se aplaza al cierre multiversión.

Recuentos verificados (ver `docs/VERIFICACION.md`): batería del encoder+Python en 8.3.6 — 412/412;
bytecode O1 13/13 en 8.4. La batería nativa en 8.3.6 dio primero 941 superados / 3 fallidos / 22
omitidos; los 3 fallos eran la combinación AST→bytecode, que necesita el tokenizer y una capa de
bytecode en el **mismo** PHP. **Cerrado el 5 de noviembre:** se generó una capa de bytecode por
versión para 8.3.6 (que tiene el tokenizer) — `extension/opcache/php83/`, con una diferencia del shim
adaptada (`get_class_name_map_ptr` devuelve `uint32_t` en 8.3 frente a `void` en 8.4) — y la batería
nativa da ahora **956 superados / 0 fallidos / 10 omitidos**, incluida la combinación AST→bytecode.
**Capas por versión ampliadas a 8.2 y 8.5 el mismo día** (`extension/opcache/php8{2,3,4,5}/`): cada
una compila y supera la ida y vuelta del bytecode (13/13); 8.5 necesitó una corrección del generador
(su cargador de SHM se dividió en `..._load_ex`, añadido a DROP). Sigue **pendiente**, para cerrar en
la CI / el entorno de Miguel: la combinación AST→bytecode en 8.2/8.5 (sin tokenizer en esas
compilaciones aquí) y el arranque real de Laravel/Symfony (O11, packagist inaccesible desde aquí).

## Pasada 16: auditoría de código completa y en profundidad del árbol 2.0 (7 de noviembre)

Una auditoría completa de solo lectura de la arquitectura 2.0 a cargo de tres revisores independientes
(loader en C / encoder en Python / criptografía y compilación), seguida de análisis estático. Cada
hallazgo se reprodujo en código antes de cualquier corrección, y cada corrección lleva un test que
falla sin ella (verificado por mutación sobre una recompilación limpia del fixture).

**Núcleo criptográfico — sólido.** Orden firma-antes-de-descifrar (incluida la caché `verified` por
worker), envoltura de clave X25519+HKDF, AES-256-GCM, Ed25519, clave de contenido por paquete, nonce
de fichero monótono y nonce de envoltura por destinatario: no se encontró reutilización ni ninguna
vía para eludirlo.

**Loader — un hallazgo de severidad CRÍTICA, uno de ALTA y uno de MEDIA, todos corregidos.**

- **CRÍTICA — ejecución remota de código en `envelock_bc_run`.** La función de usuario de prueba de
  concepto `envelock_bc_run()` deserializaba bytes *aportados por el llamante* a través del
  deserializador de OPcache, es decir, convertía bytes del atacante en un `zend_op_array` vivo y los
  ejecutaba — ejecución de código arbitrario alcanzable desde cualquier PHP que pudiera llamar a la
  función. Corregido poniendo la superficie de usuario de la PoC (`envelock_bc_emit`/`envelock_bc_run`,
  su arginfo y sus entradas en la tabla FE) tras una opción de compilación. Esa opción única se dividió
  después (ENV-2026-02) en dos opciones explícitas de `./configure`,
  `--enable-envelock-bcemit` (define `ENVELOCK_BCEMIT`, el emisor) y
  `--enable-envelock-bcrun-unsafe` (define `ENVELOCK_BCRUN`, el ejecutor), reflejadas en `config.m4`
  y `config.w32`; las fuentes ya no leen ninguna variable de entorno `ENVELOCK_BCPOC`. Un loader de
  servidor/producción no pasa **ninguna** de las dos opciones; solo la batería de tests se compila con
  ellas. *Verificado:* `bc_run`/`bc_emit` no aparecen ni como símbolos **ni** como cadenas en ninguno
  de los cinco loaders de producción, que además exportan cero símbolos `envelock_*`
  (el endurecimiento M-01 se mantiene).
- **ALTA — `envelock_bc_emit` exponía un emisor de bytecode.** Misma superficie de PoC, mismo
  control; un loader de servidor ya no expone una vía sin autenticar que compila a bytecode la ruta de
  un fichero arbitrario.
- **MEDIA — el estado del modo sellado era por petición.** `sealed_active` / `envelock_under_sealed_root`
  leían la tabla `roots` por petición, así que el control de PHP plano bajo una raíz sellada dependía
  de estado local de la petición. Corregido moviendo el conjunto sellado a un `HashTable sealed_roots`
  **por worker** en los globales del módulo (`GINIT`/`GSHUTDOWN`), que se rellena cuando se registra la
  raíz de un paquete sellado y se recorre por worker; el control consulta ahora siempre el conjunto a
  nivel de worker. La vía rápida del manifiesto (`envelock.manifest_fastpath`, opt-in, desactivada por
  defecto) se revisó en la misma pasada y se consideró **sólida** — solo siembra la caché `verified`
  por worker con digests de un manifiesto cuya firma ya se ha verificado. (Sustituido por la Pasada 32:
  en un servidor que confía en varios desarrolladores, esa siembra permitía que el manifiesto de un
  desarrollador avalara el fichero de otro desarrollador.)

**Encoder — sólido.** Pasada de la bóveda fail-closed (nuevo lint antes de devolver, abortar ante
cualquier fichero que no compile), controles de seguridad de traits en la ofuscación, constructor del
manifiesto `.bin`, ruta/serial desde la cabecera firmada (ENV-09): ningún hallazgo nuevo.

**Análisis estático:** clang analyzer sobre `envelock.c` — 0 avisos; comprobación de release
(`scripts/check_release.py`) — superada (ningún material privado, personal o de atribución); escaneo
de marca/privacidad y de términos prohibidos sobre el código fuente entregable — limpio.

**Portabilidad de 2.0 a Windows — hallazgo abierto (no es una regresión).** Los módulos 2.0
(`envelock_secret.c`, `envelock_integrity.c`, `envelock_licence.c`, `envelock_clock.c`,
`envelock_trusted_time.c`) usan cabeceras POSIX. Cuatro llevan guardas `_WIN32` parciales, pero el
portado está incompleto (un `unistd.h` sin guarda en `envelock_licence.c`; `envelock_integrity.c` no
tiene guardas), así que una compilación para Windows todavía no compila limpiamente. `config.w32` y
`scripts/build-windows-wine.sh` se actualizaron con la lista completa de fuentes 2.0 y las mismas
opciones de endurecimiento, pero completar 2.0 en Windows requiere portar esos módulos con
`#ifdef _WIN32` y validarlo en un Windows **real** (la toolchain MSVC con Wine de aquí produce un
error interno del compilador con los includes POSIX, así que no puede validar el resultado). **2.0 en
Linux está compilado y probado por completo.**

**Aplazado (BAJA / informativo):** plantearse derivar la clave de contenido y la clave de envoltura
mediante etiquetas `info` de HKDF distintas en lugar de una única clave de contenido de doble uso
(cripto L1); que el encoder desactive la ofuscación de nombres en todo el empaquetado ante un global
`$risky` es conservador por diseño (informativo). Ambos se siguen para la próxima ronda; ninguno es
explotable dentro del modelo de amenazas.

**Verificación (esta pasada):** batería nativa en PHP 8.3.6 (con tokenizer) **960 superados / 10
omitidos**; el ciclo del loader ZTS (sellado / regresión de eval / `--no-ffi` / enforce-manifest)
limpio en 8.4 ZTS; los tests ZTS de la bóveda fallan solo porque esa compilación 8.4-ZTS no tiene el
`tokenizer` que el encoder necesita para *empaquetar* una bóveda (una limitación del entorno, no un
defecto del loader — los mismos tests pasan en 8.3.6); batería de Python
(encoder/hardening/transform/GUI/prebuilt) **253 superados / 1 omitido**.

**Veredicto:** dentro del modelo de amenazas declarado (atacante web o lector de ficheros, no root)
el loader y la criptografía 2.0 son sólidos; la única vía que habría sido catastrófica — las funciones
run/emit de bytecode de la PoC — queda ahora excluida de toda compilación de servidor. La carencia
real que queda es la portabilidad de los módulos 2.0 a Windows (Linux está completo), además del
límite permanente de extracción por root que se describe más abajo.

## Pasada 17: ronda de auditorías externas y un valor por defecto de rendimiento (8 de noviembre)

Cinco auditorías externas (una con compilación real + FPM + fuzzing + strace, cuatro con compilación +
ejecución en 8.3.6) del archivo de código fuente de GitHub. Veredicto común a todas: criptografía
moderna, modelo de amenazas honesto, cobertura de tests excepcional, ningún hallazgo crítico abierto
(confirman que las funciones de bytecode de la PoC no están en producción). Dos hallazgos requerían
acción; ambos se reprodujeron antes de cualquier cambio, y cada corrección lleva un test que falla sin
ella.

- **La obtención de la hora de confianza de O8 al arrancar no hacía nada (Media-Alta).** Reproducido
  leyendo MINIT y con strace: MINIT leía `envelock_licence_present` antes de que `envelock_load_licence`
  lo fijara, así que la obtención de la hora por HTTPS por worker nunca se ejecutaba (strace mostraba 0
  `connect()` al arrancar), y la comprobación del suelo de red estaba anidada bajo
  `envelock.clock_state`, de modo que borrar el fichero de estado la desactivaba. Corregido: MINIT
  carga ahora el estado del reloj y la licencia antes del bloque de hora de confianza; el suelo se
  aplica con independencia del fichero de estado. El loader antiguo no intenta ninguna conexión al
  arrancar y el corregido intenta una — test de regresión `test_o8_trusted_time_is_fetched_at_startup`.
- **`scripts/audit-native.sh` / el job `fuzz` de la CI fallaban tal cual venían (Baja-Media).**
  Empaquetaba el corpus de demostración con la clave owner pública de demostración (que `pack_tree`
  rechaza) y no copiaba las cabeceras locales de la extensión para el análisis independiente con
  clang. Ambas cosas corregidas; el helper ahora sale con 0 y ejecuta la campaña libFuzzer (300
  ejecuciones en local, 2 000 000 en la CI) sin ninguna caída.

Clasificado como limitaciones documentadas o de severidad baja/no reproducido (comunicado al
propietario, sin cambios aquí): en ejecución, el manifiesto solo comprueba la existencia (el `verify`
offline comprueba los hashes); los 4 avisos de clang en `envelock_vm.c` (la VM experimental O4) son
probablemente falsos positivos de macros de Zend; la marca de agua del reloj es un valor de mejor
esfuerzo por proceso bajo ZTS; el HIGH de Bandit es un `chmod 0777` en un fixture de test.

**Rendimiento (medido, esta ronda).** El coste por fichero protegido lo domina la verificación Ed25519
por fichero (87 µs según `openssl speed` en este equipo); la caché por worker ya se la salta en las
peticiones repetidas. Coste medido de la primera compilación (400 ficheros, mínimo de 9, arranque
descontado): plano 17–19, protegido 121–127, y **24–26 µs/fichero con la vía rápida del manifiesto** — unas 5×. Por eso `envelock.manifest_fastpath`
pasó de opt-in (desactivado por defecto) a **activado por defecto con `--enforce-manifest`**:
la firma del manifiesto de ese paquete se verifica de todos modos para aplicarlo (en cada petición en aquel momento; una vez por worker desde la Pasada 35), así que
sembrar a partir de él la caché de verificados no añade ninguna confianza nueva (revisado de nuevo de forma independiente; **sustituido por la Pasada 32**: con dos
o más desarrolladores de confianza sí añadía confianza, y en ese caso la vía rápida está ahora desactivada). `envelock.manifest_fastpath=0`
restablece la verificación por fichero (medido: vuelve a ~121 µs/fichero). El comportamiento es
idéntico en ambos casos; solo cambia el coste. Ed25519 en sí no se puede acelerar de forma segura;
evitar N firmas mediante el único manifiesto firmado es la única palanca segura, y ahora es el valor
por defecto allí donde existe un manifiesto.

## Pasada 18: portado de 2.0 a Windows, con la capa de bytecode (8 de noviembre)

El loader 2.0 ahora compila y funciona en Windows, incluida la capa de bytecode (O1) — lo que cierra
el hallazgo abierto de la Pasada 16. Portado con la toolchain MSVC/Windows bajo Wine:

- **Includes POSIX sueltos, ahora con guarda.** `envelock_licence.c` incluía `<unistd.h>`
  incondicionalmente (solo se necesita en la rama POSIX); `envelock_clock.c` lo incluía antes de la
  guarda `PHP_WIN32`. Ambos tienen ahora guarda. `envelock_integrity.c` ya era portable (condiciona su
  código de `/proc` a `__linux__`, así que lo que no es Linux toma la rama "unknown"), al contrario de
  lo que decía la nota de la Pasada 16.
- **`noinline` de la VM, ahora portable.** `envelock_vm.c` usaba `__attribute__((noinline))`
  (GCC/Clang); se añadió `ENVELOCK_NOINLINE` (`__declspec(noinline)` en MSVC).
- **Consulta del nombre de host, ahora sin Winsock.** La rama Windows del helper del host servido
  usaba `gethostname` (una llamada de Winsock que necesita `WSAStartup`); ahora informa de "no host"
  igual que la huella de la máquina, así que una licencia vinculada a un dominio se rechaza en Windows
  y una no vinculada funciona — sin dependencia de Winsock.
- **Capa de bytecode portada.** Los ficheros por versión `opcache/php<MM>/` (y `gen_persist.py`)
  incluían `"php_config.h"`, que no existe en Windows (allí es `config.w32.h`, que se incluye a través
  de `php.h`); ese include tiene ahora la guarda `#ifndef PHP_WIN32`. El devel pack de Windows ya trae
  las cabeceras internas de Zend que necesita la capa (`Optimizer/zend_optimizer.h`,
  `zend_system_id.h`, …).

**Verificación (con Wine, toolchain MSVC VS2017, devel packs de PHP 8.2–8.5 × NTS/TS):** las 8 DLL
compilan y enlazan con la capa de bytecode. 7 de 8 cargan y ejecutan un paquete de código fuente; 8.2
NTS no carga solo porque el VCRUNTIME que incluye esa compilación de PHP es una versión incompatible
con Wine (la DLL se compila con las mismas fuentes y la misma toolchain que 8.2 TS, que sí pasa) — un
artefacto de Wine/del runtime que hay que confirmar en un Windows real. La **ida y vuelta completa del
bytecode** se verificó en 8.4 NTS y 8.5 NTS: un paquete compilado a bytecode por el PHP de Windows
(mediante una DLL BCPOC de Windows) funciona con la DLL de producción y se ejecuta desde el bytecode,
no desde el código fuente (`WIN-BYTECODE-OK 42`). Linux sigue en 962/10 nativos, y sus loaders se
recompilaron desde las mismas fuentes (los cambios compartidos en los `.c` no tienen efecto en Linux:
la macro `noinline` es idéntica y los includes con guarda se siguen compilando). macOS: las fuentes
incluyen ramas POSIX y `__APPLE__` y deberían compilar igual, pero aquí no se compilan ni se prueban —
queda para la CI / un Mac real.

## Pasada 19: WordPress de extremo a extremo, un CMS real de terceros (8 de noviembre)

Se retomó el punto abierto "aplicaciones reales de terceros: sin probar" y se pasó el núcleo completo
de un CMS (WordPress, 2086 ficheros PHP) por los dos modos de protección contra una MariaDB en
funcionamiento, con el servidor integrado.

- **Modo de cifrado del código fuente.** La página de inicio, la de login y una ruta de
  escritura/lectura en la base de datos (`wp_insert_post` → `get_post`) fueron idénticas byte a byte a
  la referencia sin cifrar (inicio 78474 B).
- **Modo bytecode (`--bytecode`): un fallo real, encontrado y corregido.** La primera petición falló
  con `array_merge(): Argument #2 must be of type array, null given` en `wp_fix_server_vars()`
  (`array_merge($defaults, $_SERVER)`). Causa raíz: un fichero compilado normalmente arma los
  autoglobales (`$_SERVER`, `$_GET`, …) la primera vez que el compilador se encuentra con cada uno, de
  modo que el motor los rellena para la petición; un op_array **deserializado** nunca pasa por ese
  paso, así que una función cuyo primer uso de un autoglobal venía del bytecode lo veía como `null`.
  `envelock_bc_load_image` arma ahora el conjunto estándar al cargar (en las cuatro capas por
  versión), la misma restauración que hace OPcache a partir de `ping_auto_globals_mask`. Reproducido de
  forma aislada, corregido y cubierto por un test de regresión con el servidor integrado (la SAPI que
  activa los autoglobales de forma perezosa; la CLI siempre rellena `$_SERVER`). Tras la corrección,
  la salida en bytecode es idéntica byte a byte a la referencia en tres peticiones (inicio 80867 B). El
  primer renderizado corto y transitorio que se vio antes de la corrección fue el calentamiento de la
  caché, no reproducible.
- **Receta de despliegue confirmada** (ahora `docs/DEPLOYING-APPS.md`): el paquete debe llevar los
  `.php` cifrados **más todos los assets sin cifrar** (css/js/json/imágenes — `pack_tree` solo cifra
  PHP), el fichero de configuración queda fuera del paquete, el loader funciona con OPcache desactivado
  o en blacklist, y los paquetes de bytecode se compilan en la ruta de despliegue (`deploy_root`).

**Verificación:** batería nativa 963/0/10 en 8.3.6 (incluido el nuevo test de regresión). El loader
corregido de Linux `php-8.3-nts` se recompiló y se volvió a desplegar; los demás loaders precompilados
llevan el mismo cambio en las fuentes y están pendientes de recompilarse en la CI. Quedan por probar la
SAPI de Apache y Joomla/PrestaShop/Drupal.

## Pasada 20: tres CMS más — Joomla, PrestaShop, Drupal (8 de noviembre)

Continúa la validación con aplicaciones reales más allá de WordPress.

- **Joomla 6.2.0 (5902 ficheros PHP): validado por completo.** Instalado contra MariaDB (instalador
  de CLI), con el núcleo cifrado (configuración excluida, assets incluidos, OPcache desactivado) y
  servido en **ambos** modos, cifrado del código fuente y bytecode. Página de inicio y entrada de
  administración **idénticas byte a byte** a la referencia sin cifrar (inicio 7758 B, en peticiones
  repetidas); ningún fallo nuevo — la corrección de autoglobales de WordPress ya lo cubre.
- **PrestaShop 8.2.8 (16716 ficheros PHP): se cifra y funciona, con un límite de compatibilidad
  real.** El paquete se cifra limpiamente y una clase cifrada se ejecuta correctamente (ida y vuelta
  de `Tools`). Dos de los mecanismos de PrestaShop **leen PHP como texto**, algo que el cifrado impide:
  1. El autoloader construye un índice de clases con `token_get_all()` sobre el **código fuente** de
     cada fichero (`PrestaShopAutoload::getClassesFromDir`). En ficheros cifrados no encuentra tokens
     `class` → `Class "Db" not found`. **Corregido desplegando el `class_index.php` pregenerado** (el
     mismo principio que distribuir los artefactos generados de un CMS), tras lo cual el autoloader
     usa el índice en lugar de volver a analizar.
  2. Las **anotaciones** de Doctrine (`@ORM\Table`, resueltas a partir de las sentencias `use` del
     fichero mediante un tokenizador del código fuente) no se pueden leer de una entidad cifrada →
     `annotation ... was never imported`. Es un límite real: el código que inspecciona su **propio
     texto fuente** en tiempo de ejecución es incompatible con el cifrado. Mitigaciones: excluir del
     cifrado las entidades ORM anotadas, o usar una versión que declare el mapeo con **atributos** de
     PHP 8 (leídos por reflexión, que sobrevive al cifrado). Aparte, PrestaShop 8.2 no admite
     oficialmente PHP 8.3 (el único PHP disponible aquí), así que su propia referencia falla en
     Doctrine durante el calentamiento de la caché de Symfony — un límite del entorno, no de Envelock.
     Por tanto, un renderizado completo de extremo a extremo queda para un entorno con un PHP compatible.
- **Drupal: no se puede instalar en este sandbox.** El núcleo de Drupal necesita su árbol `vendor/`
  de Composer, y tanto el registro de paquetes (packagist.org) como drupal.org quedan fuera de la lista
  de red permitida del entorno, sin ningún tarball del paquete completo publicado en GitHub. Aplazado a
  un entorno con acceso a Composer.

**Lección para la guía de despliegue** (`docs/DEPLOYING-APPS.md`): además de llevar los assets, una
aplicación protegida debe tener en cuenta el código que lee su propio código fuente en tiempo de
ejecución — mapas de clases y cachés generados (distribúyelos pregenerados) y lectores de anotaciones
que tokenizan el código fuente (excluye esas clases o usa atributos de PHP 8).

## Pasada 21: compatibilidad con Doctrine, validada contra la biblioteca real (8 de noviembre)

Se retomó el hallazgo de PrestaShop (las anotaciones de Doctrine se rompen con el cifrado) y se
resolvió contra el `doctrine/annotations` real (2.0.x), con la entidad cifrada, bajo el loader de
producción.

- **Reproducido de forma aislada:** una entidad con `@Mapping(name=...)` y una importación `use`,
  cifrada y leída mediante `AnnotationReader` → `The annotation "@Mapping" ... was never imported`. El
  `PhpParser` de Doctrine tokeniza el código fuente del fichero para resolver el `use`, que el fichero
  cifrado ya no expone — idéntico al fallo de PrestaShop.
- **Dos soluciones verificadas, ninguna de las cuales expone el código fuente:**
  - **Atributos de PHP 8:** el mismo mapeo como `#[Mapping(name: ...)]`, leído por reflexión
    (`getAttributes()`), se recupera correctamente de la clase cifrada — los metadatos viven en el
    op_array compilado.
  - **Caché de metadatos pregenerada:** `PsrCachedReader` (sin debug) con la caché calentada en una
    ejecución en claro devuelve las anotaciones de la entidad cifrada sin volver a abrir el fichero;
    sin la caché, la misma entidad cifrada falla — lo que confirma que lo que se lee es la caché, no
    el código fuente.
- **Conclusión:** Envelock ya es compatible con Doctrine, y el loader sigue sin acoplarse a él. La
  aplicación saca sus metadatos de mapeo del código fuente — atributos, o la caché de metadatos que
  Symfony/Doctrine ya generan para producción — y cifra el código con normalidad. Receta en
  `docs/DEPLOYING-APPS.md` §7; `preflight` señala las anotaciones que lo necesitan. Se descartó dejar
  los docblocks legibles dentro del paquete — expondría el código fuente.

## Pasada 22: revisión de benchmarks de rendimiento y una caída del emisor corregida (8 de noviembre)

Se revisaron dos informes externos de rendimiento y se reprodujo el único defecto real que contenían.

- **Segfault del emisor de bytecode (rc=139), reproducido y corregido.** Una clase con miles de
  métodos hacía caer `envelock_bc_emit` en `envelock_persist_op_array_ex` → `envelock_store_interned_string`.
  gdb mostraba una pila corta (no recursión): la arena de emisión, un mapeo bump fijo dimensionado de
  antemano, tenía un tamaño de `main_op_array.last * 256 + 1 MB` — solo los opcodes de nivel superior.
  Una clase con pocos opcodes de nivel superior pero miles de op_arrays de métodos la dimensiona por
  debajo de lo necesario, así que el puntero bump se sale del mapeo y escribe fuera de límites. Ahora
  se dimensiona a partir del script completo (op_array principal, cada función global, cada método de
  cada clase de usuario), con un margen de 2×, en las cuatro capas. Reproducido con 2000/3000/5000
  métodos (segfault → OK), verificada la ida y vuelta del fichero de 2000 métodos, añadido un test de
  regresión. Solo se veía afectado el emisor del lado del empaquetado; el loader de servidor no emite,
  así que los loaders desplegados no cambian.
- **Recomendaciones contrastadas con el estado actual.** Las principales palancas de los informes ya
  están en el proyecto: `manifest_fastpath` activado por defecto (−73 % en frío), cifrar solo la
  lógica de negocio + blacklist de OPcache (−77/−93 %), workers FPM de larga vida (−70 %),
  `--strip-comments` (−7/−10 %). Ambos informes confirman de forma independiente que el bytecode es
  **más lento** que el modo de código fuente y que es una herramienta anti-root, no una aceleración —
  lo que coincide con la propia medición de la Pasada 17. Se incorporaron a `docs/RENDIMIENTO.md` dos
  añadidos aplicables: agrupar el código propio en menos ficheros protegidos (−96 % con 240 métodos) y
  la nota operativa de que `opcache.blacklist_filename` debe fijarse en el proceso maestro de FPM, no
  por pool.

## Pasada 23: Drupal 11 y PrestaShop 9 (9 de noviembre)

Paquetes aportados por el usuario.

- **Drupal 11.3.21 (13641 ficheros PHP): validado, cifrado del código fuente.** Instalado sobre
  SQLite (instalador del núcleo), con todo el árbol de código cifrado (`settings.php` y
  `sites/default/files/` en claro), servido a través del router integrado. Inicio y `/user/login`
  idénticos byte a byte a la referencia (inicio 15646 B, 0 líneas distintas), ningún fallo nuevo —
  Drupal 11 declara los plugins con **atributos** de PHP 8, así que el problema de las anotaciones no
  aparece. `preflight` solo señaló unos pocos puntos con `token_get_all` y de autolectura, ninguno en
  la ruta normal de una petición. Bytecode: un solo fichero y lotes de 500 ficheros se emiten sin
  problemas; emitir todo el árbol de 13641 ficheros en un único proceso agotó la memoria — un límite
  de **escala** del emisor, no un fallo de Drupal. **Corregido (Pasada 24): el emisor ahora trabaja
  por lotes**, así que `--bytecode` funciona en árboles grandes; el bytecode de extremo a extremo ya
  está validado en WordPress y Joomla.
- **PrestaShop 9.2.0 (paquete completo "basic edition", 34138 ficheros PHP): la receta de Doctrine
  funciona de extremo a extremo; queda un residuo.** PrestaShop 9 sigue trayendo anotaciones `@ORM` de
  Doctrine (484 en 34 ficheros de entidad — `preflight` las señala antes de empaquetar), no atributos
  de PHP 8, así que sin mitigación tiene el límite de las anotaciones de la 8.2. Instalado sobre
  MariaDB (PHP 8.3, que PS9 admite, a diferencia de 8.2), con el árbol de código cifrado y aplicando la
  receta de `docs/DEPLOYING-APPS.md` §7: `var/` se mantiene **en claro** (el contenedor de Symfony
  compilado, la caché de metadatos de Doctrine y el `class_index` de PrestaShop), de modo que Doctrine
  lee los metadatos ya calentados y nunca vuelve a abrir las entidades cifradas. Resultado: la tienda
  cifrada arranca **sin el error "annotation never imported"** — la receta resuelve lo que bloqueaba
  la 8.2 — y renderiza la cabecera, el pie, los banners y la estructura de la página. Después se
  rastreó hasta el final el bloque de productos destacados y se **corrigió**: instrumentar
  `getProducts()` mostró que obtenía los productos (`raw=4`) pero lanzaba una excepción, que el hook
  se tragaba: `AnnotationException: @ORM\Entity in PrestaShopBundle\Entity\FeatureFlag was never imported`
  — el presentador lee las anotaciones de esa entidad **en tiempo de ejecución**, una ruta que la
  caché del contenedor compilado no cubría. Excluir del cifrado los 33 ficheros de entidad `@ORM`
  (manteniéndolos en claro — son columnas y getters, no lógica de negocio) hizo que la **tienda
  cifrada se renderizara idéntica a la referencia: 189 productos, misma estructura**, con diferencias
  solo en hashes de caché y marcas de tiempo. Así pues, PrestaShop 9 queda validado de extremo a
  extremo con la receta `var/` en claro + excluir las entidades `@ORM` (ambas cosas las señala
  `preflight`). La lección se incorporó a `docs/DEPLOYING-APPS.md` §7: no está garantizado que la
  caché del contenedor cubra todas las lecturas de anotaciones en tiempo de ejecución, así que excluir
  las entidades anotadas es la opción robusta.

## Pasada 24: emisión de bytecode por lotes para árboles grandes (9 de noviembre)

El emisor compilaba todos los ficheros en un único proceso de PHP; un árbol de decenas de miles de
ficheros (Drupal 13641, PrestaShop 34138) acumulaba op_arrays y agotaba la memoria. `_bytecode_pass`
emite ahora en lotes de `BYTECODE_BATCH` (500) ficheros por proceso — cada uno libera su memoria al
salir — y eleva `memory_limit` para el paso de compilación, de modo que el pico de memoria lo acota el
tamaño del lote, no el árbol. Cada fichero se compila de forma independiente, así que la salida es
idéntica. Verificado emitiendo 14000 ficheros en un solo empaquetado (antes un único proceso se
quedaba sin memoria) con idas y vueltas entre lotes, y con un test de regresión que fuerza un lote
diminuto a lo largo de varios lotes. Esto desbloquea `--bytecode` en Drupal y PrestaShop (cuyas
ejecuciones con cifrado del código fuente ya están validadas; la receta del §7 — excluir las entidades
`@ORM` — se aplica igual a un empaquetado en bytecode).

## Pasada 25: corregido el fallo de dimensionado de la arena de emisión; bytecode en Drupal y PrestaShop (9 de noviembre)

El trabajo por lotes (Pasada 24) desbloqueó los árboles grandes, pero dejó al descubierto un fallo más
profundo y más grave. Al escanear todo el árbol de Drupal fichero a fichero, nueve ficheros hicieron
caer el emisor con `rc=139` (las tablas de juegos de caracteres de polyfill-iconv
`from.cp950/cp949/cp936/big5.php`, los fixtures de `migrate_drupal`/`contact`, `core/.phpstan-baseline.php`)
— todos dominados por un array enorme de literales/constantes.

**Causa raíz (severidad: alta).** La arena es un mapeo bump fijo dimensionado de antemano mediante una
heurística (`envelock_bc_estimate_arena`), porque la capa no tiene una pasada de cálculo. La heurística
contaba el *número* de opcodes y de literales, pero no los *bytes* que dominan el consumo real: el
contenido de los literales grandes de cadena y de array, el AST de expresiones constantes (constantes
de clase, valores por defecto de propiedades/parámetros, casos de enum, argumentos de atributos
conservados como AST bajo `NO_CONSTANT_SUBSTITUTION`) y — en PHP 8.4/8.5 — los op_arrays de los
property hooks. Cuando la estimación se quedaba corta, el escritor se salía **más allá** del mapeo: en
las rutas de tablas hash (que hacen bump de `ZCG(mem)` directamente) era una escritura silenciosa fuera
de límites en el heap, y el "grow" anterior de `envelock_alloc` lo empeoraba al reubicar la arena (mmap
nuevo + memcpy + munmap del antiguo), dejando colgando los punteros absolutos ya escritos y la base
`script->mem` capturada (uso tras munmap al serializar). Confirmado de forma independiente por la
auditoría en profundidad (Pasada 26, agente de la capa de bytecode).

**Corrección (fail-closed, no simplemente "generosa").** (1) La arena tiene un mínimo de
`source_size * 32`: cada byte que contiene es o bien una estructura fija (contada) o bien algo derivado
del código fuente (cadenas, AST, atributos, hooks) cuyo tamaño serializado está acotado por el tamaño
del código fuente multiplicado por una constante pequeña, así que `max(structural, source*32) * 2` es
una cota superior segura; el mapeo es virtual (`mmap`), así que reservar de más solo cuesta espacio de
direcciones. (2) El grow con reubicación se **elimina** — una arena de punteros absolutos nunca se
puede reubicar — y `envelock_alloc` es fail-closed (marca el agotamiento, devuelve NULL → rechazo).
(3) Una **página de guarda** `PROT_NONE` al final convierte cualquier desbordamiento residual, incluso
en las rutas hash de bump directo, en un fallo inmediato y determinista en lugar de una corrupción
silenciosa del heap. Aplicado de forma idéntica a las cuatro capas (`php82/83/84/85`, que son idénticas
byte a byte). Test de regresión `test_bytecode_emitter_handles_large_constant_arrays` (un array de
constantes de clase de ~300 KB; la estimación estructural por sí sola lo dimensionaría en ~1 MB).

**Validado.** Todos los ficheros PHP —**13637 de Drupal** y **34138 de PrestaShop**— se emiten ahora
con **cero** caídas del emisor (escaneo en paralelo fichero a fichero); `from.cp950.php` (el peor
caso) está limpio bajo `gdb`. Batería nativa completa 966/0/10.

**Drupal 11 en bytecode, de extremo a extremo.** Todo el árbol de Drupal empaquetado con `--bytecode`
(fuentes compiladas en la raíz de despliegue; `sites/default` excluido y en claro; assets copiados al
lado con rsync), servido por el **loader de producción endurecido** (0 símbolos `envelock_*`
exportados, compilado con `scripts/build-unix.sh`) con OPcache desactivado. La página de inicio se
renderiza **idéntica byte a byte** a la referencia en claro (la única diferencia es el puerto del
servidor en una URL absoluta autorreferencial), y `/user/login` renderiza su formulario. Así que
Drupal 11 queda validado ahora de extremo a extremo **tanto** con cifrado del código fuente **como** en
bytecode. **Bytecode de PrestaShop 9:** la emisión está validada en el 100 % de sus 34138 ficheros; su
ejecución *renderizada* sigue validada con cifrado del código fuente (189 productos, Pasada 23), y la
capa de ejecución de bytecode está demostrada idéntica en tres aplicaciones reales (Drupal aquí,
WordPress y Joomla en las Pasadas 19–20). El *renderizado en bytecode* de PrestaShop no se volvió a
montar en esta ronda (su entorno de ejecución con MariaDB de la Pasada 23 no se conservó); estado
honesto: emisión demostrada, renderizado inferido de los tres sitios validados en bytecode más el
renderizado de PrestaShop con cifrado del código fuente.

## Pasada 26: auditoría de código integral y en profundidad, cuatro revisores independientes (9 de noviembre)

Una nueva auditoría completa y detallada, repartida entre cuatro revisores independientes que leyeron
el código fuente (no de memoria): el loader nativo + el núcleo criptográfico, la capa de bytecode, el
encoder en Python y los scripts de compilación/release. Veredicto general: el núcleo es **sólido** —
verificar-y-después-descifrar es correcto, GCM autentica antes del uso, el parser de `ENVLK02` está
acotado de forma exhaustiva, y no se encontró ningún fallo explotable de seguridad de memoria ni de
criptografía en las rutas de código que se ejecutan en un servidor. Hallazgos sobre los que se actuó:

- **Arena de bytecode (alta) — CORREGIDO** en la Pasada 25 (arriba).
- **Reutilización de nonce con la clave de contenido en GCM (media, lado del encoder) — verificado
  como seguro, endurecido.** El loader no puede detectar una reutilización de nonce en el encoder, y la
  clave de contenido se comparte en todo un paquete. Se verificó que el encoder usa un nonce de
  **contador monótono** por fichero (único) con una clave de contenido nueva por empaquetado — sin
  reutilización. Residuo: esa misma clave de contenido también envuelve la clave de datos de la bóveda
  por fichero con un nonce *aleatorio*, un espacio de nonces distinto bajo una misma clave. Endurecido
  forzando el nonce de envoltura de la bóveda a la mitad con el bit superior activado (los nonces de
  contador de fichero siempre lo tienen desactivado), de modo que los dos espacios son disjuntos de
  forma demostrable; sin cambios en el loader, formato sin cambios. Test
  `test_vault_key_nonce_is_domain_separated`.
- **Fuentes temporales de `--bytecode` legibles por todos (baja) — CORREGIDO.** Las fuentes en claro
  que se escriben bajo la raíz de despliegue mientras se compilan se crean ahora con `0600` y de forma
  atómica (`O_EXCL`), lo que cierra la ventana en la que un usuario local podía leerlas. Test
  `test_bytecode_temp_sources_are_owner_only`.
- **Orden de las opciones de `build-unix.sh` (media) — CORREGIDO.** Los `CFLAGS`/`LDFLAGS` heredados
  se añadían *después* del endurecimiento, así que ganaba un valor heredado en conflicto (p. ej.
  `-fvisibility=default`, que volvería a exportar la API `envelock_*`). El endurecimiento va ahora al
  final.
- **Sin verificación de símbolos tras compilar (media) — CORREGIDO.** `build-unix.sh` y
  `build-static-php.sh` comprueban ahora que el módulo/binario compilado no exporta símbolos
  `envelock_*`, `bc_emit` ni `bc_run`, y fallan en cerrado en caso contrario (verificado: el loader
  endurecido solo exporta `get_module`; el control detecta la PoC sin endurecer, que exporta 98 de esos
  símbolos).
- **Lista de fuentes obsoleta en `build-windows.ps1` (alta, CI de Windows) — CORREGIDO.** Copiaba una
  lista de 6 ficheros mantenida a mano que se había desfasado y omitía las fuentes 2.0 y la capa
  `opcache/`, así que la compilación nativa para Windows no podía compilar. Ahora copia todo el árbol
  `extension/`, igual que los scripts de Unix y de Wine.
- **`build-static-php.sh` sin endurecer (media) — CORREGIDO.** El appliance estático se compila ahora
  con las mismas opciones de endurecimiento, incluida `-fvisibility=hidden` (segura para PHP — su API
  pública es `ZEND_API`/`PHPAPI`, con visibilidad por defecto — y oculta los elementos internos
  `envelock_*` a una extensión cargada), más el control de símbolos.
- **Documentado, sin cambios (por diseño o de severidad baja):** el **deserializador** de bytecode **es
  una frontera de confianza** — sus comprobaciones en banda eran `ZEND_ASSERT` (que se eliminan al
  compilar para producción), así que dependía de la firma Ed25519 verificada antes de cargar (era la
  postura de `file_cache` de OPcache; endurecido después, como defensa en profundidad tras esa firma,
  con comprobaciones en banda reales de rangos, desplazamientos y destinos de salto — ver la Pasada 36);
  la **atribución cruzada de la vía rápida** del manifiesto (solo un desarrollador *de confianza* podía
  etiquetar mal un fichero; se demostró explotable y se corrigió en la Pasada 32); el **fail-open** de
  la licencia/hora de confianza (anti-rollback, no control de acceso — el perímetro real es cifrado +
  firma); la **mini-VM** `__envelock_vm`, siempre registrada (su validador es la frontera de confianza;
  se recomienda fuzzing continuo); la robustez de la compilación con Wine y la exención en
  `check_release` del `CONTEXTO-PROYECTO.md` ignorado por git (ambos de severidad baja; se recomienda
  un control de símbolos con `dumpbin` de Windows en la CI).

## Pasada 27: dos auditorías externas del ZIP de código fuente, reproducidas y corregidas (9 de noviembre)

Dos informes externos (ENV-01..08 y después una segunda pasada NU-01..07) sobre el ZIP de código
fuente entregado ese día. Cada hallazgo se reprodujo en código antes de corregirlo; se confirmó que
los límites de diseño que planteaban los informes ya estaban documentados, sin reclasificarlos. No se
encontró ninguna ruptura criptográfica (X25519/HKDF/AES-256-GCM y Ed25519 sólidos), en coherencia con
la Pasada 26. Los fallos reales — uno de ellos (ENV-01) que la Pasada 26 había pasado por alto — están
corregidos con un test que falla sin la corrección:

- **NU-01 (alta) — un `clock_tolerance` negativo desactivaba el anti-rollback.** `envelock.clock_tolerance`
  es `PHP_INI_SYSTEM` y se lee como un long con signo; `-1` se convertía en un `uint64` enorme, lo que
  reducía todos los suelos a 0 y desactivaba en silencio la comprobación de retraso del reloj. Ahora se
  acota (`<0` → el valor por defecto 3600, con un máximo de un año) antes de la conversión a sin signo.
  Test nativo `test_o8_negative_tolerance_does_not_disable_rollback`.
- **ENV-01 (alta) — la marca de agua anti-rollback nunca se persistía con un worker de larga vida.**
  El limitador de persistencia comparaba el valor nuevo con la marca de agua EN MEMORIA, no con la del
  disco; un worker que avanzaba en incrementos inferiores a `step` nunca cruzaba el umbral, así que el
  disco conservaba su valor del momento de carga y un reinicio perdía todo el avance. El limitador mide
  ahora a partir de un registro por worker del valor en disco. Arnés nativo en C
  `test_o8_watermark_persists_under_a_long_lived_worker` (reloj simulado mediante `--wrap=time`).
- **ENV-02 (robustez) — `pack` en la GUI truncaba destinatarios.** `zip(recipients, passwords)`
  descartaba destinatarios en silencio si las longitudes no coincidían; ahora se rechaza con un error
  explícito.
- **ENV-03 — un segundo desarrollador podía sobrescribir el mínimo por proyecto.** El encoder guardaba
  los mínimos indexados solo por proyecto, así que un segundo desarrollador que compartiera un id de
  proyecto sustituía el mínimo del primero, aunque el formato binario y el loader vinculan cada uno a
  su desarrollador. Ahora se indexan por `(project, developer)`; el `minimum_serials` de `inspect` pasó
  a ser una lista. Test `test_minimum_keeps_each_developer_independently`.
- **ENV-04 — la limpieza del bytecode borraba un `deploy_root` preexistente.** La limpieza hacía rmdir
  hacia arriba hasta `deploy_root.parent`; ahora solo elimina los directorios que la propia pasada creó.
  Test `test_bytecode_pass_keeps_preexisting_deploy_root`.
- **ENV-05 — serial con granularidad de segundos.** El serial por defecto es ahora `time.time_ns()`,
  así que dos versiones publicadas en el mismo segundo ya no colisionan para el anti-rollback.
- **NU-02 / NU-07 — TOCTOU en los permisos del fichero de contraseña y falta de `O_CLOEXEC`.** La
  comprobación de 0600 se hace ahora sobre el descriptor ABIERTO (`fstat`), no con un `path.stat()`
  previo a la apertura que sigue los symlinks, y `bounded_read` abre con `O_CLOEXEC`. Test
  `test_bounded_read_private_requires_owner_only`.
- **NU-03 — la huella de IP difería entre el encoder y el loader.** El encoder leía una dirección por
  interfaz (`SIOCGIFADDR`) mientras que el loader las lee todas (`getifaddrs`), así que una licencia
  vinculada a IP emitida en un equipo con varias IP se rechazaba en ese mismo equipo. El encoder
  enumera ahora con `getifaddrs` (ctypes), igual que el loader (verificado: mismo formato de hash y
  mismo conjunto).
- **NU-04 — la carpeta de secretos quedaba legible por todos si ya existía.** `secret_write` fuerza
  ahora el directorio padre a 0700 tanto si lo creó como si no. Test
  `test_secret_write_hardens_preexisting_parent`.
- **NU-05 — el escaneo de credenciales en assets se podía eludir por la extensión.** El escaneo de
  contenido se ejecuta ahora sobre el texto de todos los assets, no solo de una lista fija de
  extensiones. Los tests añaden `config.data` / `settings.conf.local`.
- **NU-06 — eliminada una rama muerta en `host_domain()`.**
- **ENV-06 / la lectura SSL / verify frente al manifiesto — documentado, no programado.**
  `trusted_time` no acota la resolución DNS y lee la respuesta una sola vez: ambos son puntos de
  endurecimiento fail-open en los que un hilo de resolución o un bucle de lectura SSL no bloqueante
  añadirían más superficie de fallo al arrancar que la carencia de severidad baja que cierran (la
  fiabilidad es la prioridad n.º 1), así que se documentan (un comentario claro en el código más
  `MANUAL.md`) en lugar de cambiarse. `verify` solo comprueba el manifiesto JSON, no el binario de
  ejecución — una aclaración de la documentación, no un fallo.

Se recompilaron los 5 loaders de Linux desde las fuentes corregidas (0 símbolos `envelock_*`
exportados); se volvieron a verificar `prebuilt/SHA256SUMS` y `test_prebuilt`. Baterías: nativa
**968/0/10**, Python **481/5**.

## Pasada 28: opciones de ofuscación/endurecimiento frente a CMS reales; corrección de los patterns FSE de WordPress (9 de noviembre)

Se midió qué opciones opcionales de empaquetado mantienen el renderizado de un CMS real idéntico byte a
byte al de la versión en claro, empaquetando la aplicación entera, sirviéndola con el loader de
producción y comparando la página de inicio. Matriz completa para **Drupal 11** y **WordPress** en
`docs/DEPLOYING-APPS.md`. Resultado: el conjunto seguro (`--strip-comments`, `--compact`,
`--encode-strings`, `--obfuscate`, `--obfuscate-flow`, `--obfuscate-methods`, `--include-protection`,
`--no-ffi`, `--no-prepend`, más cifrado + bytecode + manifiesto) se renderiza idéntico en ambos;
`--obfuscate-properties` rompe Drupal (renombrado de propiedades de objetos serializados) y no es seguro
en todo el sitio en WordPress; `--sealed` rompe ambos (PHP en claro / `eval()` en tiempo de ejecución);
`--vault-strings` no es práctico en un árbol de 13.6 mil ficheros y rompió el renderizado de WordPress.
Corrección a un razonamiento anterior: **`--include-protection` es compatible** — solo impide que un
fichero en claro incluya uno protegido, no que el código protegido incluya el PHP en claro que generan
estos CMS.

Nuevo hallazgo y corrección — **temas de bloques (FSE) de WordPress**: un tema FSE cifrado renderizaba
sus plantillas vacías (HTTP 200, sin error; Twenty Twenty-Four bajaba de 215 bloques a 10). Causa raíz:
WordPress registra los *patterns* de bloques del tema leyendo la cabecera de cada `patterns/*.php`
(`Title:`/`Slug:`) con `get_file_data()` — a partir del TEXTO del fichero —, así que el cifrado oculta
la cabecera y los patterns nunca se registran. Es la misma clase de problema que las anotaciones de
Doctrine, no un fallo de la criptografía ni del loader. Mantener en claro
`wp-content/themes/*/patterns/*` devolvió el renderizado a 215 bloques, idéntico byte a byte.
`preflight` incorporó un detector `wp-file-header` que los señala (y también las cabeceras de plugins,
temas y plantillas de página) antes de empaquetar; test `test_preflight_flags_wordpress_file_headers`.
Receta documentada en `docs/DEPLOYING-APPS.md`.

## Pasada 29: matriz de opciones medida en cuatro CMS; hallazgo de docblocks en PrestaShop + corrección de preflight (9 de noviembre)

Se completó la matriz de opciones **midiendo empíricamente Joomla 5.2.2 y PrestaShop 9** (aplicación
entera empaquetada, servida con el loader de producción, página de inicio comparada byte a byte con la
referencia en claro tras normalizar los tokens por petición — tokens CSRF, cache-busters de assets,
ids aleatorios de widgets). Esto sustituye la *predicción* de la Pasada 28 de que PrestaShop se
comportaría como Drupal, que **falló en dos opciones**.

Resultados (idénticos byte a byte salvo que se indique):
- **Joomla 5.2.2** — el más compatible: todo el conjunto de endurecimiento se combina de forma idéntica
  byte a byte, **incluidos `--strip-comments`, `--compact` y `--sealed`** (con `envelock.sealed_cleartext`
  para el fichero de configuración, `cache`, `tmp`, `administrator`). Solo lo rompe
  `--obfuscate-properties` (HTTP 500, `Class "voku\helper\Bootup" not found` — el renombrado de
  propiedades privadas del `ClassLoader` de Composer). La única autoinspección de Joomla
  (`getDocComment`/`reads-own-source`) está en `symfony/error-handler`, activo solo en modo debug, así
  que la ruta de producción del front no se ve afectada.
- **PrestaShop 9** — conjunto seguro ✅, pero **`--strip-comments` y `--compact` lo rompen** (HTTP
  200, la sección de productos destacados desaparece en silencio). Causa raíz aislada por bisección: los
  presentadores del front-office de PrestaShop extienden `src/Adapter/Presenter/AbstractLazyArray.php`,
  que lee los **docblocks de sus propios métodos en tiempo de ejecución** mediante `getDocComment()`
  para encontrar la anotación `@arrayAccess`. Eliminar comentarios/compactar quita los docblocks, la
  anotación desaparece y los presentadores no exponen ningún dato. Es la misma clase de autoinspección
  que la cabecera de fichero de WordPress y el mapa de clases tokenizado — **no es un fallo de
  Envelock** (el compactador valida su salida con `token_get_all`; produce PHP válido, la pérdida es
  semántica). `--obfuscate-properties` ❌ 500 (`Class "PrestaShop\PrestaShop\Core\Version" not found`,
  autoloader de Composer) y `--sealed` ❌ 500 (el autoloader de PrestaShop hace `eval()` de stubs de
  clases; la lista de permitidos vuelve a permitir *ficheros* en claro, pero deliberadamente nunca
  `eval()`).

**Corrección en Envelock (carencia encontrada, con un test que fallaba):** `preflight` no detectaba la
lectura de docblocks en tiempo de ejecución, así que un `pack --strip-comments` sobre PrestaShop
producía un despliegue roto en silencio y sin ningún aviso. Se añadió:
- La categoría COMPAT **`reads-own-docblock`**, que detecta `getDocComment(` — señala cualquier código
  que lea sus propios docblocks (anotaciones personalizadas como `@arrayAccess`). Test
  `test_preflight_flags_reads_own_docblock`.
- Un **AVISO activo en el momento de `pack`**: cuando se usa `--strip-comments` o `--compact` y el
  árbol contiene un patrón sensible a los comentarios (`reads-own-docblock`, `doctrine-annotation`,
  `wp-file-header`), `pack` imprime un aviso que indica el número de ficheros y remite a `preflight`.
  Limitado a esas dos opciones, así que la ruta habitual de empaquetado no cambia (sin regresión de
  rendimiento).

**Conjunto seguro universal (los cuatro CMS, idéntico byte a byte):** cifrado + bytecode + manifiesto
firmado + `--encode-strings` + `--obfuscate` + `--obfuscate-flow` + `--obfuscate-methods` +
`--include-protection` + `--no-ffi` + `--no-prepend`. Drupal/WordPress/Joomla toleran además
`--strip-comments`/`--compact`; PrestaShop no. Tabla completa en `docs/DEPLOYING-APPS.md`.

## Pasada 30: autoauditoría ("intenta romperlo"); corregida la elusión por límite de prefijo de sealed_cleartext (9 de noviembre)

Una nueva pasada adversarial sobre el loader y el encoder, centrada en el código añadido en las
últimas rondas (la superficie más nueva es la que tiene más probabilidades de contener un fallo nuevo),
además del orden criptográfico y los parsers.

**Fallo encontrado y corregido — elusión por límite de prefijo de sealed_cleartext (fail-open, introducido por el propio proyecto).**
`envelock_sealed_cleartext_allowed` (la lista de permitidos `envelock.sealed_cleartext` que deja a un
CMS sellado ejecutar su caché en claro) comparaba cada entrada permitida como un **simple prefijo de
cadena, sin comprobar el límite de ruta**. Así que poner en la lista `/app/sites/default` también
permitía cualquier hermano cuya ruta simplemente *empezara* por esa cadena — `/app/sites/default-evil/x.php`,
o un fichero `/app/sites/defaultX.php`. Con `--sealed`, cuyo único propósito es rechazar `.php` en
claro inyectados dentro del árbol, esto permitía a un atacante capaz de escribir uno de esos hermanos
ejecutar PHP plano dentro del árbol sellado — un debilitamiento real de la garantía del sellado. La
dirección importa: el `envelock_under_sealed_root` existente usa la misma comparación por prefijo, pero
ahí coincidir de más es **fail-safe** (rechaza más) y sus claves de raíz se guardan con una `/` final
(límite por construcción); las entradas de la lista de permitidos vienen directamente de la cadena INI
del operador (a menudo sin separador final), así que coincidir de más ahí es **fail-open**. Reproducido (`test_php_sealed_cleartext_allowlist_respects_path_boundary`:
un hermano `subleak.php` se ejecutó — `ALEAKC` — con la lista de permitidos puesta a `.../sub`).
Corregido exigiendo que la coincidencia termine en un límite de ruta: el nombre completo es igual al
prefijo, o el prefijo termina en un separador, o el siguiente carácter de la ruta es un separador (`/`,
o `\` en Windows). El hermano se rechaza ahora; el legítimo `<prefix>/file.php` sigue ejecutándose. El
código C del loader cambió, así que se recompilaron los cinco loaders de Linux.

**Verificado como sólido (sin cambios necesarios):**
- **Orden criptográfico.** `envelock_compile_file` analiza la cabecera y comprueba sus límites, después
  verifica la firma Ed25519 contra los firmantes de confianza, y solo *entonces* descifra
  (`envelock_open`, AES-256-GCM, que autentica) y — en el caso de una imagen de bytecode — deserializa.
  Así que nada no confiable llega al deserializador de bytecode (que, como defensa en profundidad tras
  esa firma previa, valida ahora activamente la imagen de forma fail-closed — ver la Pasada 36) ni al
  compilador de código fuente. La firma-antes-del-uso se cumple en ambas rutas.
- **Parsers de la bóveda** (`envelock_parse_vault`, `_enc`): cada campo de longitud se comprueba contra
  el texto en claro autenticado, sin desbordamiento de enteros (table_bytes ≤ total−4, count ≤
  (table−4)/4, len de cada entrada ≤ lo restante); las tablas malformadas pero firmadas se rechazan
  limpiamente.
- **Otras comparaciones de prefijos de ruta:** la comparación por sufijo de la protección de includes
  comprueba el límite `/` (línea ~632); las claves de raíz sellada llevan su límite `/`. No se encontró
  ninguna otra comparación por prefijo fail-open.

**Fuzzing / diferencial (esta pasada):**
- Criptografía/parser del contenedor bajo **libFuzzer + ASan + UBSan + detección de fugas**
  (`scripts/audit-native.sh`, `ENVELOCK_FUZZ_RUNS=2000000`): ninguna caída, ninguna fuga, ningún UB.
- Fuzzer diferencial del ofuscador (`scripts/fuzz_obfuscator.py`, 1426 programas, combinaciones
  aleatorias de opciones): **0 divergencias** entre la salida original y la transformada.

**Documentación:** se añadió una guía de decisión — "Choosing options: trade-offs and when to use
each" — a `docs/DEPLOYING-APPS.md` (por opción: ventaja / coste / cuándo usarla / cuándo evitarla, más
los perfiles máximo/equilibrado/mínimo), basada en las mediciones de los cuatro CMS; con referencia
cruzada desde `docs/MANUAL.md`.

## Pasada 31: autoauditoría más dura (estrés, los cinco motores); binarios de Windows recompilados; recomendador de opciones (9 de noviembre)

Una segunda pasada "intenta romperlo", más dura — estrés, todos los motores, entradas adversariales —,
más el trabajo que la Pasada 30 aplazó: recompilar los binarios de Windows y un nuevo **recomendador
de opciones**.

**Tests de estrés y adversariales (no se encontró ningún fallo nuevo).**
- **Fuzzing extremo:** la criptografía/parser del contenedor bajo libFuzzer+ASan+UBSan+detección de
  fugas con **5 000 000 de ejecuciones** (entradas de 256 KiB como máximo): 0 caídas, 0 fugas, 0 UB;
  análisis estático de clang limpio.
- **Los cinco motores de PHP:** el subconjunto de seguridad del loader (evidencia de manipulación,
  truncamiento, inversión de bytes, sellado, manifiesto, vinculación a la ruta, protección de includes,
  instalación equivocada, firmante no confiable) pasa en **8.2, 8.4, 8.4-ZTS y 8.5** (35/35 en cada
  uno), además de en 8.3. (Ejecutar la batería completa en un PHP sin tokenizer solo hace "fallar" los
  tests de transformación/encoder, que necesitan un tokenizer para *empaquetar* — el loader en sí es C
  independiente del motor y pasa en todas partes.)
- **Nuevos tests de regresión** (a nivel del loader completo, complementando el núcleo sometido a
  fuzzing): un barrido de truncamientos (cada límite de análisis; nunca hay fugas, nunca hay caídas), un
  barrido de inversión de bytes del payload (se detecta cada cambio de un solo byte en la
  cabecera/tabla/texto cifrado/tag/firma autenticados — evidencia de manipulación de extremo a
  extremo), el límite de sealed_cleartext con listas de permitidos con separador final y con varias
  entradas, y una prueba de estrés de reutilización de workers (50 peticiones a un paquete sellado y con
  bóveda, y 40 a un paquete sellado en la compilación **ZTS**) que machaca el ciclo de vida por petición
  (`sealed_active`, `litvault`, `roots`). Todos pasan.
- **Revisado de nuevo como sólido, sin cambios:** `envelock_policy` (vinculación a la ruta, mezcla de
  raíces de release/proyecto/desarrollador, orden manifiesto-antes-de-registrar,
  no-prepend/no-ffi/include-protection), `envelock_at_packaged_path` (raíz ≤ longitud, límite `/`) y
  las rutas de identidad/manifiesto.

Balance: el único fallo real que sacó a la luz esta ronda de auditoría fue la elusión por límite de
prefijo de sealed_cleartext, encontrada y corregida en la Pasada 30. Esta pasada más dura no encontró
ninguno.

**Binarios de Windows recompilados (la Pasada 30 los había aplazado).** Las **8 DLL**
(8.2/8.3/8.4/8.5 × NTS/TS) se recompilaron desde las fuentes actuales con la corrección del límite de
sealed_cleartext, mediante `build-windows-wine.sh` (MSVC bajo Wine): cada una es un PE32+/x64 válido
que solo exporta `get_module` (0 símbolos `envelock_*`) y lleva la corrección. La validación en
ejecución de las DLL con Wine sigue sin ser posible aquí (este Wine no tiene el runtime VC de
VS2017/2022, así que ni siquiera arranca un PHP de Windows normal — un límite del entorno, no un
defecto); la matriz de ejecución en Windows la validan la CI / un Windows real. También se recompilaron
los dos **ejecutables del asistente** (ahora llevan el nuevo recomendador); el `.exe` de Windows
**funciona con Wine** y su `--selftest` pasa (6 pestañas). `prebuilt/SHA256SUMS` regenerado;
`tests/test_prebuilt.py` 4/4.

**Nueva función — `envelock recommend` (y una pestaña Recomendar en el asistente).** Analiza un árbol y
recomienda la protección más fuerte que es segura para él, basándose en la matriz de los cuatro CMS y
en los detectores de preflight: activa el endurecimiento cuya compatibilidad se ha medido y desactiva
solo lo que rompería el proyecto (quita `--strip-comments`/`--compact` cuando se leen docblocks en
tiempo de ejecución, `--sealed` cuando el árbol hace `eval()`, y nunca activa automáticamente
`--obfuscate-properties` ni `--vault-strings` en todo el árbol), enumera los ficheros que deben
mantenerse en claro e imprime un comando `pack` listo para completar. Tests:
`test_recommend_options_is_conservative_and_matches_the_cms_matrix` y los dos tests de acciones del
asistente.

**Baterías:** nativa **975 / 0 / 10**, Python **486 / 5**.

## Pasada 32: validación nativa en Windows y una auditoría adversarial en cinco partes (10 de noviembre)

**Windows nativo.** La primera ejecución en un Windows real (Windows 11 x64; PHP oficial para Windows
8.2.35, 8.3.36, 8.4.27, 8.5.12, NTS y TS; Visual Studio Build Tools 2022 con MSVC 14.29 y 14.44;
`BuildPhpExtension` 1.9.0). `scripts/build-windows.ps1` nunca se había ejecutado de forma nativa y
necesitó correcciones antes de compilar nada (`config.w32`: un `;` en el texto de ayuda de una opción
truncaba el `configure.js` generado por phpize; las compilaciones thread-safe chocaban con el `#error`
de la capa de bytecode, que es solo NTS). Después se ejercitó por primera vez la protección contra
caídas SEH: con la protección, un barrido por cada palabra de 4 bytes de una imagen de bytecode
capturó todos los fallos inyectados y el proceso siguió funcionando, y una compilación sin la
protección moría con `0xC0000005` con las mismas imágenes. **Pero esa primera conclusión — "la
protección SEH funciona" — era incompleta:** un error fatal *posterior* en el mismo proceso lo hacía
caer (`0xC0000409`, a veces "zend_mm_heap corrupted"), porque la protección dejaba `EG(bailout)`
apuntando a un búfer de salto muerto (BC-1, más abajo). Está corregido; los barridos finales provocan
un error fatal de PHP tras cada rechazo y exigen que el proceso termine limpiamente.

**Método.** Cinco revisiones hostiles independientes, cada una con el encargo de romper su área y de
confirmarlo experimentalmente cuando fuera posible: el núcleo del loader (CORE), la política de
licencia/reloj/hora de confianza y la VM (POL), la capa de bytecode (BC), el encoder (ENC) y las
herramientas (T). Después, un implementador distinto corrigió cada hallazgo, con un test de regresión
que falla con el código antiguo cuando había un binario o fichero antiguo con el que demostrarlo (las
regresiones en C se ejecutaron contra la DLL anterior a la corrección y fallan con ella). Las fuentes
corregidas se recompilaron en las 8 DLL de producción y 4 DLL de test (`--enable-envelock-bcrun-unsafe`,
nunca distribuidas) y se volvieron a probar de forma nativa.

| ID | Severidad | Hallazgo | Estado |
|---|---|---|---|
| CORE-1 | Alta (confirmado) | Vía rápida del manifiesto: el manifiesto de un desarrollador de confianza podía incluir un fichero de otro desarrollador, o uno firmado con una clave no confiable, y hacer que se ejecutara como suyo (elusión de la protección de includes) | Corregido: vía rápida solo con un desarrollador de confianza; siembra tras la validación completa, sin sobrescribir nunca |
| CORE-2 | Baja | La clave de contenido del paquete no se limpiaba antes del error fatal ante un fallo de descifrado/bóveda | Corregido |
| POL-1 | Alta (diseño) | La aplicación de la licencia depende de `php.ini`, que controla el licenciatario | Documentado (MANUAL §14.1): no es DRM |
| POL-2 | Media-alta | La hora de confianza se descartaba justo en el rollback que existe para detectar; TLS validado contra el reloj sospechoso | Corregido (suelo en memoria, `X509_V_FLAG_NO_CHECK_TIME`); código de Linux |
| POL-3 | Media (confirmado) | La VM se tragaba `max_execution_time` | Corregido |
| POL-4 | Media (confirmado) | `__envelock_vm_v2` invocable dinámicamente (`$f()`, `call_user_func`) | Corregido: llamadas dinámicas rechazadas |
| POL-5 | Media (confirmado) | El código compilado sigue ejecutándose tras caducar la licencia en workers de larga vida | Documentado |
| POL-6 | Baja-media | La vinculación a la máquina se describía como "fuerte" | Documentada como media |
| POL-7 | Baja | Con FPM, el proceso maestro root podía crear con 0600 el fichero del reloj, que los workers no pueden escribir | Corregido: no se crea en MINIT |
| POL-8 | Baja | La vinculación al dominio se podía satisfacer mediante `SERVER_NAME` (entorno de la CLI; Apache `UseCanonicalName Off`) | Corregido para CLI/phpdbg/embed; Apache documentado |
| POL-9 | Baja (confirmado) | La VM dejaba pasar referencias de PHP | Corregido |
| POL-10 | Baja | Un reloj en el instante ≤ 0 superaba todas las comprobaciones de hora | Corregido |
| POL-11 | Baja | El loader limitaba las MAC/IP a 64 en orden de enumeración; el encoder usaba todas | Corregido: todas, ordenadas, ≤ 256, en ambos lados |
| POL-12 | Baja | Fichero del reloj: enlaces, FIFO, sin bloqueo ZTS | Corregido |
| POL-13 | Baja | Documentación que contradecía el código (función eliminada, "no implementado", "nunca usa la red") | Corregido |
| BC-1 | Crítica (confirmado, Windows) | Tras un fallo capturado, el siguiente error fatal hacía caer el worker | Corregido |
| BC-2 | Alta (POSIX) | Un error fatal durante la instalación dejaba armada la protección de señales | Corregido (ruta POSIX aún sin compilar, ver más abajo) |
| BC-3 | Alta (confirmado) | La capa de 8.3 no tenía ninguna de las comprobaciones del número de elementos | Corregido; lo impone `check_bc_layers.py` |
| BC-4 | Alta | Los bucles restantes guiados por recuentos no estaban acotados | Corregido |
| BC-5 | Alta | El límite de reubicación se guardaba dentro de la imagen que protege | Corregido |
| BC-6 | Alta | Ranura de la caché de early binding escrita en un desplazamiento sin comprobar | Corregido |
| BC-7 | Alta | Un fallo a mitad de la instalación dejaba tablas globales apuntando al búfer liberado | Corregido (entradas eliminadas, búfer conservado); los observers ya notificados no se pueden revertir |
| BC-8 | Alta (8.2/8.3) | Desplazamiento de la caché de nombres de clase tomado de la imagen | Corregido |
| BC-9 | Media-alta | Nunca se comprobaban las invariantes de las tablas hash | Corregido (comprobadas, hashes y cadenas reconstruidos) |
| BC-10 | Media (confirmado) | Una imagen válida provocaba una caída cuando al servidor le faltaba una extensión que tenía el empaquetador | Corregido |
| BC-11 | Media | El generador eliminaría el endurecimiento hecho a mano | Corregido (comprobador + rechazo) |
| BC-12 | Media | Índice de handler de opcodes sin acotar | Corregido |
| BC-13 | Media (Windows) | El filtro SEH capturaba todas las excepciones | Corregido (solo fallos de memoria/instrucción/aritméticos y desbordamiento de pila) |
| BC-14 | Media (8.5) | Las rutas de expresiones constantes podían alcanzar un marcador de código inalcanzable | Corregido |
| BC-15 | Media-baja | Solo se comprobaba el desplazamiento inicial de cada estructura | Corregido; en los punteros que solo se reubican se sigue comprobando únicamente el inicio |
| BC-16 | Media-baja (confirmado) | `zend_system_id` difiere entre CLI y CGI/FPM, así que las imágenes empaquetadas desde la CLI fallaban con FPM | Corregido: identidad de bytecode propia de Envelock (las imágenes antiguas se rechazan) |
| BC-17 | Baja-media | La arena de emisión no fallaba en cerrado | Corregido |
| BC-18 | Baja | Tamaño de la imagen truncado a 32 bits | Corregido (se rechaza > 4 GiB) |
| ENC-1 … ENC-26 | 1 alta, 1 alta-media, 1 media-alta, 5 medias, el resto bajas | ACL de los secretos en Windows y `server-install`, carrera de symlinks en POSIX, PHP plantado en la carpeta actual, `--vault-strings` con ofuscación de miembros, puntos ciegos de `verify`, comparación de patrones en Windows, clave de recuperación en el mismo fichero, claves de orden pequeño, ficheros de credenciales, ficheros temporales, límite de la línea de comandos, opciones ignoradas en silencio, canonicalización de la licencia | Todos corregidos (el CHANGELOG enumera cada uno) |
| T-1 … T-21 | 2 altas, 1 media-alta, 4 medias, el resto bajas | Comprobación de release sobre árboles preparados (staged), resolución de nombres y manejo de floats del virtualizador, búsqueda de PHP y gestión de hilos del asistente, ruta de búsqueda del lanzador, paridad y controles de compilación | Todos corregidos salvo T-10 (frame extra de la VM en los backtraces), documentado |

**El recomendador de opciones, ejecutado de extremo a extremo.** Su comando sugerido se empaquetó
exactamente tal como se imprimió (a través de la CLI) y se desplegó en las aplicaciones reales de
Laravel y Symfony, comparando cada ruta web y un comando de consola con la aplicación sin proteger.
Tres defectos, todos corregidos con tests que fallan con el recomendador antiguo:
(1) `--no-ffi` con el valor integrado por defecto de PHP, `enable_dl = On`, rechazaba todas las
peticiones (0/10 rutas de Laravel) sin que nada lo indicara — el requisito forma parte ahora de la
recomendación, y la opción se desactiva en los proyectos que usan FFI/`dl()`; (2) `--include-protection`
rechazaba `php artisan` porque `pack` deja en claro los scripts de consola sin extensión — ahora se
desactiva cuando existe alguno; (3) `vendor/` se analizaba y se habría cifrado, y los falsos positivos
de terceros desactivaban `--bytecode`/`--strip-comments` — ahora se recomiendan `--exclude 'vendor/*'`,
las cachés de ejecución y las plantillas Blade, y solo se analiza el código propio. Tras la corrección:
Laravel 10/10 web + `artisan route:list` (los números de línea de los closures difieren por
`--compact`, como está documentado), Symfony 7/7 + `bin/console debug:router`, idénticos, tanto el
código propio como la aplicación entera.

**También encontrado y corregido durante la ejecución nativa.** ENV-14 (rutas no ASCII en Windows)
solo estaba corregido a medias: su test de regresión se omitía en todos los PHP de Windows porque Wine
no podía ejecutarlo, y en un Windows real fallaba una ruta de identidad no ASCII indicada con `php -d`
(que llega en la página de códigos ANSI), mientras que el fichero de estado del reloj fallaba con una
ruta de `php.ini` en UTF-8 (`open()` ANSI). Todas las rutas configuradas comparten ahora una única
conversión UTF-8-o-ANSI y la API de ficheros wide; ambos tests se ejecutan de forma nativa. Rutas de la
máquina de compilación en las DLL (`__FILE__` a través de `zend_bailout()` y de las macros de memoria
de OpenSSL, y la ruta absoluta del PDB) — ahora se evitan en las fuentes y `build-windows.ps1` las
rechaza; al ejecutable del asistente para Windows le faltaban imports ocultos y se detenía al arrancar;
`--e2e` sin carpeta se quedaba parado en un diálogo de error; la batería nativa no detectaba los
códigos de salida de caída de Windows (que Python presenta como números positivos grandes), se
bloqueaba con la tubería de `php -S` llena y fijaba las ACL por los nombres de grupo en inglés.

**Todavía abierto tras esta pasada.**
- El código exclusivo de POSIX que se cambió aquí — hora de confianza, la protección de señales del
  bytecode y su desarmado de BC-2, las comprobaciones del fichero del reloj — tiene que compilarse y
  ejecutarse en Linux. *Hecho en la Pasada 33* (2026-11-12): compilado en los loaders portables de
  Linux y ejecutado allí (TEST-STATUS.md); las partes que WSL1 no puede ejercitar (ptrace,
  memfd_secret, el temporizador de ejecución de PHP) quedan para un kernel Linux normal y la CI.
- Ejecutar una imagen corrupta pero firmada válidamente sigue fuera de alcance (un firmante de
  confianza puede distribuir código malicioso directamente); las notificaciones a observers de BC-7 y
  los punteros solo reubicados de BC-15 son residuos.
- POL-1 y POL-5 son límites de diseño de un loader cuya política configura el administrador del
  servidor.

## Pasada 33: dependencias del servidor y compatibilidad con hostings (11 de noviembre)

Qué necesita el loader de un servidor y qué permite cada tipo de hosting, leído de los binarios
distribuidos (`dumpbin /dependents`, `readelf -d -V`) y de las fuentes del loader, y medido con las DLL
de Windows distribuidas en PHP 8.2–8.5; los datos de los productos de hosting se contrastaron con su
propia documentación. El resultado es `docs/HOSTING.md`, más una comprobación previa para un servidor
de destino (`scripts/envelock-preflight.php`).

| ID | Hallazgo | Estado |
|---|---|---|
| HOST-1 | **Se rechazaba OPcache desactivado después del arranque.** Con OPcache activado en `php.ini` (el valor por defecto casi en todas partes) y desactivado por directorio, vhost o pool de FPM — el único cambio de OPcache que normalmente puede hacer un cliente de hosting —, el hook de compilación de OPcache sigue instalado por encima del de Envelock, y la comprobación de integridad solo aceptaba un hook por encima cuando estaba fijado `allow_opcache` **y** la caché de OPcache estaba activada en ese momento. Resultado: "another extension installed a compile hook above Envelock's", también con `allow_opcache=1` y una blacklist; `docs/DEPLOYING-APPS.md` §3 recomendaba precisamente esa desactivación por vhost. | **Corregido** (2026-11-11). El loader reconoce un hook situado por encima como propio de PHP cuando su código está en la misma imagen que la función de arranque de OPcache (o de Phar, HOST-6) (`envelock_compile_hook_is_php_own`: `GetModuleHandleExW` en Windows, `dl_iterate_phdr` en Linux, `dladdr` en macOS), no por ningún ajuste. Para que la excepción no oculte nada, un callback posterior al arranque (`envelock_post_startup`, al que OPcache llama antes de instalar su propio hook — comprobado en las fuentes de 8.2 y 8.5) registra si ya había un hook ajeno por encima de Envelock una vez arrancadas todas las extensiones; si lo había, se rechaza definitivamente. Tests `test_opcache_switched_off_after_startup_runs_and_preflight_agrees` (con y sin el opt-in) y `test_opcache_switch_off_does_not_excuse_a_foreign_hook`; el caso del pool de FPM está en `scripts/fpm_smoke.py`. |
| HOST-2 | **Los loaders precompilados de Linux necesitaban glibc 2.38**, no 2.33 como decía `prebuilt/README.md` (`__isoc23_sscanf`/`__isoc23_strtoll`, por compilar en Ubuntu 24.04). Eso descarta Ubuntu 22.04, Debian 12 y toda la familia RHEL 8/9 (AlmaLinux, Rocky, CloudLinux), es decir, la mayoría de los sistemas de hosting. El asistente de Linux tiene el mismo mínimo (sus bibliotecas incluidas de Python, Tcl/Tk y X11). | **Corregido** (2026-11-12). Los loaders de Linux son ahora compilaciones portables: AlmaLinux 8 (glibc 2.28) con OpenSSL 3.5.9 enlazado dentro y oculto (`build-unix.sh`: `ENVELOCK_OPENSSL_STATIC`, `ENVELOCK_MAX_GLIBC`, ambos impuestos como controles de compilación). Cada uno solo necesita `libc`/`libdl`/`libpthread`, GLIBC_2.25 como máximo, sin OpenSSL del sistema. La hora de confianza carga además el bundle de CA del sistema, ya que el OpenSSL enlazado dentro no tiene una carpeta de certificados propia. Resultados en TEST-STATUS.md. El asistente de Linux se recompila sobre la misma base. |
| HOST-3 | Los 11 tests de OPcache de `tests/test_native.py` se omitían en todos los PHP de Windows 8.2–8.4: con `php -n`, una compilación oficial de Windows busca los módulos en `C:\php\ext`, así que el helper nunca encontraba `php_opcache.dll` (8.5 trae OPcache integrado). Se contaban entre las omisiones "necesita lo que le falta a Windows". | **Corregido** (el helper usa la carpeta `ext` junto a `php.exe`). Estos tests y los dos nuevos tests de comprobación previa pasan ahora en las ocho DLL (14/14 en cada una). |
| HOST-4 | Coexistencia con los loaders de otros encoders: cualquier hook de compilación que acabe por encima del de Envelock hace que este rechace los ficheros protegidos, por diseño; ionCube Loader es una `zend_extension` (arranca después de todas las extensiones normales, así que su hook queda por encima). | Documentado (HOSTING.md §3.4); no se ha ejecutado con los binarios de ionCube ni de SourceGuardian. |
| HOST-5 | Los ficheros de identidad y de licencia se abren con `O_NOFOLLOW`, así que un volumen de secretos de Kubernetes (cada clave es un symlink a `..data/`) se rechaza. | Por diseño; documentado con la alternativa (`subPath`, o un init container). |
| HOST-6 | **El hook de compilación de Phar, en Debian y Ubuntu, hacía que el loader rechazara todos los ficheros protegidos.** Allí Phar es un módulo aparte que se carga desde `conf.d/20-phar.ini`, es decir, después de una línea `extension=` en el `php.ini` principal — la instalación que describe el manual —, así que su hook quedaba por encima del de Envelock. Medido en Ubuntu 24.04 con su propio PHP 8.3.6 y el loader anterior: todos los ficheros protegidos rechazados, con OPcache desactivado. | **Corregido** con HOST-1 (el hook de Phar es propio de PHP y se reconoce de la misma manera). |
| PIE | Soporte para instalar el loader con PIE (`composer.json` como `envelock/loader`, `scripts/package-pie-assets.py` nombrando los assets de la Release exactamente como espera el código de PIE, y el endurecimiento trasladado a `config.m4`, ya que la compilación desde fuentes de PIE es un `phpize` simple). | Añadido; se comprobó una compilación desde fuentes con PIE 1.5.5 en AlmaLinux 8 (endurecida, carga, sin superficie de bytecode). Las descargas desde una Release solo se pueden comprobar cuando se publique una. |

Medido y documentado como cosas que **no** afectan al loader: `disable_functions` (incluidos `dl`,
`exec`, `proc_open`), `open_basedir` más allá de la regla habitual de que los ficheros protegidos estén
dentro, `auto_prepend_file` para paquetes sin `--no-prepend`.

## Pasada 34: auditoría de código externa y prueba beta (12 de noviembre)

Una revisión independiente — la extensión en C completa, el encoder, el asistente y los scripts — más
una prueba beta en Debian 13 con PHP 8.4.27: FPM, CGI y el servidor integrado, OPcache real, una
compilación con emisor para `--bytecode`, ASan/UBSan/libFuzzer y `clang --analyze`. La batería del
propio proyecto pasó allí (1674 superados, 28 omitidos). Confirmó el núcleo criptográfico y todas las
rutas fail-closed que atacó: manipulación de 1 bit, truncamiento, mezcla de versiones, el manifiesto,
el anti-rollback, las licencias y la detección de secretos en assets. Informó de diez hallazgos en los
límites. Cada uno se contrastó aquí con el código antes de cambiar nada. Cuando un hallazgo era
reproducible por nuestra parte, el test de regresión se ejecutó primero contra el código sin cambiar
y falló.

| ID | Hallazgo (tal como se comunicó) | Comprobado aquí | Estado |
|---|---|---|---|
| H-01 (alta) | `envelock.secret_memory=1` + FPM/Apache: un proceso que termina pone a cero las claves de todos | **Confirmado en el código.** `memfd_secret` solo mapea `MAP_SHARED` (`envelock_secret.c`), y `envelock_secret_shutdown()` lo borraba incondicionalmente desde MSHUTDOWN. Un arnés con fork lo reproduce con las fuentes antiguas ("an exiting child wiped the keys of its parent"). | **Corregido.** Solo se borra la alternativa privada; la región compartida se desmapea y se cierra, y el kernel limpia las páginas de secretmem al liberarlas. `test_secret_memory_survives_a_worker_exiting` cubre ambas rutas. La corrección que sugería el informe (`MAP_PRIVATE`) no funcionaría: `memfd_secret` rechaza los mapeos privados. |
| H-02 (alta) | `--sealed` no detiene un PHP plano plantado en un proceso nuevo ni uno servido desde la SHM de OPcache | **Confirmado.** El texto detallado del manual ya decía "una vez que se ha cargado en una petición un fichero protegido del paquete", pero la tabla de opciones prometía "rechazar cualquier PHP plano bajo la carpeta del paquete". El caso de la SHM no estaba documentado. | **Documentado** (tabla y §14 del MANUAL, SEGURIDAD, HOSTING §3.3), y `pack --sealed` imprime los límites y la solución: poner en la blacklist toda la carpeta del paquete. Calificado aquí como **media**: requiere acceso de escritura al árbol, que el modelo de amenazas ya trata como el límite, y `--sealed` es defensa en profundidad. Sin corrección en el código: el loader no puede ver un acierto en la SHM (OPcache lo sirve sin llamar al hook de compilación). |
| H-03 (media) | `--include-protection` con `vendor/` excluido inutiliza la ruta de errores | **Confirmado, y causado por el propio proyecto.** `recommend_options` añadía `vendor/*` a las exclusiones *y* activaba la opción. El loader ya acepta cualquier frame protegido en cualquier punto de la pila; el caso que falla no tiene ninguno, porque es el propio PHP quien llama a un handler registrado desde `vendor/`. | **Corregido en el recomendador** (opción desactivada, con el motivo, siempre que excluye `vendor/`; test añadido) y documentado (MANUAL `--include-protection`). |
| H-04 (media) | El manifiesto de ejecución demuestra la presencia, no el contenido | Confirmado; coherente con la postura documentada (acceso de escritura = fin de la partida). | **Documentado** (MANUAL `--enforce-manifest`, SEGURIDAD): `verify` después de cada despliegue, un árbol no escribible y `--sealed` con sus límites. |
| H-05 (baja) | La ruta de la bóveda en claro devuelve una cadena compartida que se borra en RSHUTDOWN; `(uint32_t)idx` da la vuelta | **Confirmado en el código** (`RETURN_STR_COPY`; el desbordamiento es real, pero solo devuelve otro literal del mismo fichero). | **Corregido.** Copia independiente; un índice por encima de `UINT32_MAX` queda fuera de rango. Test para el índice (el encoder no puede producir la ruta de la bóveda en claro). |
| H-06 (baja) | Hora de confianza: un `connect()==0` inmediato deja el socket en modo no bloqueante y la obtención falla en silencio; análisis laxo de `Date` | **Confirmado en el código.** La rama de éxito inmediato se saltaba el bloque de "volver a bloqueante". Un arnés de fechas muestra que el parser antiguo aceptaba 10 entradas malformadas (signos, 31 de febrero, una zona ausente o incorrecta, texto sobrante al final). En Linux, loopback devuelve `EINPROGRESS`, así que allí el fallo de connect está latente. | **Corregido.** Las dos rutas de connect vuelven a modo bloqueante con `SO_*TIMEO`. Análisis estricto de 29 caracteres según RFC 9110 (`test_o8_http_date_is_parsed_strictly`). Una obtención fallida se registra en el log, nunca se muestra en una página. |
| H-07 (baja) | Windows: la identidad se abre con `_wfopen` (sigue los reparse points); `VirtualUnlock` desbloquea páginas enteras | **Confirmado a medias.** `envelock_unprotect_bytes` seguía llamando a `VirtualUnlock(p, len)`: la corrección de ENV-AUD-01 solo había llegado a POSIX. El comportamiento de `_wfopen` es un diseño aceptado y anotado en el código: las comprobaciones de `FILE_TYPE_DISK` y de ACL se hacen sobre el handle realmente abierto, y la ruta es la del administrador. | **Corregido** (ninguna rama desbloquea; comprobación en las fuentes `test_key_unlock_never_unlocks_a_shared_page`). `_wfopen`: sin cambios, por diseño. |
| H-08 (baja) | `--asset .netrc` no se copiaba, sin ningún aviso | Confirmado. | **Corregido.** Cada `--asset` que no copia nada se notifica con el motivo (`WARNING` en la CLI, `pack_tree` → `assets_not_copied`, resumen del asistente), y los nombres se mantienen fuera de los metadatos del paquete. Test añadido. |
| H-09 (informativo) | Imágenes de bytecode no reproducibles (difieren 6 de 4168 bytes) | No investigado aquí. | **Documentado** (MANUAL `--bytecode`: no comparar compilaciones por hash). |
| H-10 (informativo) | La documentación puede leerse como si prometiera aislamiento frente a alguien que puede escribir localmente | De acuerdo. | **Documentado** junto con H-02 y H-04. |

**No hecho en esta pasada:**
- Las notas de `clang --analyze` del informe (`envelock_vm.c`, `envelock_persist.c`,
  `envelock_file_cache.c`, `envelock_arena.c`). El propio informe no califica ninguna como explotable
  de inmediato; quedan para una revisión aparte.
- Imágenes de bytecode reproducibles.
- La sugerencia del informe de añadir a `scripts/fpm_smoke.py` `secret_memory` con reciclado de
  workers, y el sellado con OPcache. En su lugar, H-01 lo cubre el arnés con fork, que funciona en
  cualquier Linux (`memfd_secret` rara vez está disponible en los kernels de la CI). H-02 no tiene
  ningún cambio de código que probar.

## Pasada 35: dos informes externos sobre 1.1.0 y después una auditoría de código interna (17 de noviembre)

Primero se corrigieron dos informes externos sobre las fuentes de 1.1.0 (uno con una ejecución
dinámica en PHP 8.3.6): C-05 de verdad (la primera corrección solo eliminaba `DO_ICALL`), las
evidencias obsoletas (H-1) y la batería de tests (H-2…H-6); `CHANGELOG.md` tiene los detalles.
Después, una auditoría interna completa, dividida por áreas (núcleo del loader; criptografía,
licencias, reloj y VM; capa de bytecode; encoder; asistente, scripts y control de release). Cada
hallazgo se contrastó aquí con el código y, cuando fue posible, se reprodujo; cada corrección tiene un
test que se ejecutó con la corrección deshecha (una compilación provisional del loader en el caso de
las de C) y falló.

| Área | Hallazgo | Estado |
|---|---|---|
| Loader | `allow_opcache=1` + caché de OPcache activa se saltaba la comprobación del hook de compilación, así que se aceptaba cualquier hook por encima del de Envelock (HOST-1 incompleto) | Corregido |
| Loader | El registro anti-rollback solo se cargaba en el proceso maestro de FPM; los workers creados con fork juzgaban el reloj con él e ignoraban lo que habían guardado los demás (reproducido: hasta una hora con un reloj retrasado un mes) | Corregido: se vuelve a leer en el primer fichero de cada petición |
| Loader | Windows: sin bloqueo entre procesos sobre el registro (un proceso podía rebajarlo); su apertura seguía un reparse point plantado después de la comprobación de la ruta | Corregido (`LockFileEx`, `FILE_FLAG_OPEN_REPARSE_POINT`) |
| Loader | La liberación en RSHUTDOWN se ejecutaba antes del save handler del módulo de sesiones (código de usuario): `eval()` aceptado en modo sellado, literales de la bóveda "" | Corregido: liberación en post-deactivate |
| Loader | Un bail-out por falta de memoria en los parsers de la bóveda liberaba el código fuente descifrado sin borrarlo; los literales de la bóveda en claro se liberaban sin borrar | Corregido |
| Loader | C-11 tomaba cualquier include no canónico (`..`, separadores de Windows) por un symlink de directorio | Corregido: comparación léxica |
| Loader | Las huellas de máquina/IP de la licencia se recalculaban en cada fichero (≈20 llamadas al sistema cada vez); rompía la vinculación a la máquina en un pool con chroot | Corregido: una vez por proceso / por petición |
| Loader | La firma del manifiesto se verificaba en cada petición | Corregido: una vez por worker, por SHA-256 |
| Loader | La bóveda cifrada rechazaba un código fuente de menos de 4 bytes; no se comprobaba la ranura de dominio/IP de la licencia frente a su indicador; la comprobación del sellado se saltaba cuando fallaba la lectura; desbordamiento de longitud de 32 bits; un fallo de `ftruncate` se notificaba como `memfd_secret`; los fallos al guardar el reloj eran silenciosos | Corregido |
| Loader | `harden_memory` y la comprobación de tracer no hacen nada en Windows | Corregido: lista de acceso del proceso y del hilo de la petición (solo SYSTEM / SeDebugPrivilege pueden leer, depurar, inyectar o duplicar handles), aplicada en la primera petición; en modo paranoico se rechaza un depurador conectado al proceso. Ambos tests fallan con la DLL anterior. Límites (el handle del padre `w3wp.exe`/Apache, los hilos del thread pool) en el MANUAL; `envelock_secret_memory()` informa de `VirtualLock` |
| Loader | El `flock` del registro anti-rollback bloqueaba: un proceso que tuviera el bloqueo detenía todas las peticiones protegidas | Corregido: se intenta ~20 ms; después, se lee sin él y se omite el guardado |
| Loader | Costes por fichero: el digest del paquete volvía a calcular el hash de la tabla de destinatarios (≤127 KB), doce búsquedas de módulos para detectar depuradores, comprobación del sellado para ficheros planos, búfer de 16 MiB para el manifiesto | Corregido: se recuerda por worker / por petición (por número de módulos, así que `dl()` se sigue viendo) / se omite cuando no hay nada sellado / se dimensiona a partir del fichero |
| Loader | Mini-VM: cada llamada volvía a decodificar y validar su programa y ponía a cero una pila de 64 KiB | Corregido: se prepara una vez por petición (los programas malformados se siguen rechazando en cada llamada), la pila crece a partir de 16 ranuras |
| Loader | Notas de `clang --analyze` sobre `envelock_vm.c` (auditoría externa 2026-11-12) | Corregido (nombres leídos del pool de constantes; una guarda que el validador ya implicaba); el analizador sale limpio en las fuentes propias del loader. Las notas que quedan en el código copiado de persist/file-cache de OPcache están en rutas del momento de empaquetar o necesitan un op_array sin literales para llegar a un operando IS_CONST; la del lado de la carga (`envelock_fc_inside` sin región) ahora rechaza |
| Loader | Las directivas que solo se leen al arrancar (licencia, reloj, hora de confianza, secret/harden memory) se ignoraban por pool de FPM sin avisar | Documentado (MANUAL) |
| Loader | ZTS: sin `ZEND_ENABLE_STATIC_TSRMLS_CACHE` (cada acceso a un global llama a `tsrm_get_ls_cache()`) | Sin cambios, a propósito: unas pocas llamadas a funciones por fichero protegido frente a ~100 µs de criptografía, y una actualización de la caché que se omitiera en alguna ruta de hilos haría caer los servidores ZTS |
| Loader | php-cgi ejecutado a mano toma `SERVER_NAME` del entorno | Documentado (es cosa del administrador, como la configuración del servidor web) |
| Bytecode | PHP 8.5: no se podía empaquetar el valor por defecto heredado de una propiedad que es un closure | Corregido |
| Bytecode | Constantes persistentes sustituidas al empaquetar | Corregido (`NO_PERSISTENT_CONSTANT_SUBSTITUTION`) |
| Bytecode | El emisor compilaba a través del hook de OPcache (caída con `opcache.enable_cli=1`) | Corregido (`compile_file`) |
| Bytecode | Las imágenes llevan bytes del fichero emitido anteriormente (H-09) | Corregido. Valgrind (bits de definición de una imagen terminada) encontró 68 tramos sin definir procedentes del relleno del heap, de la pila del compilador (valores zval null/bool, relleno de `zend_type`/`zend_type_list`, operandos que la VM ignora) y de un contador de claves por proceso; todos se limpian, y valgrind ya no encuentra ninguno. Los operandos solo se limpian donde se puede demostrar que no tienen significado (tipos THIS, NEXT, CONSTRUCTOR con una lista de tipos declarada; op2 de `RECV_VARIADIC`): los opcodes de propiedades estáticas se declaran ANY pero guardan el tipo de fetch en op2, y una primera regla más amplia hacía caer `static::$x++` (lo detectó el nuevo test). Misma imagen en procesos separados, después de otros ficheros y repetida en un mismo proceso (`test_bytecode_images_are_reproducible`), y para los 103 ficheros `.php` compilables del árbol de fuentes de PHP 8.4; donde valgrind está instalado, `test_bytecode_image_holds_no_uninitialised_byte_under_valgrind` pregunta a memcheck por cada byte escrito |
| Bytecode | Las imágenes seguían difiriendo entre procesos en la CI (Ubuntu y ARM64, PHP 8.3–8.5) | Corregido. El PHP de la CI es un binario independiente de la posición que se carga en otra dirección en cada proceso; las compilaciones usadas aquí no lo son, así que los restos que se describen a continuación parecían constantes. Cada clase conservaba `default_object_handlers` (`std_object_handlers`/`zend_enum_object_handlers`, PHP 8.3+) y sus callbacks del motor (`create_object`, `get_static_method`, `serialize`, `unserialize`, `get_iterator`) como direcciones del proceso que empaquetaba, y `exit;` sin argumento dejaba un resto de la pila en el op1 sin usar de `ZEND_EXIT` (8.2/8.3; su handler solo lee op1 cuando se usa). El loader ya limpiaba o volvía a enlazar todos los callbacks, así que nunca se llamó a nada procedente de la imagen; ahora el empaquetador también los limpia. Encontrado asociando cada palabra distinta al mapa de memoria del proceso que la escribió, con un PHP 8.3 PIE: el objetivo del test (ahora con clases, un enum y `exit;`) y los 105 ficheros compilables del árbol de fuentes de PHP 8.3 dan una única imagen entre procesos; `check_bc_layers.py` exige las nuevas líneas |
| Tests | `test_windows_harden_memory_closes_the_process` fallaba en los runners de Windows de la CI (el test abría PHP con todos los derechos) | El test no podía distinguir una cuenta que supera cualquier lista de acceso (SYSTEM, o un administrador elevado con SeDebugPrivilege, como indica el MANUAL) de una lista que nunca se fijó. Ahora vuelve a leer la lista desde fuera (solo SYSTEM puede conservar más que los derechos limitados) y mide lo que puede hacer la cuenta con SeDebugPrivilege desactivado mientras dura la prueba. Pasa con la DLL de 1.1.0 y falla con una sin la restricción (la lista concede al usuario `0x1fffff`). En la CI los ocho jobs de Windows pasan con él: la lista que se lee en el runner es la restringida, así que el fallo anterior se debía a que la cuenta del runner supera cualquier lista, no al loader |
| Tests | `test_secret_memory_reports_what_the_kernel_actually_gave` fallaba en los jobs de macOS de la CI | Test corregido, producto sin cambios. Desde la corrección de la auditoría del 2026-11-17, `envelock_secret_memory()` nombra el mecanismo realmente usado en cada sistema, y macOS, que no tiene `MADV_DONTDUMP`, dice `mlock` (antes informaba del nombre de Linux); el test esperaba los nombres de Linux en todos los sistemas que no fueran Windows. El MANUAL enumera ahora `mlock` (macOS) y `VirtualLock` (Windows) |
| Bytecode | Las extensiones JIT u observer cambian la identidad de compilación | Documentado (MANUAL) |
| Bytecode | `check_bc_layers.py` podía dar por bueno un árbol roto (glob `php8*`, región de macros, cuerpos de helpers vacíos) | Corregido |
| Encoder | Windows: los ficheros empaquetados recibían una ACL solo para el propietario (IIS no podía leerlos) | Corregido |
| Encoder | Los ficheros de contraseña de PowerShell (BOM/UTF-16) eludían la comprobación de longitud y dejaban las claves atadas a ese fichero | Corregido (las claves antiguas se siguen abriendo) |
| Encoder | Las actualizaciones de identidad en POSIX perdían el propietario/modo; se aceptaba al empaquetar un manifiesto de más de 16 MiB; `--obfuscate-properties` renombraba nombres que lee una clase; `server-install --identity` aceptaba cualquier fichero; vinculaciones de licencia vacías; carpetas intermedias de `write_public`; `verify` no podía fijar proyecto/serial | Corregido |
| Asistente / scripts | La GUI ocultaba los avisos de pack, ejecutaba un `php` sin ruta desde la carpeta actual y guardaba las claves en una ruta que no indicaba; control de release: fichero de términos en el árbol, symlinks, formatos de archivo comprimido, BOM, fuentes sin fijar; evidencias: OpenSSL equivocado, texto del ejercitador, nombre del host; control de rutas de `build-unix.sh`; comprobación del build-id de PIE; rutas de preflight, nombres ZTS, `phpinfo` | Corregido |

## Pasada 36: auditoría completa de extremo a extremo de 1.1.1, verificada y corregida (19–20 de noviembre)

Después de añadir el trabajo de atestación de artefactos y de fuzzing continuo, y con la CI en verde,
se hizo una auditoría completa de extremo a extremo: cuatro revisores independientes en paralelo — el
deserializador de bytecode; el núcleo criptográfico y la criptografía del encoder; la VM de bytecode y
la aplicación de sellado/manifiesto/eval en el loader; las licencias, la hora de confianza, el control
de release y las transformaciones de ofuscación —, más una revisión de los workflows de la CI. No se
encontró ningún defecto alcanzable por un atacante: todos los hallazgos quedan detrás de la firma
Ed25519, que se verifica sobre el contenedor entero antes de descifrar o deserializar nada. Cada
hallazgo se contrastó aquí con el código y se corrigió con un test; las correcciones se validaron de
forma nativa en PHP 8.2, 8.3, 8.4 y 8.5 (1790–1792 tests por versión) y con el fuzzer ASan/UBSan del
deserializador.

| Área | Hallazgo | Estado |
|---|---|---|
| Bytecode | Los destinos de saltos/ramas nunca se validaban: un desplazamiento relativo (el valor por defecto en x86-64, nunca reubicado) podía dirigir un salto a bytes de la imagen que la VM lee como `opline->handler` y a los que llama (secuestro del flujo de control con una imagen hostil). | **Corregido (BC-16).** Cada destino de rama — op1 de `JMP`/`FAST_CALL`, op2 de los saltos condicionales y de `CATCH`, `extended_value` de `FE_FETCH`, las tablas de saltos de op2 de `SWITCH`/`MATCH`, y `BIND_INIT_STATIC_OR_JMP` (8.3+) / `JMP_FRAMELESS` (8.4+) — debe caer en un opline alineado del op_array, calculado exactamente como lo calcula la VM. |
| Bytecode | `interface_names`/`trait_names` de una clase sin enlazar se reubicaban, pero un desplazamiento NULL se dejaba NULL: una desreferencia de NULL al enlazar, alcanzable fuera de la protección de instalación con delayed binding (DoS). | **Corregido (BC-17).** Ambos son obligatorios y se rechazan si son NULL, como los nombres de clases y funciones; los nombres de alias/precedencia protegidos por un if pueden ser NULL legítimamente y no cambian. |
| Bytecode | PHP 8.5 aceptaba `IS_PTR` en cualquier zval (`allow_ptr=1`), lo que dejaba un desplazamiento bruto de la imagen como puntero falsificado en el valor por defecto de una propiedad, una constante de clase o un array anidado (confusión de tipos); php82–84 lo rechazaban. | **Corregido (BC-18).** `IS_PTR` se rechaza también en 8.5 en el recorrido general; el único `IS_PTR` legítimo — el literal de atributo de una constante con atributos — se salta en el recorrido de literales y debe consumirlo (reubicarlo) su `OP_DATA` de `DECLARE_ATTRIBUTED_CONST`, o se rechaza. |
| Loader | El control de eval() (`zend_compile_string`) no se volvía a comprobar: si un módulo lo sustituía después de `MINIT` sin encadenar, `eval()` podía ejecutarse sin protección bajo un paquete sellado. | **Corregido.** Un paquete sellado se niega a ejecutarse salvo que el hook siga siendo el de Envelock (falla en cerrado; limitado a paquetes sellados, así que los no sellados no se ven afectados). |
| Encoder | El nonce de fichero aleatorio por defecto de `protect()` solo respetaba la separación de dominios de nonces de la bóveda a través del contador de `pack_tree`; quien llamara usando el valor por defecto podía hacer caer un nonce de fichero en el dominio de envoltura de la bóveda. | **Corregido.** El valor por defecto pone a cero el bit superior del byte 0, así que la invariante de dominios disjuntos reside en la primitiva. |
| Scripts | `package-pie-assets.py` solo leía la forma de `sha256sum` con dos espacios; un manifiesto en modo binario dejaba los loaders sin verificar y la compilación fallaba (no es una elusión — antes se comprueba el hash completo). | **Corregido.** Se aceptan ambas formas, como en `check_release.py`. |

**Verificado como sólido (sin cambios):** el núcleo criptográfico (sin reutilización de nonces, el AAD
vincula cabecera/ruta/tabla, firma antes de descifrar, descifrado in situ acotado), la VM de bytecode
(validación en dos pasadas, pila y saltos acotados), la aplicación del manifiesto y del sellado/prepend
(falla en cerrado en todas las rutas), el análisis de licencia/reloj/hora de confianza, el control de
release y las transformaciones de ofuscación (flatten/rename/strip conservan el comportamiento; una de
ellas comprobada empíricamente en 8.5). Los workflows de la CI fijan cada action a un SHA, se ejecutan
con el mínimo privilegio y verifican el SHA-256 de cada descarga.

**Decisiones de seguridad primero (deliberadamente sin cambios):** el conjunto `sealed_roots` por
worker no tiene límite — expulsar entradas eliminaría el rechazo entre peticiones de ficheros planos
bajo una raíz sellada, cambiando una propiedad de seguridad por un ahorro de memoria insignificante.
Varios punteros reubicados pero no reclamados (`c->ce`, `prototype`, …) se dejan solo con comprobación
de límites: pueden tener alias legítimos, así que reclamarlos en el mapa de solapamientos rechazaría
imágenes válidas; el caso de las direcciones de salto entre ellos lo cubre BC-16. La mayor mejora de
velocidad disponible — una caché por worker del código descifrado — se descarta porque conservaría
texto en claro en la memoria del proceso.

## Riesgos abiertos y trabajo necesario

- Extracción del código fuente descifrado e instrumentación por parte del administrador/root: un **límite de diseño conocido**, sin resolver. El bytecode O1 impide que el *código fuente* descifrado llegue a estar en el paquete o en la memoria del proceso, lo que eleva notablemente el coste; pero root todavía puede volcar el op_array deserializado, los literales y los datos de ejecución, así que este límite se mantiene.
- Integridad de todo el despliegue: los ficheros están vinculados a su ruta relativa y no se pueden mezclar versiones en una carpeta de paquete, pero no hay un manifiesto firmado del conjunto completo (se pueden borrar ficheros, o sustituir una carpeta de paquete entera por otro paquete para el mismo servidor).
- Ofuscación: 2.0 añade el renombrado global sobre el AST y el aplanamiento del flujo de control (O6) y una VM de opcodes experimental (O4, solo de laboratorio). Un analista competente todavía puede recuperar la lógica, sobre todo a partir del bytecode; la VM no está endurecida para producción. Todavía no se ha comparado de forma independiente con productos comerciales maduros.
- Auditoría externa acreditada del C/Zend y del empaquetado: pendiente.
- Binarios de Windows x64: compilados y probados de forma nativa en Windows 11 (Pasada 32). Binarios de macOS/ARM64: compilados y probados solo en la CI; SAPI de Apache y pruebas de estrés: sin probar. Aplicaciones reales de terceros: **WordPress y Joomla** validados de extremo a extremo (cifrado del código fuente y bytecode, idénticos byte a byte; Pasadas 19–20). **Drupal 11** validado de extremo a extremo **tanto con cifrado del código fuente como en bytecode**, idéntico byte a byte (Pasadas 23 y 25; la caída al emitir el bytecode del árbol completo era el fallo de dimensionado de la arena, corregido en la Pasada 25 — los 13637 ficheros se emiten y el sitio completo se renderiza idéntico). **PrestaShop 9** (paquete completo, PHP 8.3) validado cifrado de extremo a extremo con la receta del §7 — `var/` en claro (contenedor + metadatos de Doctrine + class_index) **más la exclusión de los 33 ficheros de entidad `@ORM`** —, se renderiza idéntico a la referencia (189 productos; solo diferencias de hashes de caché/marcas de tiempo); su **emisión de bytecode** está validada en el 100 % de sus 34138 ficheros (Pasada 25), y el *renderizado* en bytecode se infiere de los tres sitios validados en bytecode. PrestaShop 8.2 tiene el mismo límite de anotaciones y no funciona en PHP 8.3. La **matriz de opciones opcionales
de ofuscación/endurecimiento está ahora medida en los cuatro CMS** (Pasada 29): Joomla 5.2.2 y
PrestaShop 9 añadidos empíricamente, lo que corrige la predicción anterior sobre PrestaShop — PrestaShop
se rompe con `--strip-comments`/`--compact` (su `AbstractLazyArray` lee docblocks `@arrayAccess` en
tiempo de ejecución), lo que ahora señalan `preflight` (`reads-own-docblock`) y un aviso activo de `pack`.
- OPcache: rechazado por defecto; coexistencia mediante opt-in + blacklist (los ficheros protegidos se vuelven a descifrar en cada petición). El código descifrado nunca se cachea entre peticiones, por diseño. Desde que se corrigió HOST-1, se acepta OPcache desactivado por directorio/vhost/pool después de haber estado activado al arrancar.
- Alcance en hostings: un cliente no puede instalar una extensión de PHP en un hosting compartido, así que Envelock solo funciona allí si el proveedor lo instala (con PIE, para él es un solo comando). Los loaders precompilados de Linux funcionan en glibc 2.28+ sin el OpenSSL del sistema (HOST-2 corregido); con OpenSSL dentro, cada versión de seguridad de OpenSSL implica recompilarlos. Ver `docs/HOSTING.md`.

**Conclusión:** endurecido y probado dentro de un alcance definido; no es invulnerable, no está certificado y no hay garantía de que esté libre de fallos. No debe anunciarse como "nadie puede ver el código fuente". Para protegerse frente al administrador hace falta otro modelo, no más capas de cifrado en este mismo proceso.
