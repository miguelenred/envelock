# Registro de cambios

[English](../../CHANGELOG.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

## Sin publicar

**Ficheros protegidos más rápidos en CPU sin instrucciones SHA: BLAKE3.** La clave de las cachés de
verificación es ahora BLAKE3 donde la CPU no tiene instrucciones SHA (`envelock.cache_digest=auto`).
Esa clave es una huella del fichero entero que se calcula para cada fichero protegido en cada
petición. `blake3` lo fuerza, y `sha256` y `blake2b` siguen funcionando. Medido en un Core i3-9100, un
fichero de 20 KB se resume en 8 µs, frente a 25 µs con BLAKE2b (1.2.0) y 41–59 µs con SHA-256. Con
instrucciones SHA, `auto` sigue usando SHA-256, como antes. El código es la implementación oficial de
BLAKE3 en C (1.8.8), sin modificar, en `extension/third_party/blake3/`. Se compila sin su ruta AVX-512
y el módulo no exporta ninguno de sus símbolos. phpinfo() muestra la huella en uso.

**Sin doble huella en la primera petición de un worker.** Con el manifiesto de tiempo de ejecución
activado (lo que hace pack por defecto), un worker sin instrucciones SHA calculaba dos huellas de cada
fichero la primera vez que lo cargaba: la de la caché y la SHA-256, que es la que lista el manifiesto
firmado (la 1.2.0 documentaba ese coste). `pack` escribe ahora `envelock-manifest-blake3.bin`, el
BLAKE3 de cada fichero empaquetado, antes del manifiesto, que lo lista como un fichero más. El loader
solo lo usa si sus bytes coinciden con esa entrada firmada, y entonces siembra su camino rápido con la
huella que ya calcula. Los loaders anteriores solo ven un fichero listado más. Los paquetes hechos con
la 1.2.0 siguen funcionando, con la doble huella de antes. Borrar el fichero nuevo hace fallar la
comprobación del manifiesto, igual que con cualquier fichero listado.

**El cifrador necesita el paquete `blake3`** (los bindings oficiales, CC0-1.0 o Apache-2.0) para
escribir ese índice. `requirements.txt` y `requirements.lock` fijan la 1.0.10, la última versión que
admite Python 3.10, y el asistente lo incluye. `pack --no-manifest` no lo necesita.

**Opciones nuevas de pack (los valores por defecto no cambian).** `--allow-asset PATRÓN` incluye un
recurso revisado que su nombre (`.pem`, `.sqlite`, `credentials.json`...) o un contenido con aspecto
de credencial rechazarían, la forma acotada de `--allow-secret-assets`; el PHP y los ficheros o el
material de claves de Envelock se rechazan diga lo que diga. `--skip-symlinks` deja fuera los enlaces
y las uniones con un aviso en vez de negarse a empaquetar.

**Lista de depuradores permitidos, una a una.** `envelock.allow_debugger_modules` (vacía por defecto)
tolera las extensiones que nombra, p. ej. un APM como `ddtrace`, mientras cualquier otro depurador o
perfilador sigue haciendo que los ficheros protegidos se rechacen; `envelock.allow_debuggers=1` era
todo o nada.

**La hora de confianza puede ser obligatoria.** `envelock.trusted_time_required = 1` (desactivada por
defecto) rechaza los ficheros protegidos con licencia cuando la hora de confianza no se pudo leer al
arrancar, en vez de funcionar con el reloj local.

**Identidad desde un secreto de Kubernetes donde está montado.** `envelock.identity_follow_symlinks = 1`
(desactivada por defecto) acepta una ruta de identidad hecha de enlaces simbólicos, si el fichero al
que lleva es de root y tiene modo 0400/0600; sin ella, una identidad enlazada se sigue rechazando.

**Imágenes de contenedor.** Nuevas imágenes `-php8.x-fpm` (PHP-FPM; la de PHP 8.6 lleva el loader
thread-safe, porque su imagen FPM oficial es thread-safe). Todas fijan ahora `enable_dl = Off`,
`ffi.enable = 0` y `opcache.enable = 0`: un paquete hecho con `recommend` (`--no-ffi`) no cargaba en
ellas, porque PHP sin php.ini deja `enable_dl` activado.

**Bytecode ligado a la versión menor de PHP, si se pide.** `pack --bytecode --bytecode-compat minor`
liga las imágenes a la versión menor de PHP (8.3) en lugar de a la compilación exacta (8.3.6), así
que una actualización de parche en el servidor ya no obliga a volver a empaquetar; thread safety,
depuración, compilador y arquitectura deben seguir coincidiendo. El valor por defecto sigue siendo
`exact`. Los loaders anteriores rechazan estas imágenes.

**Licencias, formato 2.** `licence issue` admite `--domain` e `--ip` varias veces (el nombre del
servidor debe ser uno de los dominios y una de sus direcciones una de las IP, IPv6 incluida) y
`--project` (la licencia solo vincula los ficheros de ese proyecto); `envelock.licence` admite
varios ficheros. Solo esas licencias usan el nuevo formato 2, que los loaders anteriores
rechazan; cualquier otra licencia se escribe exactamente igual que antes. El loader comprueba
ahora los vínculos de máquina, dominio e IP en Windows (MachineGuid y MAC de hardware) y el de
máquina en macOS (UUID de hardware), que antes rechazaba.

**Ofuscador.** Los predicados de `--obfuscate-flow` son identidades de bits sobre
`func_num_args()` con constantes aleatorias, distintas en cada función, y quedan en el código
compilado (los anteriores eran constantes que el compilador eliminaba); las transiciones de
`--obfuscate-flatten` se calculan con una congruencia propia de cada función, así que ninguna
rama nombra a su sucesora. Ambos son reproducibles por fichero. Medido en código con muchas
llamadas: unos 15 ns más por llamada a función, y el bucle de despacho un 20 % más lento.

**Bytecode en PHP thread-safe.** Los loaders thread-safe (ZTS/TS) ejecutan paquetes `--bytecode`,
compilados con un PHP CLI thread-safe de la misma compilación: la capa de bytecode guarda su
estado por hilo e instala sus manejadores de fallos una sola vez, encadenados con los anteriores.

**Bóveda de cadenas más rápida.** `--vault-strings` reescribe y vuelve a comprobar solo los
ficheros que siguen fallando, con varios `php -l` a la vez (cada uno sigue leyendo su código por
la entrada estándar, así que no se escribe nada descifrado en disco): unas 3,5 veces más rápido
en un árbol de prueba de 300 ficheros, con la misma salida. Los valores por defecto de las propiedades
(también arrays de varias líneas) y los valores de los casos de un enum se reconocen ahora como
expresiones constantes y se quedan en su sitio desde el principio, en vez de costar un reintento por
literal: un fichero con más de 64 se rechazaba, y eso paraba el empaquetado de un CMS entero.

**Correcciones.**
- En Windows, `pack` se paraba con `FileNotFoundError` cuando la ruta de un fichero dentro de la
  carpeta temporal de empaquetado pasaba de 260 caracteres (un árbol profundo como el complemento
  SQLite de WordPress bajo una carpeta algo larga), aunque cabía en el origen y en el paquete. La
  carpeta temporal se usa ahora con su forma de ruta extendida.
- `envelock.allow_bytecode=auto` se leía como booleano, es decir como 0, y rechazaba el bytecode en
  todos los hosts. Ahora significa el modo automático, que es el valor por defecto: permitido donde
  el fichero de identidad confía en un solo desarrollador, rechazado donde confía en varios. `0`,
  `Off` y un valor vacío lo rechazan en todas partes, con un mensaje que nombra la directiva: el valor
  por defecto era vacío y significaba automático, y `php.ini` convierte un `Off` sin comillas en un
  valor vacío, así que `allow_bytecode = Off` seguía permitiendo el bytecode en un host con un único
  desarrollador.
- La línea de comandos crea ahora por defecto la clave de recuperación del owner, como siempre hizo el
  asistente. `--no-recovery` la omite, `--with-recovery` se sigue aceptando, y el comando explica
  cómo llevar la clave a un fichero que se guarde sin conexión (`owner split-recovery`).
- Las *Opciones recomendadas* del asistente activan el modo bytecode cuando `recommend` lo sugiere y el
  proyecto ya indica un php de la compilación del servidor, un loader de empaquetado con el emisor y la
  ruta de despliegue (antes nunca lo hacían; esas tres cosas siguen siendo solo del usuario).
- Documentación que contradecía al código:
  - `--sealed` rechaza el PHP plano esté donde esté mientras hay un paquete sellado activo, no solo
    bajo su carpeta (MANUAL, ASSISTANT, la etiqueta del asistente);
  - el mensaje de error que citaba el MANUAL no existía;
  - la hora de confianza funciona también en macOS (HOSTING decía solo Linux);
  - Linux ARM64 se compila y se prueba en la CI (HOSTING decía que no estaba probado);
  - `regen-reports` describe la matriz de la CI como PHP 8.2–8.6;
  - el código del asistente decía Python 3.9+ (hace falta 3.10+).

## 1.2.0 — 2026-11-30 (PHP 8.6, proyectos y claves en un almacén, ficheros protegidos más rápidos, auditoría interna)

**PHP 8.6.** Soportado, incluido el modo bytecode: una capa nueva `extension/opcache/php86` es el
deserializador endurecido de php85 más exactamente lo que OPcache cambió de 8.5 a 8.6 (una fusión a tres
bandas del código generado de upstream). La aplicación parcial de funciones de PHP 8.6 añade tres
punteros al nodo AST de un callable (su fichero, su nombre y su lista de argumentos) y un opcode nuevo; se
comprueban sus límites, se reclaman y se recorren como el resto, y su marca de "cacheable en memoria
compartida" se borra en cada carga, porque una imagen vive en memoria de la petición
(`scripts/check_bc_layers.py` ahora lo exige). Composer/PIE (`>=8.2.0 <8.7.0`), las matrices de CI y de
release, el empaquetado de assets de PIE (API 20261112; en Windows VS18, Visual Studio 2026, como las compilaciones oficiales de PHP 8.6) y las imágenes de contenedor incluyen 8.6.
`NOTICE` recoge ahora que las capas de bytecode derivan del OPcache de PHP (licencia PHP 3.01 para
8.2–8.5, BSD-3-Clause para 8.6, como la relicenció PHP).

**Binarios precompilados: 21 loaders, ahora también para PHP 8.6 y macOS.**
`.github/workflows/release.yml` compila, prueba (`tests/test_native.py` contra cada loader, con una
identidad desechable) y atesta todos los loaders de la versión; son los assets de PIE de la Release de
GitHub y el `prebuilt/loader/` de la distribución completa: Linux x86-64 PHP 8.2–8.6 NTS y 8.4 ZTS (6;
compilaciones portables en AlmaLinux 8.10 con OpenSSL 3.5.9 enlazado dentro), Windows x64 PHP 8.2–8.6 NTS
y TS (10; 8.6 con VS18, Visual Studio 2026, y OpenSSL 4: usa el `libcrypto-4-x64.dll` del PHP 8.6
oficial) y, como novedad, macOS en Apple silicon PHP 8.2–8.6 NTS (5;
macOS 13+, con OpenSSL 3.5.9 enlazado dentro, así que no hace falta el `openssl@3` de Homebrew; asset de
PIE `arm64-darwin-bsdlibc`). También es nuevo el asistente gráfico como aplicación de macOS,
`Envelock Assistant.app` (Apple silicon, macOS 13+), compilado con PyInstaller desde su fichero de
bloqueo con hashes y arrancado una vez con `--selftest` (asset de la Release
`envelock-assistant-1.2.0-macos-arm64.zip`). Los loaders y la app de macOS no están notarizados
([cómo abrirlos](PLATAFORMAS.md#firma-cuarentena-y-la-excepción-de-gatekeeper)) y solo los ha compilado
y probado la CI, no un Mac real. Sigue sin haber loader precompilado para Linux ARM64, musl/Alpine,
macOS en Intel ni FreeBSD.

**Docker sin nada que configurar.** Monta tu fichero de identidad como `/run/secrets/envelock-identity`
(un secreto de Docker, Compose o Kubernetes, o un bind mount) y la imagen ejecuta código protegido: su
entrypoint copia el fichero donde el loader lo acepta (dueño el usuario del contenedor, modo 0400, en
memoria) y apunta PHP a él, así que un bind mount del host con otro dueño o un secreto de Kubernetes (un
enlace simbólico) funcionan tal cual. Sin él, el PHP sin cifrar funciona como siempre. Guía nueva:
[docs/DOCKER.md](DOCKER.md), con cómo elegir la versión de PHP (una etiqueta por versión).

**Ficheros protegidos más rápidos, con la misma protección.** Sin cambio de formato: los paquetes, ficheros
de identidad y licencias de 1.1.x funcionan igual.
- El resumen que hace de clave de la caché por worker de "ya verificado", que se recalcula sobre cada
  fichero protegido en cada petición y es el mayor coste por petición de un fichero en caliente, es ahora
  BLAKE2b en CPUs sin instrucciones SHA (unas 1.8 veces más rápido por software) y sigue siendo SHA-256
  donde la CPU lo calcula por hardware (`envelock.cache_digest`, por defecto `auto`; phpinfo() muestra
  cuál). Sigue siendo un resumen resistente a colisiones del fichero ENTERO, texto cifrado incluido; las
  firmas y los resúmenes del manifiesto no cambian.
- El modo bytecode ya no borra el texto cifrado, que es público, del buffer de la petición (una pasada
  completa sobre la imagen en cada petición, por bytes que nunca fueron secretos: el texto en claro solo
  existe en su propio buffer).
- La comprobación del manifiesto en tiempo de ejecución reutiliza un único buffer de ruta y siembra los
  resúmenes de la vía rápida una vez por worker en lugar de en cada petición (ahora viven en su propia
  tabla).
- Medido con los loaders publicados (Linux, PHP 8.4.27, peticiones `php-cgi` en caliente, 300 ficheros de
  unos 19 KB, opciones por defecto de `pack`, un Core i3-9100 sin instrucciones SHA, mejor de 9 rondas
  alternadas): cifrado 329.4 → 282.7 µs/fichero (−14 %; lo que el cifrado añade a un fichero sobre PHP sin
  cifrar y sin OPcache bajó de 61 a 14 µs), modo bytecode 309.0 → 234.1 (−24 %, ahora un 13 % más rápido
  que el mismo código sin cifrar y sin OPcache). En una aplicación Laravel 13 real, cifrar su código propio
  cuesta un 2–4 % por página en las dos versiones; la diferencia entre versiones queda dentro del ruido de
  esta máquina.
- Coste conocido, en CPU sin instrucciones SHA: en modo bytecode, la primera petición que sirve cada worker
  es unos 130 µs por fichero más lenta, porque ahí un fichero que el worker aún no ha visto se resume dos
  veces (BLAKE2b para la caché, SHA-256 para el manifiesto en tiempo de ejecución). Lo ahorrado en caliente
  lo compensa en pocas peticiones; `envelock.cache_digest=sha256` lo elimina a costa de ese ahorro
  (`docs/RENDIMIENTO.md`).
- `scripts/bench.py` mide además las peticiones en caliente (`php-cgi -T`), el manifiesto en tiempo de
  ejecución y el pico de memoria.
- Corregidos comentarios desfasados: el de `envelock_bc_run()`, solo para tests (el deserializador SÍ
  valida los offsets; esa entrada sigue siendo solo para tests porque ejecuta una imagen sin comprobar la
  firma), y los restos de la caché de imágenes por worker que se descartó (objetivo O9).

**Proyectos y claves en un almacén por usuario (SQLite), contraseña maestra opcional y copias de
seguridad.**
- Comandos `store …` y `project …`, y dos pestañas nuevas en el asistente (Proyectos y Almacén). Un
  proyecto guarda su UUID, sus carpetas, la clave de firma y las de los servidores, todas las opciones de
  `pack` y su historial de versiones; `project pack` empaqueta exactamente lo mismo que `pack` con las
  mismas opciones.
- El asistente pide la contraseña maestra al iniciarse (o el código de recuperación; *Ahora no* lo abre
  sin el almacén). Las ejecuciones desatendidas leen las contraseñas y el código de recuperación de
  `ENVELOCK_MASTER_PASSWORD_FILE`, `ENVELOCK_NEW_MASTER_PASSWORD_FILE`, `ENVELOCK_BACKUP_PASSWORD_FILE`
  y `ENVELOCK_RECOVERY_CODE_FILE`, como `ENVELOCK_PASSWORD_FILE` para los ficheros de clave.
- Los ficheros de clave hechos antes (owner, recipient, `.pub.json`, descriptor de desarrollador; cifrados
  o no) se importan al almacén, y un paquete cifrado antes se convierte en un proyecto con su UUID y las
  opciones que registra (`project import`). Las claves se exportan de vuelta a los mismos ficheros JSON;
  una clave privada, siempre cifrada.
- Nada secreto se guarda en claro: sin contraseña maestra, cada clave privada conserva su propio sobre
  scrypt + AES-GCM; con ella, cada fila (nombres, opciones, claves) se sella con AES-256-GCM bajo una
  clave de datos envuelta para la contraseña maestra Y para un código de recuperación que se muestra una
  sola vez (125 bits aleatorios). Si se pierden los dos, nadie puede abrir el almacén, y así se le avisa
  al usuario al activarla.
- Con contraseña maestra, un HMAC sobre todo el conjunto de filas y las claves públicas de los dos
  accesos detecta una fila añadida, borrada, movida o devuelta desde una copia anterior; cambiar la
  contraseña o el código de recuperación, o recuperar, sustituye la clave de datos y vuelve a cifrar todas
  las filas, de modo que una copia antigua abierta con una contraseña antigua no revela nada escrito
  después.
- Cada cambio es una transacción de SQLite: dos ventanas u órdenes sobre un mismo almacén se turnan, y
  una operación preparada fuera de ella se rechaza si el almacén cambió entretanto. La carpeta del
  almacén tiene que ser solo del usuario (se comprueba, y se crea así), porque el journal de SQLite toma
  sus permisos.
- `store backup` / `store restore`: el almacén entero, cifrado otra vez con una contraseña de copia. Una
  restauración comprueba la copia (integridad, nada más que las tablas del almacén) y la copia DENTRO del
  almacén con el propio bloqueo de SQLite, conservando una copia del sustituido como
  `.before-restore-<fecha>-<aleatorio>`.
- Las carpetas se guardan como rutas absolutas; `project new --recommend` conserva las exclusiones de
  ficheros de recommend y deja `--bytecode` desactivado (necesita un php igual al del servidor, un loader
  con el emisor y una raíz de despliegue; activado sin ellos, `project pack` rechazaba el proyecto), igual
  que el asistente; `project pack` muestra las notas y avisos de `pack`; solo las órdenes que añaden
  algo crean un almacén.
- Solo en el lado del desarrollador: el loader nunca lee el almacén.

**Imagen de contenedor.** Se compila para PHP 8.2 a 8.6 (`<version>-php8.x`; `<version>` es la imagen de
PHP 8.3, y `latest`, la imagen de PHP 8.3 solo de la última versión estable). Cada imagen se compila desde
el tag de su versión sobre una imagen base fijada por digest; la atestación del asset del loader se
verifica como hecha por `release.yml` para ese tag, y su SHA-256 se comprueba dentro de la compilación; la
imagen publicada no lleva curl ni unzip; cada imagen pasa una prueba de humo antes de publicarse y lleva
una atestación de procedencia (`gh attestation verify oci://ghcr.io/miguelenred/envelock:<tag> --repo
miguelenred/envelock --signer-workflow miguelenred/envelock/.github/workflows/docker.yml`). El entrypoint
guarda su copia de la identidad en un tmpfs en `/run/envelock` cuando hay uno montado ahí (todos los
contenedores de un pod de Kubernetes comparten `/dev/shm`); la receta de Kubernetes monta el secreto con
`subPath`.

**Auditoría interna (2026-11-29).** Una revisión completa del loader, las capas bytecode, el encoder, el
almacén y el asistente, y la cadena de compilación y de contenedores. Corregido, cada cosa con su test de
regresión:
- Bytecode (PHP 8.6): una imagen ya no puede llevar `TYPE_ASSERT` (indexa la tabla de funciones del
  proceso con un valor de la imagen), y se comprueban los operandos de la aplicación parcial, de los
  marcadores con nombre y de los callables de primera clase (los nombres son cadenas, las posiciones con
  nombre van de 0 a n-1, los bits de argumentos constantes son cero, los huecos de caché caen dentro de la
  caché de ejecución). Una llamada en una expresión constante tiene que llevar un nodo callable y nombres
  de tipo cadena (8.5+), se comprueban la lista de argumentos y los nombres de un nodo callable, y un nodo
  de caso de enum solo se acepta como valor de su propia constante de caso, con su propia clase, nombre y
  número. En todas las versiones se comprueba el índice de una closure en las funciones anidadas de su
  op_array, y se rechaza un valor de tipo cadena cuyo puntero a la cadena es nulo (lo encontró el fuzzer
  del deserializador).
- Loader: un paquete sellado cuya compuerta de `eval()` fue sustituida se rechaza antes de registrar su
  carpeta (si no, un fichero posterior del paquete podía ejecutarse sin sellar); las claves privadas de un
  fichero de identidad rechazado se borran de la memoria secreta; la imagen de bytecode descifrada se
  borra al final de la petición; se rechaza un fichero de identidad que confía en una misma clave de firma
  para dos desarrolladores.
- Encoder: `--vault-strings` lee de `php -l` solo la línea del error fatal (un aviso de obsolescencia
  impreso antes dejaba literales en claro); `--bytecode` rechaza una ruta de despliegue en la que otras
  cuentas puedan escribir y comprueba que cada fuente compilado sigue siendo el fichero que escribió; los
  manifiestos listan los resúmenes de lo que escribió el empaquetador, y la carpeta temporal se comprueba
  antes de publicar (un fichero dejado en ella se firmaba); un nombre que el manifiesto en tiempo de
  ejecución rechazaría se rechaza al empaquetar; `--encode-strings` conserva los números de línea;
  `minimum set --package` lee todos los ficheros protegidos y rechaza una carpeta que mezcle versiones;
  las ediciones del fichero de identidad se niegan a sobrescribir uno que otra orden cambió entretanto; un
  JSON grande de Envelock (una copia del almacén) no se copia como recurso; una clave de firma pertenece a
  un solo desarrollador, y `developer set` con una clave de recuperación promovida sustituye ahora las
  claves de ese desarrollador en su sitio, conservando sus mínimos (la rotación del manual es ahora esa
  única orden).
- Asistente: una operación ya no puede desviarse a otro proyecto ni interrumpirse cambiando el idioma o
  cerrando la ventana; las ediciones sin guardar de un proyecto sobreviven a un refresco; la importación de
  claves informa de cada fichero; se vuelve a pedir la contraseña maestra antes de cambiarla o quitarla o
  de exportar una clave privada; los errores del almacén se muestran en español; las pestañas Cifrar,
  Claves, Identidad y Rotación ya no leen los campos de la ventana desde un hilo de trabajo.
- Compilación y publicación: el guardián de la release acepta la cabecera de licencia BSD de PHP 8.6 (el
  CI estaba en rojo); las patas de Windows de PHP 8.6 se ejecutan en la imagen que ya tiene Visual Studio
  2026 en lugar de descargarlo a mitad del job; la publicación exige `check_release.py --require-complete`
  y solo se atesta para un tag; las evidencias fijan todos los scripts, y su regeneración exige todas las
  herramientas; PyInstaller solo se instala desde ficheros de bloqueo con hashes por sistema;
  `setup-php` va fijado a un commit.

**Nombre en Packagist.** El paquete Composer/PIE del loader ahora es `miguelenred/envelock`, con el mismo
nombre que el repositorio de GitHub: `pie install miguelenred/envelock`. Packagist no puede renombrar un
paquete, así que `envelock/loader` (1.0.0–1.1.2) es el nombre antiguo, retirado y sustituido por
`miguelenred/envelock`. La extensión en sí (`envelock`), sus binarios y los nombres
de los assets de la Release no cambian.

**Documentación.** Nuevo [docs/TECHNICAL.md](TECHNICAL.md): una visión técnica condensada de cómo
funciona Envelock de extremo a extremo (encoder y loader, identidades, el contenedor ENVLK02 y su
criptografía, el orden de validación del loader, límites y rendimiento), con enlaces a las referencias
detalladas.

**Documentación en español.** Todos los documentos del repositorio existen ahora también en español:
[README.es.md](../../README.es.md) y la carpeta [docs/es/](./). El inglés sigue siendo la versión
principal, y cada documento tiene bajo su título un enlace para cambiar entre los dos idiomas.
`docs/AUDITORIA-EXTERNA-ENV2026.md`, hasta ahora solo en español, se ha traducido al inglés (su original
en español está en `docs/es/`). El `docs/reports/README.md` generado y el
`third_party/php-parser/README.md` del proyecto original mantienen su único idioma.

**Exención de responsabilidad.** Una nueva sección del README indica que Envelock se ofrece «tal cual»
("AS IS"), según las secciones 7 y 8 de la Licencia Apache 2.0, y que sus autores no se hacen
responsables de lo que un tercero malintencionado pueda hacer con las aplicaciones, los servidores o los
datos con los que se usa. `SECURITY.md` y el manual remiten a ella.

## 1.1.2 — 2026-11-20 (auditoría de extremo a extremo: endurecimiento del deserializador, atestaciones, fuzzing continuo)

Sin cambio de formato: los paquetes, ficheros de identidad y licencias de 1.1.x no cambian e interoperan
en ambos sentidos, y no hay que volver a empaquetar nada. Una auditoría completa de extremo a extremo del
loader, el núcleo criptográfico y el encoder no encontró ningún defecto alcanzable por un atacante (todos
los hallazgos quedan detrás de la firma Ed25519, que se verifica antes de descifrar o deserializar nada);
esta versión cierra los huecos de defensa en profundidad que señaló y añade atestaciones de la cadena de
suministro y fuzzing continuo.

**Loader — deserializador de bytecode (defensa en profundidad; trata una imagen firmada como hostil).**
- **Se validan los destinos de salto (BC-16).** Toda bifurcación — `JMP`, los saltos condicionales,
  `CATCH`, `FE_FETCH`, las tablas de salto de `SWITCH`/`MATCH`, y `BIND_INIT_STATIC_OR_JMP` de 8.3+ y
  `JMP_FRAMELESS` de 8.4+ — debe caer en una opline alineada del mismo op_array. De lo contrario, un
  desplazamiento de salto relativo (el predeterminado en x86-64, que nunca se reubica al cargar) podría
  apuntar a bytes que la VM lee como `opline->handler` y llama, secuestrando el flujo de control en
  tiempo de ejecución. El destino se calcula exactamente como lo calcula la VM (`OP_JMP_ADDR` /
  `ZEND_OFFSET_TO_OPLINE`) y se comprueba después de recorrer las oplines.
- **Los nombres de interfaces y traits no pueden ser NULL (BC-17).** Una clase sin enlazar los resuelve
  en el momento del enlace; un desplazamiento NULL era una desreferencia de NULL alcanzable fuera de la
  guarda de instalación con el enlace diferido (delayed binding). Ahora se rechaza, igual que los nombres
  de clases y de funciones.
- **En PHP 8.5 se rechaza `IS_PTR` fuera de un literal genuino de constante con atributos (BC-18).** El
  loader aceptaba `IS_PTR` en cualquier zval, lo que dejaba un desplazamiento crudo de la imagen como
  puntero falsificado en el valor por defecto de una propiedad, en una constante de clase o en un array
  anidado. Ahora solo se permite el puntero de atributo de la constante con atributos — el que consume un
  `OP_DATA` de `DECLARE_ATTRIBUTED_CONST` — y todo literal `IS_PTR` debe estar reubicado o se rechaza.
  php82–84 ya rechazaban `IS_PTR` en todas partes; php85 ahora se comporta igual.
- `scripts/check_bc_layers.py` fija las tres capas.

**Loader — modo sellado.** Un paquete sellado ahora se niega a ejecutarse si la barrera de eval() de
Envelock (su hook de `zend_compile_string`) se sustituyó después de `MINIT`; de lo contrario, `eval()`
podría ejecutarse sin protección bajo un paquete sellado. Falla en cerrado (fail-closed), y solo afecta a
los paquetes sellados: los paquetes no sellados no se ven afectados.

**Encoder.** El nonce de fichero aleatorio que `protect()` usa por defecto pone a cero el bit superior,
igual que el contador que pasa `pack_tree`, de modo que un nonce de clave de contenido nunca puede
colisionar con el nonce de envoltura de la bóveda, que lleva el bit superior a uno, aunque quien llama
deje que `protect()` elija el nonce: el invariante vive ahora en la primitiva, no solo en quien la llama.
`scripts/package-pie-assets.py` lee las dos formas del manifiesto de sha256sum, la de texto
(`<hash>  name`) y la binaria (`<hash> *name`), exactamente igual que `scripts/check_release.py`.

**Cadena de suministro y CI.**
- **Cada loader y cada asset de PIE publicados llevan atestación** (procedencia de artefactos de GitHub,
  `actions/attest-build-provenance`): un registro firmado del workflow, el commit y la ejecución que
  produjeron cada fichero. Verifica cualquier binario descargado con
  `gh attestation verify <file> --repo miguelenred/envelock`. El workflow de publicación compila los
  loaders de Linux como binarios portables glibc-2.28 con OpenSSL 3 enlazado dentro, y cada descarga se
  comprueba contra su SHA-256 publicado.
- **El deserializador de bytecode se somete a fuzzing continuo en CI** bajo AddressSanitizer +
  UndefinedBehaviorSanitizer en cada PHP soportado (`scripts/fuzz_bytecode.py`): una imagen mutada debe
  rechazarse, nunca provocar un fallo ni tocar memoria fuera de su búfer.

**Encoder — análisis y ofuscación.**
- El análisis de compatibilidad es **totalmente genérico**: ninguna condición está ligada a un CMS o
  framework concreto. Los seis CMS solo aparecen en la documentación y en los tests que miden que
  Envelock los protege.
- El aplanamiento del flujo de control (`--obfuscate-flatten`) **aleatoriza sus etiquetas de estado** y
  se recomienda por defecto.

**Compatibilidad medida en dos aplicaciones reales más, como en los cuatro CMS; nada del loader ni del
encoder cambió por ellas.** `docs/DEPLOYING-APPS.md` recoge las mediciones y las recetas.
- **CodeIgniter 4.7.6**, con su propio código empaquetado como bytecode, es idéntico a la aplicación en
  claro siempre que `app/Config/Filters.php` se quede en claro. El descubrimiento de filtros de
  CodeIgniter lee ese fichero y lo tokeniza para encontrar su clase (`FileLocator::getClassname`), así
  que, con el fichero cifrado, tomaba la configuración propia de la aplicación por la de un módulo y la
  incluía otra vez: todas las peticiones morían con `Cannot redeclare class Config\Filters`. Las
  migraciones y `spark routes` usan el mismo lector.
- **Magento Open Source 2.4.8**, con todo su núcleo empaquetado (14138 ficheros), es idéntico en 15
  sondas (páginas, REST, GraphQL, `bin/magento`) solo con cifrado, como bytecode y con las opciones de
  recommend.

## 1.1.1 — 2026-11-19 (las herramientas aplican la guía de memoria)

Sin cambio de formato: los paquetes, ficheros de identidad y licencias son los de 1.1, así que los
paquetes y loaders 1.1.0 y 1.1.1 funcionan juntos en ambos sentidos, y no hay que volver a empaquetar
nada. **El único cambio del loader es su versión** (`php --ri envelock` y `phpinfo()` ahora dicen 1.1.1);
actualizarlo es opcional. La versión ahora se define una sola vez (`PHP_ENVELOCK_VERSION` en
`extension/php_envelock.h`) para la entrada del módulo y la fila de `phpinfo()`, que habían sido
literales separados (la primera compilación de 1.1.1 aún mostraba 1.1.0 en la fila); un test de código
fuente la fija a la versión más reciente de este registro de cambios y un test nativo la vuelve a leer
del módulo cargado.

**Memoria: las herramientas ahora aplican por sí mismas la guía de memoria.** OPcache no puede cachear
los ficheros protegidos, así que cada petición compila los que usa en su propia memoria, en cada worker
de PHP. Medido en una aplicación Laravel 13.43 real bajo PHP-FPM con OPcache (`docs/VERIFICACION.md`,
*Memoria medida*): proteger solo el código de la aplicación cuesta alrededor de 1 MB por petición, lo
mismo que sin proteger; proteger también `vendor/` cuesta 22 MB por petición.
- **`pack` avisa cuando el `vendor/` de Composer entra cifrado en un paquete** (línea de comandos y
  asistente), con su número de ficheros, su tamaño y la solución (`--exclude 'vendor/*'`; `recommend` ya
  lo hace). Con `--include-protection`, que necesita `vendor/` empaquetado, indica en cambio que
  dimensiones la memoria. La cifra se devuelve a quien llama (`vendor_encrypted`) y nunca se escribe en
  el paquete.
- **`recommend` estima la memoria** (línea de comandos y la pestaña Recomendar del asistente): cuánto PHP
  cifraría y, aproximadamente, cuánta memoria adicional necesitaría sin OPcache una petición que lo
  cargase todo (de 3 a 9 veces el tamaño del código fuente, medido), y cómo medir la cifra real; `--json`
  la da como `memory`.
- **`pack` indica el mismo techo para lo que acaba de cifrar** (línea de comandos y asistente), después
  de `--exclude` y medido sobre el código fuente original; menciona el `memory_limit` por defecto de PHP
  (128 MB) cuando el techo lo supera, y aclara que es un techo, no una previsión: una petición real solo
  carga los ficheros que usa. Es información, no un aviso; se devuelve a quien llama como
  `memory_estimate` y nunca se escribe en el paquete.
- **Documentación:** `docs/RENDIMIENTO.md`, `docs/VERIFICACION.md`, `docs/MANUAL.md` y
  `docs/ASSISTANT.md` explican que `recommend` y el asistente ya dejan fuera el `vendor/` de Composer y
  sugieren `--strip-comments` solo cuando es seguro, con las cifras de Laravel.

## 1.1 — 2026-11-16 (seguimiento de la auditoría consolidada)

Una revisión en segunda pasada consolidó 16 informes externos en 36 hallazgos. 1.0.0 ya corregía o
decidía la mayoría; esta versión cierra el resto. Dos cambian el formato en disco, así que **1.1 es un
salto de formato**: un loader 1.1 lee sin cambios los paquetes y ficheros de identidad de 1.0, pero un
loader 1.0 **no** lee los de 1.1. **Despliega primero el loader y después vuelve a empaquetar y a
exportar la identidad con el encoder 1.1.**

**Loader (`extension/`).**
- **El bytecode ya no falla con los métodos estáticos internos (C-05).** `DateTime::createFromFormat`,
  `Closure::bind`/`fromCallable`, `Fiber::suspend`, `DateTimeZone::listIdentifiers` y
  `SplFixedArray::fromArray` en un paquete `--bytecode` provocaban un segfault al ejecutarse. La causa,
  leída en el propio `zend_compile.c` de PHP: con `ZEND_COMPILE_IGNORE_INTERNAL_FUNCTIONS` (que el emisor
  necesita, BC-10), `zend_get_call_op()` envía una función llamada que ha resuelto por su rama USER
  aunque sea interna, y emite `ZEND_DO_UCALL`; PHP 8.3.6 — la versión que trae Ubuntu 24.04 — resuelve
  una llamada estática a una clase interna pese a `IGNORE_INTERNAL_CLASSES`. La primera corrección de
  esta versión (un hook de `execute_internal` durante la compilación) solo elimina `DO_ICALL`; su test
  pasaba porque la matriz de tests (8.2.35, 8.3.36, 8.4.27, 8.5.12) no resuelve esas llamadas, y un test
  dinámico del código fuente de 1.1.0 en PHP 8.3.6 seguía fallando (2026-11-17). Ahora está corregido por
  partida doble: el emisor compila con un `zend_execute_ex` de paso directo, de modo que el compilador
  emite solo el `DO_FCALL` genérico; y el loader reescribe cualquier `DO_UCALL`/`DO_ICALL` como
  `DO_FCALL` antes de elegir los handlers, así que también se ejecutan las imágenes empaquetadas por un
  emisor sin corregir. `scripts/check_bc_layers.py` exige ambas cosas en cada capa. Verificado en una
  compilación de PHP 8.3.6: con el código fuente de 1.1.0 los tests de regresión fallan (SIGSEGV); sin la
  reescritura del loader, una imagen emitida a la manera antigua (`envelock_bc_emit_legacy_calls`, solo
  para tests) sigue fallando; con la corrección pasan todos. Tests:
  `test_bytecode_internal_static_methods_do_not_crash`,
  `test_bytecode_internal_calls_match_cleartext_in_every_context` (todos los tipos de op_array),
  `test_bytecode_loader_makes_legacy_call_opcodes_generic` y los tests de mutación del comprobador.
- **Se rechaza mezclar versiones mediante un enlace simbólico de directorio (C-11).** Una subcarpeta de
  un paquete sustituida por un enlace simbólico a una versión ANTIGUA del mismo proyecto+desarrollador
  ejecutaba el fichero antiguo. El loader ahora rechaza un fichero al que se llega a través de un enlace
  simbólico que cae en una versión DISTINTA del mismo proyecto+desarrollador; un despliegue con enlace
  simbólico de todo el árbol (Capistrano `current -> releases/N`) y un include de hotfix entre paquetes
  de un mismo desarrollador (ENV-AUD-17) siguen funcionando.
  `test_php_release_mixing_via_directory_symlink_is_refused`.
- **Reloj anti-rollback: sin marca de agua obsoleta ni expuesta a carreras (C-10).** La comprobación de
  rollback y el avance se ejecutan bajo un mismo bloqueo (lo que cierra una carrera de lectura/avance en
  ZTS); el avance vuelve a leer el fichero de estado bajo un `flock` y nunca rebaja un valor que otro
  worker de PHP-FPM ya haya guardado.
- **Bytecode desactivado por defecto en servidores con varios desarrolladores (C-16).**
  `envelock.allow_bytecode` ahora vale "auto" por defecto: permitido en un servidor con un solo
  desarrollador, rechazado en un servidor que confía en varios desarrolladores salvo que el operador
  establezca `envelock.allow_bytecode=1`, de modo que la imagen de un desarrollador no pueda tumbar un
  servidor compartido. Los despliegues con un solo desarrollador no cambian.
  `test_bytecode_auto_off_on_a_multi_developer_host`.
- **Un servidor sin loader ahora falla en cerrado (C-31, formato).** Sin la extensión de Envelock, el
  stub de un fichero protegido hacía `exit(0)` y respondía HTTP 200, así que un cron, la CLI o una
  comprobación de salud lo interpretaban como éxito. El stub de 1.1 establece HTTP 500 y sale con un
  código distinto de cero; el loader acepta ambos stubs, así que los paquetes ya desplegados siguen
  funcionando. `test_php_without_loader_fails_closed`, `test_php_pre_1_1_stub_package_still_runs`.
- **Integridad del fichero de identidad (C-29, formato).** `identity.bin` ahora lleva un SHA-256 al final
  (formato `ENVLKID4`), así que un bit invertido — p. ej. en un serial mínimo, que el formato antiguo
  aceptaba en silencio — se detecta y el loader se niega a ejecutar. El formato `ENVLKID3` anterior a 1.1
  se sigue leyendo. `test_php_identity_checksum_catches_corruption_and_reads_old_format`.

**Encoder / asistente (`encoder/`, `gui/`).**
- **`pack` avisa de que `--include-protection` sin `--no-prepend` se puede eludir (C-30)** con un
  `auto_prepend_file`/`auto_append_file` configurado en el servidor.
- El asistente gráfico ganó las pestañas **Verificar** y **Licencia**, además de un resolvedor de
  licencias compartido (C-33); consulta `docs/ASSISTANT.md`.
- `pack` mostraba el aviso de C-30 **dos veces**, desde dos copias de la misma comprobación con distinta
  redacción (un test duplicado con el mismo nombre lo ocultaba); ahora lo muestra una vez.
- El invariante de que ambos stubs tienen la misma longitud es una comprobación real, no un `assert` que
  `python -O` elimina.

**Evidencias de la versión y batería de tests (segunda auditoría del código fuente de 1.1.0,
2026-11-17).**
- **Evidencias de auditoría obsoletas (H-1).** `docs/reports/` databa del 2026-11-02: todos los hashes de
  `targets.json` estaban obsoletos y `ruff.json`/`bandit.json` ya no correspondían al código, porque nada
  en el proceso de publicación ejecutaba `scripts/regen-reports.sh`. Regeneradas; `targets.json` ahora
  fija todo el código fuente propio que cubren las evidencias (fijaba 11 ficheros y no la capa de
  bytecode), con los finales de línea normalizados y los números mágicos de formato/identidad leídos del
  encoder (aún decía `ENVLKID2`); las fijaciones se toman antes de ejecutar los tests, que de lo
  contrario registraban su propio fallo. `check_release.py --require-complete` rechaza un árbol cuyo
  código fuente fijado cambió después de las evidencias, y `docs/BUILDING.md` §8 recoge el paso.
- **Batería de tests.** Un nombre de test duplicado ocultaba un test y rompía la comprobación de ruff de
  la CI (H-2); la batería ni siquiera se podía recopilar en un equipo sin PHP (una sonda de `skipif`
  lanzaba una excepción, H-3); con la recopilación corregida aparecieron 35 tests que necesitan una CLI
  de PHP pero no tenían skip, además de los 2 que listaba la auditoría (H-4): sin PHP, ahora todos los
  tests pasan o se omiten. Una variable sin usar (H-5) completó una aserción que el test pretendía hacer;
  un bloque de imports sin ordenar (H-6). ruff 0.17.2 y bandit 1.9.4 quedan limpios.
  `test_server_loader_exposes_no_bytecode_emit_or_run_surface` suponía un PHP NTS y fallaba en 8.4 ZTS,
  donde la capa de bytecode queda fuera de todas las compilaciones (ENV-2026-03): en ZTS ahora exige que
  la compilación del lado de empaquetado no exponga ninguna de las dos funciones, y rechaza un módulo que
  no se cargó (todos los "must not expose" pasaban con uno así).

**Auditoría del código fuente de 1.1.0 (2026-11-17).** Cada hallazgo se contrastó con el código y, cuando
fue posible, se reprodujo; cada corrección tiene un test que falla sin ella (comprobado deshaciendo la
corrección).
- Loader:
  - **`envelock.allow_opcache=1` ya no acepta cualquier hook de compilación.** Con OPcache cacheando, la
    configuración de producción recomendada, la comprobación que rechaza un hook por encima del de
    Envelock se omitía por completo, así que ionCube, SourceGuardian o un hook instalado en tiempo de
    ejecución recibían el handle descifrado. Ahora ahí solo se acepta el código propio de OPcache y de
    Phar (HOST-1 completado).
  - **Reloj anti-rollback en workers creados por fork.** El registro se cargaba una sola vez, en el
    proceso maestro de FPM (o el proceso padre de Apache): un worker juzgaba el reloj contra el valor de
    arranque del maestro, ignorando lo que otros workers hubieran guardado desde entonces, y funcionaba
    durante todo el margen de tolerancia (una hora) con un reloj retrasado semanas — reproducido. Ahora
    el primer fichero protegido de cada petición vuelve a leer el registro. En Windows el registro no
    tenía bloqueo entre procesos (un `php-cgi` de larga duración podía rebajarlo) y al abrirlo se seguía
    un reparse point colocado después de la comprobación de la ruta; ambas cosas corregidas. Un registro
    que los workers no pueden escribir se notifica una vez en el log de PHP en lugar de fallar en
    silencio con cada fichero.
  - **El estado de la petición sobrevive a todos los RSHUTDOWN.** El RSHUTDOWN de Envelock se ejecutaba
    antes que el del módulo de sesiones, cuyo save handler es código de usuario: ahí se aceptaba el
    `eval()` de un paquete sellado, un literal de la bóveda se leía como "" y un include protegido volvía
    a crear tablas de la petición que nada liberaba. El desmontaje se ejecuta ahora en post-deactivate.
  - **Los bytes descifrados se borran en cada salida.** Una petición en su `memory_limit` podía abandonar
    los parsers de la bóveda entre el descifrado y la compilación, y Zend liberaba todo el código fuente
    descifrado sin borrarlo; los literales planos de la bóveda también se liberaban sin borrar cuando un
    fichero se incluía dos veces o no compilaba.
  - **C-11 sin falsos positivos.** Cualquier diferencia entre el nombre solicitado y la ruta resuelta
    contaba como enlace simbólico de directorio, así que se rechazaba un include con `..` (el
    `__DIR__.'/../...'` de Composer) de una versión de hotfix y, en Windows, casi cualquier include;
    ahora los nombres se comparan normalizados léxicamente. Un nombre relativo sigue contando como
    alcanzado a través de un enlace.
  - Bóveda cifrada: se rechazaba un código fuente de menos de 4 bytes. Licencia: las ranuras de dominio e
    IP se comprueban contra sus flags como las demás. La comprobación de sellado también se aplica cuando
    falla la lectura del fichero. Compilaciones de 32 bits: dos comprobaciones de longitud de la bóveda
    podían desbordarse. Un `ftruncate` fallido de la arena secreta se notificaba como `memfd_secret`;
    Windows ahora notifica `VirtualLock`.
  - **Windows: `envelock.harden_memory` y `envelock.paranoid` sirven de algo.** Allí `harden_memory` solo
    bloqueaba las claves en RAM, así que la cuenta con la que se ejecuta PHP podía leer su memoria,
    volcarla o adjuntarle un depurador. Desde la primera petición, el proceso (y cada hilo de petición)
    recibe ahora una lista de acceso con la que solo SYSTEM — o un administrador que use
    SeDebugPrivilege, como root en Linux — puede leerlo, escribir en él o depurarlo, crear un hilo en él
    o duplicar un handle desde él; verlo, esperarlo y terminarlo siguen funcionando. La comprobación
    paranoica de trazadores respondía "no se puede saber" en Windows; un depurador adjunto al proceso
    ahora se rechaza como un trazador ptrace. Ambas cosas medidas con tests que fallan con la DLL
    anterior. Límites en `docs/MANUAL.md` (el proceso padre `w3wp.exe`/Apache conserva su handle).
  - **El bloqueo del registro anti-rollback nunca espera.** Era un `flock` bloqueante: cualquier proceso
    que se ejecutara como el usuario de PHP y lo retuviera paralizaba todas las peticiones protegidas.
    Ahora se intenta durante unos 20 ms; sin él, la petición lee igualmente y omite ese guardado.
  - Costes menores por fichero protegido, cada uno recordado solo mientras sus entradas no pueden
    cambiar: el digest de paquete de un contenedor (calculaba el hash de toda la tabla de destinatarios,
    hasta 127 KB, en cada fichero), las búsquedas de extensiones de depuración (por petición, según el
    número de módulos, así que un `dl()` a mitad de petición se sigue viendo), la comprobación de paquete
    sellado para ficheros planos cuando no hay nada sellado. El búfer del manifiesto se dimensiona a
    partir del fichero en lugar de 16 MiB.
  - **La mini-VM prepara un programa una vez por petición.** Cada llamada a una función virtualizada
    decodificaba su base64, volvía a validar todo el programa y ponía a cero una pila de 64 KiB; ahora
    las llamadas posteriores y recursivas reutilizan un programa preparado (los programas mal formados se
    siguen rechazando en cada llamada), y la pila empieza con 16 posiciones y crece: una función
    virtualizada de una línea pasó de 1.65 a 0.15 µs por llamada (PHP 8.4, WSL1). Los nombres se leen
    directamente del pool de constantes, lo que además elimina las notas del analizador estático sobre
    `envelock_vm.c` (auditoría externa 2026-11-12).
  - `config.m4` compila con `-Werror=sizeof-array-argument` y `-Werror=sizeof-pointer-memaccess`: un
    borrador de estas correcciones indexaba la caché de firmas por el `sizeof` de un parámetro array (8
    bytes del SHA-256); el compilador avisaba, y ahora se niega a compilar.
  - `docs/MANUAL.md` enumera las directivas que solo se leen al arrancar PHP (un `php_admin_value` por
    pool para ellas se ignora).
- Capa de bytecode:
  - PHP 8.5: no se podía empaquetar una clase con una propiedad cuyo valor por defecto es una closure que
    hereda una subclase del mismo fichero (la expresión compartida se serializaba dos veces).
  - Las constantes persistentes ya no se pliegan al empaquetar (`PHP_OS_FAMILY`, las versiones de las
    bibliotecas del equipo… leían los valores del empaquetador), igual que hace la propia caché de
    ficheros de OPcache.
  - El emisor compila con el `compile_file` del motor, no a través del hook de OPcache: con
    `opcache.enable_cli=1` en el PHP que empaqueta fallaba con cada fichero.
  - **Imágenes reproducibles (H-09).** Una imagen llevaba bytes que el motor nunca escribió — relleno de
    estructuras (`zend_class_entry`, `zend_type`, `zend_early_binding`, listas de AST), el valor de un
    zval null/true/false, el operando de un operando que la VM ignora — copiados del heap de la petición
    o de la pila del compilador, además de un contador por proceso en sus claves de definición en tiempo
    de ejecución. Medido con valgrind: 68 tramos de bytes no definidos en una imagen de 16 KiB, y 154
    bytes (punteros obsoletos, trozos de una ruta) que diferían entre dos empaquetados de un mismo
    fichero; una imagen podía contener bytes del fichero empaquetado antes que ella. Ahora se pone a cero
    todo lo que se reserva mientras se compila un fichero, esos campos se limpian en persist y el
    contador empieza desde 0 en cada fichero. Los operandos solo se limpian donde está demostrado que el
    valor no significa nada (`$this`, `[]`, una llamada a un constructor, el op2 de `RECV_VARIADIC`): una
    primera regla más amplia ponía a cero operandos que la VM lee a mano y hacía fallar `static::$x++`,
    cosa que detectó el nuevo test. Valgrind no encuentra ningún byte no definido, y cada uno de los 103
    ficheros `.php` compilables del propio árbol de código fuente de PHP 8.4 da la misma imagen en
    procesos separados y después de otro fichero.
  - **Reproducibles también con un PHP independiente de la posición.** Los binarios de PHP de la CI (PIE)
    se cargan en otra dirección en cada proceso, algo que nunca hacen las compilaciones usadas aquí (no
    PIE), y aparecieron dos restos más: cada clase guardaba su tabla de handlers de objeto por defecto y
    los callbacks del motor como direcciones del proceso que empaquetaba (`std_object_handlers`, PHP
    8.3+), y `exit;` sin argumento guardaba un resto de la pila en su operando sin usar (PHP 8.2/8.3). El
    loader ya los ignoraba todos; ahora el empaquetador también los limpia. Comprobado con un PHP 8.3
    PIE: el objetivo de test y los 105 ficheros compilables del árbol de código fuente de PHP 8.3 dan una
    sola imagen en procesos separados.
  - `scripts/check_bc_layers.py` comprueba todas las capas `php<NN>` (buscaba con el patrón `php8*`), las
    macros `UNSERIALIZE_*`, los cuerpos de las funciones auxiliares de endurecimiento y cada corrección
    anterior.
  - `docs/MANUAL.md`: un JIT de OPcache o una extensión observadora (agente APM) en el servidor cambia la
    identidad de compilación, así que las imágenes deben empaquetarse con el mismo JIT y los mismos
    observadores.
- Encoder:
  - **`pack` en Windows daba a cada fichero empaquetado una ACL solo para el propietario** (el `mkdtemp`
    de Python), así que un grupo de aplicaciones de IIS no podía leer el paquete; la carpeta de
    preparación ahora tiene los permisos normales de la carpeta.
  - **Los ficheros de contraseña escritos con PowerShell** (UTF-16 o UTF-8 con BOM) se leen como su
    texto: el BOM y los NUL hacían pasar una contraseña de 5 caracteres por una de 16 y ataban la clave a
    ese fichero exacto. Una clave creada así antes se sigue abriendo con el mismo fichero.
  - Las actualizaciones de identidad en POSIX conservan el propietario y el modo del fichero (un loader
    sin root ya no podía leer su identidad después de `minimum set`); un manifiesto de ejecución que
    supera el límite de 16 MiB del loader se rechaza al empaquetar en lugar de en tiempo de ejecución;
    `--obfuscate-properties` deja sin tocar las clases que leen los nombres de sus propiedades
    (`foreach ($this ...)`, `(array)`, `get_mangled_object_vars`, `var_export`…);
    `server-install --identity` solo acepta un fichero de identidad; `licence issue` rechaza un
    `--machine`/`--domain`/`--ip` vacío (emitía una licencia sin vincular); `write_public` hace que se
    puedan atravesar todas las carpetas que crea; `verify` gana `--project` y `--min-serial` (un paquete
    entero sustituido por otro del mismo desarrollador pasaba).
- Asistente, scripts y control de publicación:
  - El asistente muestra los avisos que `pack` escribe en stderr (errores de sintaxis, ficheros que no
    pudo ofuscar, C-30), ejecuta un `php` sin ruta solo desde el PATH (nunca desde la carpeta actual) y
    guarda las claves en una ruta completa que muestra.
  - `check_release.py`: se rechaza un fichero de términos dentro de un árbol preparado (`--terms FILE`
    comprueba un árbol contra uno guardado fuera), se rechazan los enlaces simbólicos en todas partes, se
    reconocen los archivos zstd/cab/compress/lzip/LZ4, un BOM en el fichero de términos ya no desactiva
    su primer término y `--require-complete` rechaza el código fuente que las evidencias no fijan.
  - `regen-reports.sh` registra el OpenSSL con el que se compila el loader (registraba el 1.1.1k de PHP),
    describe con precisión el ejercitador, vacía el nombre de equipo de JUnit (publicaba el nombre de la
    máquina) y ejecuta su comprobación de privacidad con el fichero de términos.
  - `build-windows.ps1` desactiva la barra de progreso de PowerShell mientras se descarga el módulo de
    compilación: en Windows PowerShell 5.1, `Invoke-WebRequest` la redibuja con cada fragmento, y el SDK
    de PHP de 34 MB tardaba 10–30 minutos (2.9 s sin ella), lo que parecía una red caída.
  - `build-unix.sh` rechaza un módulo que incruste una carpeta personal, un nombre de usuario o una ruta
    de compilación; `package-pie-assets.py` rechaza un binario cuyo build id de PHP no coincide con su
    carpeta; `envelock-preflight.php` solo nombra loaders que existen, sobrevive a un `phpinfo`
    desactivado y, por web, responde durante una hora tras subirlo y oculta las rutas completas.

**Velocidad (misma auditoría).** No se eliminó ni se debilitó nada de lo que se comprueba; solo se deja
de repetir el trabajo cuyas entradas no pueden haber cambiado.
- La firma Ed25519 del manifiesto de ejecución — activa por defecto desde que `--enforce-manifest` pasó a
  ser el valor por defecto — se verificaba en **cada petición**, una vez por paquete (~120–155 µs). Ahora
  se verifica una vez por worker y después se localiza por su SHA-256; la vinculación a la versión y la
  comprobación de presencia por fichero se siguen ejecutando en cada petición.
- Las licencias vinculadas a máquina y a IP volvían a calcular las huellas del equipo para **cada fichero
  protegido** (unas veinte llamadas al sistema cada vez: un volcado netlink, `/sys/class/net`,
  `/etc/machine-id`). La huella de la máquina se calcula ahora una vez por proceso — lo que además hace
  que los paquetes vinculados a máquina funcionen en un pool de FPM con `chroot` — y la huella de IP una
  vez por petición.
- La comprobación "¿es este hook de compilación el propio de PHP?" recorría todas las imágenes cargadas
  para cada fichero; ahora se recuerda por petición.
- Medido en WSL1 (PHP 8.4, `php-cgi`, empaquetado por defecto de 300 ficheros, peticiones en caliente):
  con una licencia vinculada a máquina+IP, 84 → 44 ms por petición; sin licencia, ningún cambio medible
  en el tiempo real (una verificación Ed25519 menos por petición, alrededor del 1 % en ese caso).
  Detalles en `docs/RENDIMIENTO.md`.

Los demás hallazgos ya estaban corregidos en 1.0.0 (C-01 recomendador por tokens, C-02/C-03 detección del
código fuente propio y de puntos de entrada en claro, C-04 comprobación cruzada de la protección de
includes, C-06 comprobación de assets, C-08, C-12, C-15, C-17–C-28, C-32 …) o son decisiones de diseño
documentadas (C-07; C-16 ejecución de una imagen *firmada*; C-26; C-34; C-35; C-36; y las limitaciones
C-09/C-14 indicadas en la ayuda de la CLI y en `docs/RENDIMIENTO.md`).

## 1.0.0 — 2026-11-12 (primera versión: arquitectura anti-root y ofuscación completa)

Primera versión de Envelock. Además del cifrado de código fuente más fuerte de su clase, hace que el
propio código fuente PHP deje de existir en el paquete y en la memoria del proceso (la capa de bytecode
anti-root). La capa de bytecode y todas las pasadas de ofuscación son **opcionales y están desactivadas
por defecto**: un paquete base de código fuente sigue ejecutándose sin ninguna de ellas. Este trabajo se
desarrolló internamente con el nombre en clave "2.0"; se distribuye como parte de la primera versión
1.0.0, **publicada el 2026-11-12**: el código fuente en <https://github.com/miguelenred/envelock>, los
loaders de Windows y Linux adjuntos a su Release de GitHub y el paquete `envelock/loader` para PIE
(`pie install envelock/loader`). Las secciones con fechas anteriores que aparecen más abajo son el
historial de desarrollo previo a la publicación de esta misma 1.0.0.

### Correcciones de la auditoría externa del 2026-11-12

Una revisión de código y una prueba beta independientes (Debian 13, PHP 8.4, FPM, CGI y el servidor
integrado; informe conservado por el mantenedor) encontraron diez problemas, H-01…H-10. Cada uno se
contrastó con el código de aquí antes de cambiarlo. Los detalles y lo decidido sobre cada uno están en
`docs/AUDITORIA.md`, Pasada 34. Se recompilaron todos los loaders de `prebuilt/`.

**Loader (`extension/`).**
- **`envelock.secret_memory=1` tumbaba un servidor FPM o Apache entero (H-01, alta).** La región de
  `memfd_secret` solo se puede mapear como compartida, así que todos los procesos creados por fork
  después del arranque comparten sus páginas. El borrado al apagar ponía a cero las claves privadas del
  maestro y de todos los workers vivos la primera vez que salía cualquier proceso: el fork de
  demonización, un worker que llegaba a `pm.max_requests` o un hijo de Apache. A partir de ahí fallaban
  todos los ficheros protegidos hasta reiniciar PHP. Ahora solo se borra el mapeo privado de respaldo. El
  propio kernel limpia las páginas de memoria secreta cuando las suelta el último usuario. Nuevo arnés
  con fork `test_secret_memory_survives_a_worker_exiting`: falla con el código antiguo y pasa con el
  nuevo. La directiva sigue desactivada por defecto.
- **La hora de confianza podía desactivarse sola sin decir nada (H-06).**
  - Un `connect()` no bloqueante que se completaba al instante dejaba el socket en modo no bloqueante,
    así que el handshake TLS fallaba.
  - El parser de `Date` aceptaba campos con signo, fechas imposibles que `timegm()` normalizaba y basura
    al final. Ahora solo se lee la forma exacta de RFC 9110, comprobando cada posición
    (`test_o8_http_date_is_parsed_strictly`; el parser antiguo aceptaba 10 de sus entradas incorrectas).
  - Una consulta fallida se escribe en el log de errores, nunca en una página. El sitio sigue sin
    rechazar nunca nada por ello.
- **Literales de la bóveda (H-05).**
  - Un índice de `__envelock_lit()` por encima de 2^32 daba la vuelta hasta otro literal; ahora está
    fuera de rango (`test_php_vault_index_past_32_bits_is_out_of_range`).
  - La ruta de la bóveda plana (solo contenedores antiguos o construidos a mano) devolvía una cadena que
    compartía su búfer con la bóveda, que se borra en el sitio al final de la petición. Ahora devuelve
    una copia independiente, como ya hacía la ruta cifrada (ENV-2026-24).
- **Desbloqueo de claves en Windows (H-07).** `VirtualUnlock()` trabaja con páginas enteras, así que
  desbloquear una clave en caché desbloqueaba también las vecinas. La corrección de ENV-AUD-01 solo había
  llegado a POSIX; ahora ninguna rama desbloquea (`test_key_unlock_never_unlocks_a_shared_page`).

**Encoder y asistente.**
- **El recomendador se contradecía (H-03).**
  - Dejaba `vendor/` fuera *y* activaba `--include-protection`. Entonces, el código de biblioteca al que
    PHP vuelve a llamar sin ningún fichero protegido en la pila de llamadas se rechaza cuando carga
    automáticamente una clase protegida, y la ruta de errores de la aplicación muere. Ese código incluye
    un manejador de excepciones, una función de apagado o un manejador de sesión o de salida registrados
    desde `vendor/`.
  - Con `vendor/` excluido, la opción es ahora "no activar", con el motivo
    (`test_recommend_turns_include_protection_off_when_it_leaves_vendor_out`).
- **Un `--asset` que no copiaba nada se descartaba en silencio (H-08).** Ahora se notifica cada uno con
  su motivo:
  - la línea de comandos muestra un `WARNING`;
  - `pack_tree` devuelve `assets_not_copied`, que no se escribe en el paquete;
  - el asistente añade una línea a su resumen.
- **`pack --sealed` indica lo que el sellado no cubre (H-02):** un proceso nuevo y los scripts que
  OPcache sirve desde memoria compartida. También indica la solución: poner toda la carpeta del paquete
  en `opcache.blacklist_filename`.

**Documentación (H-02, H-04, H-09, H-10).**
- `--sealed` tenía una línea que prometía "rechazar cualquier PHP plano bajo la carpeta del paquete" sin
  condiciones. Ahora indica sus límites (MANUAL §14, SEGURIDAD, HOSTING §3.3).
- `--enforce-manifest` demuestra la presencia, no el contenido: un fichero sustituido por PHP plano se
  ejecuta. Lo que lo detecta es `verify` después de cada despliegue y un árbol en el que no se pueda
  escribir.
- Las imágenes de bytecode no son reproducibles byte a byte; no compares compilaciones por hash.
- El comportamiento de la hora de confianza descrito arriba, y el aviso sobre `secret_memory` para los
  loaders compilados antes de esta corrección.

**Herramientas de publicación.** `scripts/package-pie-assets.py` escribía el `SHA256SUMS` de los assets
con finales de línea CRLF al ejecutarse en Windows, así que `sha256sum -c` fallaba en Linux; ahora
escribe bytes LF en todos los sistemas (lo comprueba `tests/test_pie_packaging.py`).

**Sin cambios:**
- Windows abre el fichero de identidad con `_wfopen`, que sigue un reparse point (H-07, primera mitad).
  Es deliberado y se mantiene: las comprobaciones de tipo y de permisos se ejecutan sobre el fichero
  realmente abierto, y la ruta la decide el administrador.
- Las notas de `clang --analyze` que enumera la auditoría quedan para una revisión aparte.

### Compatibilidad con hostings, loaders portables de Linux y PIE (2026-11-11/12)

IDs HOST-1…6 en `docs/AUDITORIA.md`, Pasada 33; resultados en `TEST-STATUS.md`.

**Correcciones del loader (`extension/`).**
- **Se rechazaba OPcache desactivado por sitio (HOST-1).** Con OPcache activado en `php.ini` y
  desactivado para un directorio, vhost o pool de FPM — el único cambio de OPcache que suele poder hacer
  un cliente de hosting — el hook de compilación de OPcache queda por encima del del loader, y el loader
  lo tomaba por un hook ajeno ("another extension installed a compile hook above Envelock's"), también
  con `allow_opcache=1`. El loader ahora reconoce un hook por encima de él como propio de PHP cuando su
  código está en la misma imagen que la función de arranque de OPcache (o de Phar), y un callback
  posterior al arranque registra si ya había un hook ajeno por encima de él cuando PHP terminó de
  arrancar, así que la excepción no oculta nada. Tests
  `test_opcache_switched_off_after_startup_runs_and_preflight_agrees`,
  `test_opcache_switch_off_does_not_excuse_a_foreign_hook`; el caso del pool de FPM, en
  `scripts/fpm_smoke.py`.
- **El Phar de Debian/Ubuntu hacía que se rechazaran todos los ficheros protegidos (HOST-6).** Allí Phar
  es un módulo compartido que se carga desde `conf.d` después de una línea `extension=` en `php.ini` (la
  instalación documentada), así que su hook quedaba por encima del del loader. Medido en Ubuntu 24.04 con
  su PHP 8.3; corregido con el mismo cambio.
- **La hora de confianza** también carga el paquete de CA del sistema desde las rutas habituales de las
  distribuciones (lo necesitan los loaders portables de Linux, cuyo OpenSSL enlazado dentro no tiene
  carpeta de certificados).
- **`config.m4`** incluye por sí mismo el endurecimiento (stack protector, protección contra stack clash,
  CET, RELRO completo, BIND_NOW, pila no ejecutable), así que una compilación simple con `phpize` — la de
  PIE — también queda endurecida.

**Loaders portables de Linux (HOST-2).** Los loaders de Linux anteriores necesitaban glibc 2.38 y el
OpenSSL 3 del sistema, lo que descartaba Ubuntu 22.04, Debian 12 y toda la familia RHEL 8/9 (la mayoría
de los hostings). `scripts/build-unix.sh` gana `ENVELOCK_OPENSSL_STATIC` (OpenSSL enlazado dentro, con
sus símbolos ocultos; el módulo no debe necesitar `libssl`/`libcrypto` ni exportar nada salvo
`get_module`) y `ENVELOCK_MAX_GLIBC` (rechaza un módulo que necesite una glibc más reciente). Los loaders
precompilados se recompilan así en AlmaLinux 8 con OpenSSL 3.5.9: solo necesitan glibc 2.28+ (medido
GLIBC_2.25) y ningún OpenSSL del sistema. Cada versión de seguridad de OpenSSL supone ahora recompilarlos
(`docs/PLATAFORMAS.md`).

**Loaders de Windows** recompilados con las correcciones (la misma cadena de herramientas que el
2026-11-10).

**Instalación con PIE.** `composer.json` (`envelock/loader`, `type: php-ext`, ruta de compilación
`extension/`, primero el binario precompilado y como alternativa la compilación desde el código fuente,
sin opciones de configure que pudieran exponer el emisor o el ejecutor de bytecode);
`scripts/package-pie-assets.py` empaqueta los loaders precompilados como assets de la Release con los
nombres exactos que espera el código de PIE (comprobados contra `prebuilt/SHA256SUMS`, con el compilador
leído de cada DLL); tests `tests/test_pie_packaging.py`; `docs/HOSTING.md` §4.1–4.2, `docs/BUILDING.md`
§8. Se comprobó una compilación desde el código fuente con PIE 1.5.5 en AlmaLinux 8.

**Documentación y comprobaciones.**
- **Nuevo `docs/HOSTING.md`**: las dependencias nativas del loader tal como se miden en los binarios, lo
  que debe permitir la configuración de PHP del servidor y quién puede cambiarla, lo que hace que el
  loader rechace los ficheros protegidos, lo que permite cada tipo de hosting (VPS, Docker/Kubernetes,
  hosting compartido con panel, WordPress gestionado y PaaS, Windows), PIE y un mensaje para el proveedor
  de hosting.
- **El recomendador de opciones explica cada opción y dice cuándo no está seguro.** Cada opción de
  protección de `pack` está ahora en uno de tres grupos: activar; activar pero **comprobar antes** —
  depende del servidor (`--no-ffi`, `--no-prepend`), de la compilación de PHP y de la configuración al
  empaquetar (`--bytecode`), de si se empaqueta toda la aplicación (`--include-protection`), de nombres
  construidos en tiempo de ejecución (`--obfuscate-methods`), de bibliotecas que leen docblocks
  (`--strip-comments`/`--compact`, nombrando la encontrada en `vendor/`) o del PHP que escribe la
  aplicación (`--sealed`), cada una con el porqué y cómo comprobarlo; o no activar, cada una con su
  motivo (ahora también `--obfuscate-flatten`, `--obfuscate-names` y `--virtualize`, indicando dónde
  *podría* funcionar alguna y cómo probarlo). `recommend_options` devuelve el nuevo mapa `verify`; test
  `test_recommend_explains_every_option_and_says_when_it_is_unsure`.
- **Nuevo `scripts/envelock-preflight.php`**: ejecutado en un servidor de destino (navegador o CLI),
  informa de lo que impediría funcionar al loader allí y de qué fichero de loader usar. Tests
  `test_preflight_accepts_a_configured_loader` y el test de HOST-1 anterior.
- **Corregido:** `prebuilt/README.md` y `docs/PLATAFORMAS.md` decían que los loaders de Linux anteriores
  necesitaban glibc 2.33 (necesitaban 2.38); `README.md` aún decía que el único loader incluido era el de
  Linux PHP 8.4 NTS.
- **Tests:** los tests de OPcache de `tests/test_native.py` se omitían en todos los PHP 8.2–8.4 de
  Windows (la función auxiliar buscaba `php_opcache.dll` en `C:\php\ext`, HOST-3); ahora se ejecutan y
  pasan.
- **CI:** el job de macOS pasó del runner retirado `macos-14` a `macos-15`.
- **Las dos primeras ejecuciones de la CI de GitHub (repositorio privado) — lo que encontraron y las
  correcciones.** La primera ejecución compiló en todas las plataformas y sacó a la luz los problemas de
  lint, de compilación en macOS y de tests en Linux/Windows que se detallan abajo; la segunda, con ellos
  corregidos, dejó solo tres fallos, todos ellos límites del entorno o de la plataforma del arnés de
  tests, no del loader, confirmados reproduciendo el comportamiento del loader en un kernel que permite
  ptrace:
  - **Test antidepurador (`test_o3_a_tracer_attached…`), Linux x86-64 y ARM64.** El test adjunta un
    trazador real a un proceso *separado*; los runners alojados en GitHub restringen ptrace
    (`kernel.yama.ptrace_scope`, sin `CAP_SYS_PTRACE`), así que `PTRACE_SEIZE` devuelve `EPERM` y el
    escenario no se puede montar. Ahora se omite con `EPERM`, como ya hacía con el `EINVAL` de WSL1; el
    propio parser de TracerPid sigue cubierto por `test_o3_tracer_pid_reads_a_real_status_file`, que no
    necesita un trazador vivo.
  - **Consulta de la hora de confianza al arrancar (`test_o8_trusted_time_is_fetched_at_startup`),
    Linux.** El test usa `strace` (que también necesita ptrace) para ver el `connect()` del loader al
    servidor de hora durante el arranque. Con el ptrace restringido de los runners, `strace` no registra
    nada y la traza queda vacía. Se verificó en AlmaLinux 8 que el loader PHP 8.4 NTS publicado entonces
    (`a8ced333…`) sí intenta la conexión — `connect(…, htons(443), 127.0.0.1) = EINPROGRESS` — y que el
    fichero protegido se ejecuta. El test ahora sondea una vez si `strace` puede observar aquí un
    `connect()` conocido y se omite cuando no puede, en lugar de hacer aserciones contra una traza vacía.
  - **Licencia vinculada a máquina en macOS (`test_o8_licence_bound_to_another_machine_is_refused`).** La
    huella de máquina del loader lee fuentes exclusivas de Linux (`/etc/machine-id`, `/sys/class/net`),
    así que en macOS — como en Windows — no informa de ninguna identidad y toda licencia vinculada a
    máquina se rechaza por falta de ella (falla en cerrado). El test ahora espera ese mensaje también en
    macOS. **La vinculación a máquina es una función solo de Linux; una licencia vinculada a una máquina
    no se ejecutará en macOS ni en Windows.**
  - **macOS:** el loader no compilaba. Las capas de bytecode incluidas en el repositorio llamaban a
    `madvise(MADV_DONTDUMP)`, que macOS no tiene. Ahora llaman a una única macro `ENVELOCK_DONTDUMP` de
    `envelock_accel_shim.h`, que no hace nada donde no existe `MADV_DONTDUMP`. Cada llamador conserva su
    número de líneas (`__LINE__` forma parte de los bailouts). Un loader de Linux PHP 8.4 NTS recompilado
    es idéntico byte a byte al que había entonces en `prebuilt/` (`a8ced333…`; todos se recompilaron
    después por las correcciones de la auditoría anteriores). Para Windows el código preprocesado no
    cambia (esa rama nunca llamaba a `madvise`).
  - **Tests que daban por supuesto Linux o Windows:**
    - `_identity_check` ahora solo establece el propietario. macOS rechaza un grupo al que el usuario no
      pertenece.
    - El test del parser de TracerPid solo se ejecuta en Linux, donde existe el parser.
    - El test de colisión de mayúsculas/minúsculas ENC-25 sondea el sistema de ficheros en lugar de
      comprobar `os.name`.
    - El test de la guarda de publicación quita la raíz temporal `/private/var/…` antes de buscar
      `private/`.
  - **`tests/test_virtualize_resolution.py`** ejecutaba `php -n`. En el PHP de Debian/Ubuntu el tokenizer
    es un módulo compartido, así que faltaba (`T_THROW` sin definir). El test ahora lo carga cuando no
    está integrado. El encoder en sí nunca se ejecuta con `-n`.
  - **Lint:** Ruff queda limpio (orden de imports, imports sin usar, una sentencia por línea). Los
    hallazgos de Bandit eran todos intencionados y están anotados con el motivo.
  - **Jobs:**
    - El job de FPM se ejecuta en `ubuntu-24.04`, donde existe `php8.3-fpm`.
    - El job de benchmark compila el loader con el emisor de bytecode que necesita.
    - El job de Windows ejecuta la batería nativa con una identidad desechable creada en el propio job.
      El encoder rechaza por diseño las claves de demostración públicas (ENV-AUD-07).
- **Árbol de la versión:** los 55 ficheros que lista `SHA256SUMS` pero que faltaban en el ZIP completo
  anterior (Makefiles, `configure`, archivos de tests, ficheros `.o` de los Python portables, …) se
  restauraron a partir de los archivos oficiales del proyecto original, y cada uno coincide con su hash
  listado.

### Seguridad — validación nativa en Windows y auditoría adversarial (2026-11-10)

La primera ejecución en un Windows real (Windows 11 x64, PHP oficial para Windows 8.2–8.5 NTS/TS, Visual
Studio Build Tools 2022, `BuildPhpExtension` 1.9.0), seguida de una auditoría hostil en cinco partes
(núcleo del loader; política de licencia/reloj/hora de confianza y la VM; la capa de bytecode; el
encoder; las herramientas) cuyos hallazgos se reprodujeron, corrigieron y volvieron a probar con binarios
nativos. Los IDs son los de `docs/AUDITORIA.md`, Pasada 32, que también enumera lo que queda abierto.

**Núcleo del loader, política y VM (`extension/`).**
- **La vía rápida del manifiesto permitía que un desarrollador de confianza respondiera por el fichero de
  otro (CORE-1, alta, confirmado).** Un manifiesto solo demuestra que su firmante calculó el hash de los
  bytes listados. En un servidor que confía en los desarrolladores A y B, B podía listar el SHA-256 del
  fichero `--include-protection` de A (o de un fichero firmado por una clave que no es de confianza) en
  su propio manifiesto firmado: la caché por worker lo trataba entonces como verificado y atribuido a B,
  así que el código de B cargaba el fichero protegido de A, y se ejecutaba un contenedor que no había
  firmado ninguna clave de confianza. La vía rápida ahora solo se aplica cuando `identity.bin` confía
  exactamente en un desarrollador, y los digests solo se siembran después de validar el manifiesto entero
  (sin sobrescribir nunca una entrada existente). Test
  `test_manifest_fastpath_cannot_reattribute_another_developers_file`.
- **La VM ignoraba `max_execution_time` (POL-3, media, confirmado)**: limpiaba la interrupción de la VM
  sin comprobar `EG(timed_out)`, así que cualquier script podía hacerse inmune al límite de tiempo. Ahora
  llama a `zend_timeout()`. Test `test_vm_honours_max_execution_time`.
- **`__envelock_vm_v2` se podía llamar dinámicamente (POL-4, media, confirmado)**: `$f(...)` y
  `call_user_func('__envelock_vm_v2', ...)` pasaban la barrera de llamada directa, lo que convertía un
  sumidero de llamada dinámica de un argumento en llamadas a funciones arbitrarias. Ahora se rechazan las
  llamadas dinámicas ("Cannot call ... dynamically"). Test `test_vm_entry_refuses_dynamic_calls`.
- **La VM dejaba pasar las referencias de PHP (POL-9, baja, confirmado)**: ahora se desreferencian los
  argumentos (`ZVAL_COPY_DEREF`). Test `test_vm_does_not_alias_reference_arguments`.
- **Hora de confianza** (POL-2): una hora de red que va más de un día por delante del reloj local se
  trata ahora como prueba de un reloj retrasado — se conserva como suelo en memoria (así se rechaza una
  licencia caducada) pero no se guarda — en lugar de descartarse; el handshake TLS ya no comprueba las
  fechas del certificado contra el reloj local sospechoso (`X509_V_FLAG_NO_CHECK_TIME`; el nombre de host
  y la cadena se siguen verificando). Solo código de Linux (la hora de confianza no se compila en
  Windows).
- **Comprobaciones de licencia y de reloj** (POL-7, POL-10, POL-11, POL-12): un reloj que informa de una
  hora ≤ 0 se rechaza cuando la licencia tiene caducidad; las huellas de máquina y de IP usan todas las
  entradas (ordenadas) hasta 256 y rechazan si hay más, exactamente igual que el encoder (antes se
  detenían en 64 en orden de enumeración); las SAPI CLI, phpdbg y embed ignoran `$_SERVER` para la
  vinculación a dominio (una variable de entorno `SERVER_NAME` ya no la satisface); el fichero de estado
  del reloj se rechaza cuando es un enlace duro, un reparse point/enlace simbólico, una FIFO o no es un
  fichero regular, se abre en modo no bloqueante, se actualiza bajo un bloqueo en las compilaciones
  thread-safe y ya no se crea en MINIT (con PHP-FPM, el proceso maestro de root lo creaba con 0600 y los
  workers nunca podían escribirlo). Test `test_o8_clock_state_is_never_written_through_a_hardlink`.
- **Las claves Ed25519 de orden pequeño** en `identity.bin` se rechazan al cargar (también las rechaza el
  encoder, ENC-14). Test `test_identity_with_a_small_order_signing_key_is_refused`.
- **La clave de contenido se borra en todas las rutas de fallo** (CORE-2, baja): `OPENSSL_cleanse` antes
  de cada error fatal en las rutas de fallo del descifrado y de la tabla de la bóveda.
- **Ninguna ruta de la máquina de compilación en los binarios.** `__FILE__` (de `zend_bailout()` y de las
  macros de memoria de OpenSSL) y la ruta absoluta del PDB del enlazador metían en las DLL la carpeta
  TEMP y el nombre de usuario de quien compilaba. El código fuente ahora llama a
  `_zend_bailout("<file>.c", __LINE__)`, `config.w32` compila con `OPENSSL_NO_FILENAMES` y
  `/PDBALTPATH:php_envelock.pdb`, `scripts/build-windows.ps1` rechaza una DLL que incruste la ruta del
  perfil, de TEMP, de compilación o del código fuente, y `scripts/check_bc_layers.py` prohíbe
  `zend_bailout()`/`__FILE__` en las capas de bytecode.
- **`config.w32`**: un `;` en el texto de ayuda de una opción truncaba el `configure.js` generado (el
  extractor de opciones de phpize se detiene ahí), y una compilación thread-safe chocaba con el `#error`
  exclusivo de NTS de la capa de bytecode. Las compilaciones TS ahora compilan sin la capa de bytecode,
  como ya hacía `config.m4`.
- **Modelo de confianza de las licencias documentado, no cambiado (POL-1, POL-5, POL-6).** La aplicación
  de la licencia es una política que fija en `php.ini` el administrador del servidor — el licenciatario
  —, así que no es DRM; el código ya compilado sigue ejecutándose después de la caducidad en workers de
  larga duración; la vinculación a máquina es "media", no "fuerte". MANUAL §14 ahora lo dice.

**Capa de bytecode (`extension/opcache/`, las cuatro versiones) — BC-1 … BC-18, todos corregidos.**
- **BC-1 (crítico, encontrado solo en Windows nativo):** después de que la guarda contra caídas capturase
  un fallo en el deserializador, `EG(bailout)` seguía apuntando a un búfer de salto muerto, así que el
  *siguiente* error fatal de ese proceso lo hacía caer (`0xC0000409`). Ahora cada rechazo restaura el
  estado guardado del motor. Por tanto, la afirmación anterior de que la guarda convertía cualquier
  imagen corrupta en un rechazo limpio era incompleta hasta esta corrección. Test
  `test_fatal_error_after_a_rejected_image_does_not_crash`.
- **BC-2:** un error fatal de PHP durante la instalación (por ejemplo "Cannot redeclare") dejaba armada
  la guarda POSIX; la instalación se ejecuta ahora en un `zend_try` dentro de la guarda, que se desarma
  antes de volver a lanzar el bailout.
- **BC-3, BC-4, BC-5, BC-9, BC-15:** la capa 8.3 había perdido todas las comprobaciones de número de
  elementos; ahora todos los bucles guiados por un contador están acotados en todas las versiones; el
  límite, la base y el modo de reubicación vienen de la cabecera validada, nunca de la imagen; se
  comprueban los invariantes de las tablas hash y se reconstruyen los hashes y las cadenas; se comprueba
  la extensión completa de cada estructura, no solo su inicio.
- **BC-6, BC-8, BC-12, BC-14:** se validan las ranuras de caché de early binding, los índices de handlers
  de opcodes y los tipos de operandos; las cadenas reubicadas ya no conservan flags ni un puntero al mapa
  de nombres de clase tomados de la imagen; las rutas de expresiones constantes de 8.5 ya no llegan a un
  marcador de código inalcanzable.
- **BC-7:** un fallo a mitad de la instalación elimina todas las entradas de funciones y clases que
  apuntan dentro de la imagen, y el búfer se conserva (no se libera) cuando algo todavía puede hacer
  referencia a él.
- **BC-10:** una imagen que llama a una función de una extensión que el servidor no tiene ahora lanza
  "Call to undefined function" en lugar de caerse (no se emiten llamadas internas frameless ni
  especializadas).
- **BC-11:** `scripts/check_bc_layers.py` (también en la CI) falla si una capa pierde una construcción de
  endurecimiento o si los ficheros compartidos divergen entre versiones; `gen_persist.py` se niega a
  sobrescribir una capa endurecida.
- **BC-13:** el filtro SEH solo captura fallos de memoria, de instrucción y aritméticos y el
  desbordamiento de pila (rearmando la página de guarda), no todas las excepciones; en POSIX también se
  tratan SIGFPE y SIGILL; la recursión del deserializador está acotada.
- **BC-16:** la imagen ya no lleva `zend_system_id`, que difiere entre la CLI y CGI/FPM de una misma
  compilación de PHP (la CLI instala un manejador de interrupciones), así que una imagen empaquetada con
  la CLI no se podía cargar con php-cgi ni con FPM. Lleva una identidad de bytecode de Envelock (versión
  de PHP, build id, modelo de datos, tamaños de estructuras, tipo de VM). **Las imágenes emitidas por
  loaders anteriores se rechazan: vuelve a empaquetar los paquetes `--bytecode`.**
- **BC-17, BC-18:** la arena de emisión falla en cerrado cuando se agota; se rechazan los programas de
  más de 4 GiB.

**Encoder (`encoder/envelock.py`) — ENC-1 … ENC-26, todos corregidos.**
- **Secretos en Windows (ENC-1, ENC-4, ENC-5, ENC-6, ENC-13, ENC-24):** cada secreto nuevo se crea con su
  ACL protegida en la propia llamada de creación (sin ventana entre crear y restringir); `server-install`
  funciona en Windows y no deja atrás ninguna identidad legible; los ficheros fuente temporales de
  `--bytecode` son solo para el propietario y se rechaza un enlace bajo la raíz de despliegue; al
  actualizar un fichero de identidad se conservan su ACL explícita y su propietario; la licencia conserva
  la ACL heredada de la carpeta; `ENVELOCK_PASSWORD_FILE` no debe ser legible por otros.
- **`server-install` en POSIX (ENC-2, ENC-12):** `O_NOFOLLOW` y `fchown`/`fchmod` sobre el fichero
  abierto (sin carrera con enlaces simbólicos); la raíz del paquete se crea atravesable (0755).
- **Resolución de programas (ENC-3):** un `--php php` sin ruta solo se busca en las entradas absolutas
  del `PATH`, nunca en la carpeta actual. **Cambio de comportamiento:** ya no se usa un `php.exe` que
  esté en la carpeta actual.
- **Corrección (ENC-7, ENC-8, ENC-10, ENC-25):** `--vault-strings` con ofuscación de miembros mantiene el
  comportamiento; `verify` informa del contenido añadido detrás de un enlace y falla con una carpeta
  ilegible; `--exclude`/`--asset` aceptan `\` y no distinguen mayúsculas de minúsculas en Windows, y
  **una carpeta excluida ahora excluye su contenido**; se rechazan más nombres reservados de Windows y
  colisiones de mayúsculas/minúsculas, y el recorrido del árbol nunca sigue enlaces.
- **Claves y licencias (ENC-11, ENC-14, ENC-17, ENC-18, ENC-19):** el nuevo `owner split-recovery` mueve
  la clave de recuperación a su propio fichero (lo usa `promote-recovery --recovery`); se rechazan las
  claves públicas Ed25519 de orden pequeño; el rechazo del destinatario de demostración compara los
  valores de las claves; los dominios de las licencias se canonicalizan exactamente igual que en el
  loader (IDN como punycode); las huellas de MAC/IP siguen los mismos límites que el loader.
- **Fugas y límites (ENC-15, ENC-16, ENC-21, ENC-22, ENC-26):** se excluyen siempre más dotfiles con
  credenciales; `php -l` lee de stdin (sin fichero temporal en claro); los programas auxiliares de PHP se
  pasan por stdin (la transformación estaba cerca del límite de la línea de comandos de Windows);
  `--virtualize` entrecomilla correctamente la ruta de su compilador y se ejecuta con `memory_limit=-1`.
- **Mensajes (ENC-9, ENC-20, ENC-23):** se documenta que el serial por defecto está en nanosegundos; se
  documenta la estructura de las entradas de la bóveda como `nonce|ciphertext|tag`; se rechazan las
  opciones que se ignoraban en silencio.

**Herramientas — T-1 … T-21 (T-10 documentado).** La guarda de publicación comprueba por completo un
árbol preparado que no es un checkout de git vivo (carpetas de herramientas, `private/`/`build/`/`dist/`
en el nivel superior, ficheros de clave cifrados con cualquier nombre, ficheros UTF-16, `.pyc`), rechaza
un argumento que no es un directorio, encuentra rutas de usuario en todas sus grafías, entiende los
sistemas de ficheros que no distinguen mayúsculas de minúsculas y, con `--require-complete`, informa de
los ficheros listados que faltan en el árbol (T-1, T-4, T-9). El virtualizador resuelve los imports
`use function`/`use const`, indexa las constantes float por sus bits, ya no pliega las conversiones de
float a cadena con la precisión del empaquetador y rechaza las llamadas a las funciones por referencia
del paquete (T-2, T-5, T-8, T-11; T-10, el marco de VM adicional en las trazas, está documentado en
MANUAL §14.4). El asistente nunca ejecuta un PHP desde una carpeta en la que puedan escribir otros
usuarios ni desde la carpeta actual, comprueba si está ocupado antes de cualquier efecto secundario,
pregunta antes de cerrarse a mitad de una operación, mantiene libre el hilo de la interfaz y rechaza
cualquier salto de redirección que no sea HTTPS (T-3, T-12–T-14, T-19). `envelock.cmd` ya no puede
ejecutar un `python.exe` colocado en la carpeta actual (T-6). Paridad de compilación y barreras: sin
recurrir a la capa de bytecode de otra versión menor, `-fvisibility=hidden` en `config.m4`,
`_FORTIFY_SOURCE=3` cuando está disponible, comprobaciones de exportaciones que fallan en cerrado, la
barrera de exposición en Windows, la CI pasa el lint por `gui/` y ejecuta `check_bc_layers.py` (T-7,
T-15–T-18, T-20); `build-gui.sh` ya no afirma que un PyInstaller sin versión fijada no puede afectar a
las claves (T-21, solo el mensaje). `framework-smoke.py` acepta `--php`/`--loader`/`--emitter` y se
ejecuta en Windows.

**Recomendador de opciones (`recommend`, la pestaña Recomendar del asistente), comprobado de extremo a
extremo.** Su comando sugerido se empaquetó tal como se mostraba y se desplegó en aplicaciones reales de
Laravel y Symfony. Corregido:
- Con `--no-ffi` y el `enable_dl = On` integrado de PHP (sin php.ini, o con uno que no lo establece) se
  rechazaban todas las peticiones (0 de 10 rutas de Laravel). `--no-ffi` sigue recomendándose, con el
  php.ini que necesita (`enable_dl = Off`, FFI sin armar — también para la CLI donde FFI está cargado);
  se desactiva para un proyecto que use FFI o `dl()` por sí mismo. `--no-prepend` también indica su
  requisito.
- `--include-protection` se recomendaba para proyectos cuyo script de consola no tiene extensión `.php`
  (`artisan`, `bin/console`), que `pack` deja en claro: `php artisan route:list` se rechazaba. Ahora se
  desactiva, con el motivo, cuando existe un punto de entrada así.
- `vendor/` se analizaba y se habría cifrado, en contra de la estructura documentada: coincidencias de
  terceros (el compilador de Blade tokeniza las plantillas) desactivaban `--bytecode` y
  `--strip-comments`. Si está presente el `vendor/autoload.php` de Composer, ahora recomienda
  `--exclude 'vendor/*'` y analiza solo el código propio del proyecto; las cachés de tiempo de ejecución
  (`bootstrap/cache`, `storage/framework`, `var/cache`) se excluyen y las plantillas Blade
  (`*.blade.php`, que Laravel lee como texto) se mantienen en claro sin desactivar `--bytecode` para el
  resto.
- El comando `--bytecode` sugerido ahora lleva `--bytecode-php` y `--bytecode-loader`, y la recomendación
  indica que el servidor debe ejecutar un PHP no thread-safe y que para empaquetar hace falta una
  compilación con emisor (los loaders de producción no lo tienen); el propio error de `pack` cuando falta
  el emisor dice lo mismo. Se mencionan los números de línea colapsados de `--compact`. El análisis usa
  el mismo recorrido que `pack` (sin enlaces, sin `.git`/`node_modules`).
- Resultado con la nueva recomendación: Laravel 10/10 rutas web y `artisan route:list` (solo difieren los
  números de línea de las closures, por `--compact`), Symfony 7/7 y `bin/console debug:router` idénticos
  a las aplicaciones sin proteger, tanto con el código propio como con la carpeta de la aplicación
  entera. Tests `test_recommend_leaves_composer_vendor_caches_and_blade_templates_in_the_clear`,
  `test_recommend_turns_include_protection_off_for_a_cleartext_console_entry_point`,
  `test_recommend_no_ffi_states_its_php_ini_requirement_and_respects_ffi_users` (fallan con el
  recomendador anterior).

**Correcciones específicas de Windows encontradas en la ejecución nativa.** Rutas no ASCII (ENV-14 solo
estaba corregido a medias: su test siempre se omitía en Windows, porque no podía ejecutarse con Wine): el
fichero de identidad solo se abría cuando su ruta venía de un `php.ini` en UTF-8, mientras que `php -d`
entrega el valor en la página de códigos ANSI y fallaba con "cannot be opened"; el fichero de estado del
reloj usaba el `open()` ANSI y por eso fallaba al revés, con una ruta de un `php.ini` en UTF-8. Todas las
rutas configuradas (identidad, licencia, estado del reloj, manifiesto) pasan ahora por una única
conversión — el UTF-8 válido como UTF-8, todo lo demás como ANSI — y por la API de ficheros de caracteres
anchos. Tests `test_php_identity_path_non_ascii` (que ahora se ejecuta en un Windows real) y
`test_php_non_ascii_identity_and_clock_paths_from_a_utf8_php_ini`. Al ejecutable del asistente le
faltaban imports ocultos (`shlex`, `calendar`, `ctypes.util`, `socket`, `types`) y se detenía al
arrancar; el spec los enumera y un test lo mantiene sincronizado con lo que importa el código
empaquetado. `--e2e` sin carpeta termina con un mensaje de uso en lugar de quedarse parado en un diálogo
de error. La batería de tests nativa ahora reconoce el código de salida de una caída en Windows (Python
informa de `0xC0000005` como número positivo, algo que las comprobaciones antiguas pasaban por alto), ya
no se bloquea con una tubería llena de `php -S` y establece las ACL por SID en lugar de por nombres de
grupo en inglés.

### Seguridad — auditoría interna de endurecimiento (noviembre de 2026)

Una nueva auditoría del código que abarca la frontera de confianza criptográfica, la seguridad de memoria
nativa, licencia/hora, el encoder de Python, la guarda de publicación y la coherencia
documentación↔código. No se encontró ninguna ruptura explotable de la frontera de firma/verificación
antes del descifrado. Corregido, cada cosa con un test de regresión cuando procede:

- **Guarda de publicación (`scripts/check_release.py`).** Ahora **falla ante la presencia** del fichero
  de notas internas (`CONTEXTO-PROYECTO.md`) en cualquier árbol que no sea una copia de trabajo de git
  viva (una entrada de `.gitignore` viaja dentro de la versión y no puede demostrar la ausencia),
  **avisa** cuando falta `forbidden-terms.txt` (en ese caso la comprobación de términos queda
  desactivada), **analiza los ficheros de datos que no son UTF-8** (`.sql`/`.csv`/… ya no se saltan ante
  un error de decodificación — se recurre a Latin-1) y **rechaza los archivos comprimidos** fuera de las
  carpetas bloqueadas por hash (su contenido no se analiza).
- **Honestidad del encoder con `__halt_compiler()`.** Los ficheros que contienen `__halt_compiler()` no
  se pueden reconstruir a partir de tokens y se dejaban pasar sin transformar mientras el manifiesto
  seguía afirmando que se habían aplicado las protecciones. Ahora las pasadas los notifican y el
  manifiesto los registra en `files_not_token_transformed`; el empaquetador avisa cuando uno de esos
  ficheros se distribuiría como código fuente legible (sin `--bytecode`).
- **Deserializador de bytecode — a salvo de caídas ante una imagen mal formada.** Dos capas. (1)
  `script->size` se vuelve a anclar al `mem_size` de la cabecera, que se validó y tiene suma de
  comprobación, así que un tamaño falsificado no puede ampliar el límite de reubicación hasta una
  *escritura* en un desplazamiento arbitrario. (2) Toda la carga (deserializar **e** instalar en el
  motor) se ejecuta bajo una guarda contra caídas — SIGSEGV/SIGBUS en una pila alternativa en POSIX, SEH
  en Windows — que convierte **cualquier** lectura/escritura descontrolada o desbordamiento de pila
  causado por una imagen corrupta en un rechazo limpio (`NULL`, notificado como "image does not match
  this build") en lugar de matar al worker. Un fuzzing diferencial que fuerza cada campo de la estructura
  serializada a un valor hostil produce ahora **cero** caídas en el deserializador (test de regresión
  `test_bytecode_deserializer_never_crashes_on_a_corrupted_image`, mediante un `envelock_bc_load_check`
  solo para tests, condicionado a `ENVELOCK_BCRUN`). La capa de bytecode es solo NTS (ENV-2026-03), así
  que el manejador global del proceso es seguro. Ten en cuenta que esto endurece el *deserializador*;
  ejecutar una imagen corrupta pero firmada es un caso aparte, inherente a la frontera de confianza (un
  firmante de confianza podría distribuir directamente código fuente malicioso), que esto no cambia.
- **Hora de confianza.** Un `Date:` desorbitadamente futuro procedente de una fuente de hora mal
  configurada o comprometida se ignora en lugar de aceptarse y **guardarse** como suelo, lo que antes
  dejaba inservible el despliegue.
- **Detalles menores.** `write_public` deja atravesable un directorio que crea (una licencia pública debe
  poder leerla un usuario de servicio que no sea root); la escritura del estado del reloj rechaza un
  enlace duro colocado (`st_nlink != 1`); `config.w32` replica los flags separados de emisión/ejecución
  de `config.m4` (desaparece la macro muerta `ENVELOCK_BCPOC`); se corrigió la documentación para que
  coincida con el código (inventario real de `prebuilt/`, los flags `--enable-envelock-bc*`, la pestaña
  Recomendar del asistente, manifiesto aplicado por defecto).

**Alcance.** El deserializador está ahora a salvo de caídas ante cualquier imagen mal formada (el fuzzing
anterior). Lo que queda inherentemente fuera del alcance es *ejecutar* una imagen corrupta pero con una
firma válida: ejecutar opcodes elegidos por un atacante no se puede hacer seguro y no necesita ningún
fallo de memoria para causar daño, y quien posee una clave de firma de confianza ya puede distribuir
código fuente PHP arbitrario. La firma Ed25519 sigue siendo la frontera de confianza; el endurecimiento
del deserializador es defensa en profundidad por debajo de ella.

### Seguridad — auditoría externa, segunda pasada (ENV-2026-01..33)

Una segunda auditoría externa independiente del código fuente de 1.0.0 informó de 33 hallazgos (8
críticos, 12 altos, 10 medios, 3 bajos). **Los 33 se reprodujeron en el código y se corrigieron**, cada
uno con un test de regresión que falla sin la corrección; unos pocos elementos de defensa en profundidad
de bajo impacto quedan como residuales documentados. Detalle completo, hallazgo por hallazgo, en
`docs/AUDITORIA-EXTERNA-ENV2026.md`. Lo más destacado:

- **Bytecode a producción.** La superficie de emisión/ejecución está ahora separada tras flags explícitos
  de `./configure` (`--enable-envelock-bcemit` para el empaquetador, `--enable-envelock-bcrun-unsafe`
  para los tests), nunca tras una variable de entorno heredada, con una barrera de `function_exists` en
  tiempo de ejecución en los scripts de compilación, de modo que un loader de servidor nunca pueda
  distribuir el ejecutor de RCE (ENV-02). La capa de bytecode se niega a compilar con ZTS (`#error`;
  `config.m4` compila solo para código fuente en un motor thread-safe) (ENV-03). Los límites de
  punteros/cadenas internadas del deserializador fallan en cerrado (ENV-04); el búfer de la imagen
  descifrada se limpia en caso de error y se mantiene fuera de los volcados de memoria en caso de éxito
  (ENV-09). El recomendador vuelve a ofrecer `--bytecode` para los proyectos compatibles.
- **Loader (C).** La bóveda de literales cifrada ya no se resuelve a través de callbacks internos
  (`array_map`) (ENV-05), ni corrompe `$_SESSION` al apagar (ENV-24). Una licencia vinculada a dominio
  sigue a `SERVER_NAME`, no a una cabecera `Host` falsificable (ENV-06). En un servidor con varios
  desarrolladores, solo se acepta un manifiesto del propio desarrollador del paquete (ENV-25). `--sealed`
  rechaza el PHP plano esté donde esté mientras está activo, no solo bajo el árbol (ENV-28). La mini-VM
  respeta `max_execution_time` y su opcode de llamada aplica la lista de bloqueo de marcos (ENV-07).
  `envelock_trusted_time` ya no es una primitiva de red para el espacio de usuario (ENV-08). La paridad
  de la huella de máquina entre el encoder y el loader se unifica mediante la detección de dispositivos
  físicos, y el parser de licencias falla en cerrado ante campos desconocidos (ENV-30).
- **Encoder / ofuscación.** `--obfuscate-methods` / `--obfuscate-properties` aíslan las clases anónimas
  anidadas (ENV-14/15); `--obfuscate-flatten` resuelve los alias de `use function` y rechaza el HTML en
  línea (ENV-16/29); `--virtualize` pasa solo los parámetros declarados y conserva los números de línea
  (ENV-26); `--vault-strings` falla en cerrado en lugar de distribuir secretos en claro (ENV-29).
- **GUI / scripts.** La instalación del redistribuible de VC++ cierra su ventana TOCTOU y acota la
  extracción del zip (ENV-27); la guarda de publicación puede verificar que el árbol está completo
  (`--require-complete`, ENV-01); `audit-native.sh` analiza estáticamente cada unidad de C con la capa de
  bytecode activada (ENV-33).

*Los anteriores `ENV-AUD-01` (la comprobación de quién llama a `__envelock_lit`) y `ENV-AUD-16` (el
TOCTOU del redistribuible de VC), notificados antes como cerrados, quedan ahora cerrados de verdad con
ENV-05 y ENV-27 respectivamente.*

Añadido (opcional):

- **Empaquetado como bytecode (O1), `--bytecode`.** Cada fichero se distribuye como un `zend_op_array`
  precompilado y serializado (bit de formato 6), cifrado y firmado como cualquier paquete. El loader lo
  deserializa en el sitio; el compilador nunca ve el código fuente, así que en el proceso no hay código
  fuente descifrado que interceptar — lo que cierra la principal debilidad de root leyendo la memoria. La
  imagen lleva `zend_system_id` (desde el 2026-11-10, en su lugar, una identidad de bytecode de Envelock,
  BC-16) y solo se ejecuta en la compilación exacta de PHP que la produjo (falla en cerrado). La capa de
  bytecode se incluye en el repositorio por versión menor de PHP bajo `extension/opcache/<ver>/`
  (persistencia de OPcache adaptada; generador `extension/opcache/gen_persist.py`) y es **opcional**: un
  loader compilado sin una capa para su versión ejecuta paquetes de código fuente y rechaza un fichero de
  bytecode en tiempo de ejecución. Necesita `--deploy-root` (las rutas son constantes de tiempo de
  compilación grabadas en la imagen). Incompatible con `--vault-strings`. Se proporcionan capas por
  versión para **PHP 8.2, 8.3, 8.4 y 8.5** (`extension/opcache/php8{2,3,4,5}/`). *Verificado:* el ciclo
  completo de bytecode compila y pasa en las cuatro (13/13 en cada una); la batería nativa completa en
  8.3.6 — el único PHP de aquí con el tokenizer — da 983 superados / 0 fallidos / 9 omitidos, incluida la
  combinación ofuscación AST→bytecode. Se resolvieron dos diferencias entre versiones:
  `get_class_name_map_ptr` devuelve `uint32_t` en 8.3 pero `void` en 8.2/8.4/8.5, y 8.5 dividió el
  cargador de SHM en una variante `_ex` (que el generador descarta, como el resto de la ruta de SHM).
  *Pendiente:* la combinación AST→bytecode en 8.2/8.5 (su tokenizer no está en este entorno; verificar en
  la CI).
- **Bóveda de literales cifrada (O7), mediante `--vault-strings`.** La tabla de literales ahora está
  cifrada en reposo dentro del texto en claro (bit de formato 7, activado junto con el bit 5); cada
  literal se descifra solo cuando se lee y se borra al final de la petición, en lugar de quedar toda la
  tabla descifrada durante la petición. Límite honesto: quien pueda descifrar el contenedor puede seguir
  desenvolviendo la clave de datos.
- **Ofuscación AST global (O6):** `--obfuscate-names` (clases/interfaces/traits/enums/constantes),
  `--obfuscate-names-ast` (código con namespaces), `--obfuscate-names-allow KIND:FQN` (lista blanca,
  mantiene a salvo los frameworks), `--obfuscate-methods`, `--obfuscate-properties`, `--obfuscate-flow`
  (rama muerta opaca), `--obfuscate-flatten` (experimental, aplanamiento del flujo de control). El
  renombrado público solo se activa a petición. *Verificado:* fuzzer diferencial, 0 divergencias;
  funcional en PHP 8.3.
- **Manejo endurecido de secretos (O2):** el texto en claro transitorio y las claves se guardan en
  `memfd_secret` (Linux ≥5.14), con `mlock`+`MADV_DONTDUMP` como alternativa, fuera de `/proc/pid/mem` y
  de los volcados de memoria.
- **Autocomprobación contra el re-hook (O3):** el loader verifica su propio hook de `compile_file`,
  vigila si hay un `zend_ast_process`/observador ajeno y `TracerPid`, con un modo paranoico opcional que
  se niega a ejecutar bajo observación.
- **Licencias de despliegue (O8):** `licence issue` (caducidad, dominio, IP, huella de máquina),
  `licence machine-id`/`host-id`, protección contra el retraso del reloj y una comprobación opcional en
  línea de la hora de confianza sobre TLS con verificación completa del certificado y del nombre de host.
- **Vía rápida del manifiesto en arranque en frío** (introducida como opcional; **ahora activa por
  defecto con `--enforce-manifest`** — consulta "Corregido y cambiado" más abajo):
  `envelock.manifest_fastpath=1`, para paquetes `--enforce-manifest`. La firma única del manifiesto
  firmado sustituye a la Ed25519 propia de cada fichero en la primera carga (el manifiesto ya lleva un
  SHA-256 de confianza de cada fichero), y se siembra en la caché de verificados por worker. Medido: se
  eliminan ~130 µs/fichero de la latencia de la primera petición (paquete de 120 ficheros: 24.5 ms → 9.0
  ms en frío). Falla en cerrado: los bytes alterados no están en el conjunto y pasan por la verificación
  completa por fichero, que entonces falla; un manifiesto incorrecto o ausente se rechaza y no siembra
  nada. Se distribuye desactivada por defecto; el cambio en la ruta de verificación se revisó de forma
  independiente (veredicto: correcto). Consulta `docs/RENDIMIENTO.md`.
- **Instalación de la identidad con propietario root (O5):** `recipient server-install`/`export-identity`
  colocan el fichero de identidad secreto como `root:root 0400`, de modo que el usuario del pool no puede
  leer la clave mientras que el proceso maestro de FPM sí; el loader acepta `0400` y la propiedad de
  root.

Experimental / solo de laboratorio:

- **Mini-VM de opcodes (O4):** `--virtualize FUNCION` + `--virtualize-loader` + `--unsafe-vm-laboratory`.
  Una VM de pila real para funciones de nivel superior marcadas. En cuarentena tras el flag unsafe y
  documentada como no apta para producción; consulta `docs/MANUAL.md` §14.4.

Corregido (auditoría profunda del código, 7 de noviembre):

- **CRÍTICO — las funciones de espacio de usuario de la prueba de concepto de bytecode ya no se compilan
  en ningún loader de servidor.** `envelock_bc_emit`/`envelock_bc_run` eran funciones auxiliares de PoC
  del trabajo de bytecode; `envelock_bc_run` deserializaba bytes proporcionados por quien llamaba a
  través del deserializador de OPcache (ejecución de código arbitrario desde cualquier PHP que pudiera
  llamarla). Ahora están condicionadas a un flag de compilación `ENVELOCK_BCPOC`
  (`config.m4`/`config.w32`): un loader de producción se compila **sin** él, y solo lo activan la batería
  de tests y la pasada de bytecode del encoder. Verificado: los cinco loaders de producción de Linux
  exportan cero símbolos `envelock_*` y no contienen ninguna de las dos funciones ni como símbolo ni como
  cadena.
- **MEDIO — el estado del modo sellado pasa de ser por petición a ser por worker.** El conjunto de raíces
  selladas y su barrera de `eval()`/PHP plano viven ahora en una `HashTable` por worker en los globales
  del módulo en lugar de en la tabla por petición, así que la barrera ya no depende del orden local de la
  petición.

Corregido y cambiado (ronda de la auditoría externa, 8 de noviembre):

- **La consulta de hora de confianza de O8 al arrancar no hacía nada (reproducido).** MINIT leía el flag
  de licencia presente antes de cargar la licencia, así que la consulta de hora HTTPS por worker nunca se
  ejecutaba y nunca se establecía el suelo de hora del arranque; y la comprobación del suelo estaba
  anidada bajo `envelock.clock_state`, así que borrar el fichero de estado la desactivaba. MINIT ahora
  carga el estado del reloj y la licencia antes del bloque de hora de confianza, y el suelo de red se
  aplica exista o no un fichero de estado. Test de regresión `test_o8_trusted_time_is_fetched_at_startup`
  (mediante strace: se intenta un connect al arrancar; ninguno sin la corrección).
- **`scripts/audit-native.sh` (job `fuzz` de la CI) fallaba nada más empezar.** Empaquetaba el corpus de
  fuzzing de demostración con la clave owner de demostración pública, que `pack_tree` rechaza, y no
  copiaba las cabeceras locales de la extensión para el análisis independiente con clang. Ambas cosas
  corregidas; el script auxiliar termina y la campaña de libFuzzer se ejecuta.
- **`envelock.manifest_fastpath` ahora está activo por defecto con `--enforce-manifest`** (era opcional,
  desactivado por defecto). La firma del manifiesto de ese paquete se verifica de todos modos en cada
  petición para aplicarlo, así que sembrar con él la caché de verificados por worker no añade ninguna
  confianza nueva; reduce la latencia de la primera petición unas 5× (medido: ~127 → ~24 µs/fichero).
  `envelock.manifest_fastpath=0` fuerza la verificación por fichero. Revisado de nuevo de forma
  independiente.
- **Matriz de opciones medida en los cuatro CMS; hallazgo de docblocks en PrestaShop + corrección de
  preflight (9 de noviembre).** Los flags opcionales de ofuscación/endurecimiento se miden ahora en los
  cuatro CMS (página de inicio empaquetada, servida a través del loader y comparada byte a byte con la
  versión en claro tras normalizar los tokens por petición). **Joomla 5.2.2**: todo el conjunto de
  endurecimiento se combina con un resultado idéntico byte a byte, incluidos `--strip-comments`,
  `--compact` y `--sealed` (con la lista de permitidos `envelock.sealed_cleartext`); solo
  `--obfuscate-properties` lo rompe (autoloader de Composer). **PrestaShop 9**: conjunto seguro ✅, pero
  `--strip-comments`/`--compact` lo rompen — sus presenters del front office (`AbstractLazyArray`) leen
  en tiempo de ejecución los docblocks `@arrayAccess` de sus propios métodos mediante `getDocComment()`,
  y esos dos flags los eliminan (en silencio: HTTP 200, falta la sección de productos). No es un fallo de
  Envelock (el compactador emite PHP válido; la pérdida es semántica), pero `preflight` no lo detectaba.
  **Corregido:** `preflight` ganó la categoría `reads-own-docblock` (`getDocComment(`), y `pack` ahora
  muestra un WARNING activo cuando `--strip-comments`/`--compact` se combina con un árbol sensible a los
  comentarios. Test de regresión `test_preflight_flags_reads_own_docblock`. La tabla completa y el
  conjunto seguro universal corregido, en `docs/DEPLOYING-APPS.md`; detalles en `docs/AUDITORIA.md`
  Pasada 29.
- **Autoauditoría: corregida la elusión por el límite de prefijo de sealed_cleartext, añadida una guía de
  decisión de opciones (9 de noviembre).** Una nueva pasada de "intenta romperlo" encontró un fallo real,
  introducido por el propio proyecto: la lista de permitidos `envelock.sealed_cleartext` comparaba las
  rutas permitidas como un **simple prefijo de cadena sin comprobar el límite de la ruta**, así que
  permitir `/app/cache` también permitía un hermano `/app/cacheEVIL.php` — con `--sealed`, eso dejaba que
  un atacante capaz de escribir ese hermano ejecutase PHP plano dentro del árbol sellado (falla en
  abierto). Corregido exigiendo que el prefijo termine en un separador de ruta; test de regresión
  `test_php_sealed_cleartext_allowlist_respects_path_boundary` (antes de la corrección se ejecutaba un
  hermano). Se recompilaron los cinco loaders de Linux. Verificado como correcto sin cambios: el orden
  firma antes de descifrar/deserializar en las rutas de código fuente y de bytecode, los límites del
  parser de la bóveda y las demás comparaciones de prefijos de ruta (seguras ante fallos o con
  comprobación de límite). Nuevo fuzzing: la criptografía del contenedor con libFuzzer+ASan+UBSan (2
  millones de ejecuciones, limpio) y el fuzzer diferencial del ofuscador (1426 programas, 0
  divergencias). Se añadió a `docs/DEPLOYING-APPS.md` una guía de decisión — ventajas, costes y cuándo
  usar/evitar cada opción, con perfiles máximo/equilibrado/mínimo a partir de las mediciones en los
  cuatro CMS. Consulta `docs/AUDITORIA.md` Pasada 30.
- **Recomendador de opciones; autoauditoría más dura; binarios de Windows recompilados (9 de
  noviembre).** Nuevo comando **`envelock recommend --source <dir>`** (y una pestaña **Recomendar** en el
  asistente): analiza el proyecto y recomienda la protección más fuerte que sea *segura para él*,
  activando el endurecimiento cuya compatibilidad se ha medido y desactivando solo lo que rompería el
  proyecto — quita `--strip-comments`/`--compact` cuando el árbol lee sus propios docblocks, quita
  `--sealed` cuando el árbol usa `eval()`, y nunca activa automáticamente `--obfuscate-properties` ni
  `--vault-strings` para todo el árbol; enumera los ficheros que conviene mantener en claro y muestra un
  comando `pack` listo para usar. Conservador por construcción (basado en la matriz de los cuatro CMS).
  Una pasada de auditoría más dura (fuzzing de 5 millones de ejecuciones, el loader validado en los cinco
  motores incl. ZTS, nuevos tests de estrés de truncado / inversión de bytes / reutilización de workers)
  no encontró ningún fallo nuevo. Se recompilaron las **8 DLL de Windows** a partir del código fuente
  actual con la corrección del límite de sealed_cleartext, y se recompilaron los dos **ejecutables del
  asistente** con el recomendador (el `--selftest` del `.exe` de Windows pasa con Wine). Nativos
  **975/0/10**, Python **486/5**. Consulta `docs/AUDITORIA.md` Pasada 31.
- **`pack` escribe por defecto el manifiesto de ejecución firmado** (antes era opcional con
  `--enforce-manifest`). Todo paquete nuevo obtiene ahora detección de borrados al cargar y la vía rápida
  de ~5×; `--no-manifest` lo desactiva, y la casilla de la GUI está marcada por defecto. El valor por
  defecto de la API `pack_tree` no cambia (`enforce_manifest=False`); solo cambió el valor por defecto de
  la CLI/GUI.
- **Loader de Windows, con la capa de bytecode (O1).** Los módulos nativos se portaron a la cadena de
  herramientas MSVC/Windows: includes POSIX sueltos protegidos con guardas, el `noinline` de la VM
  escrito de forma portable, la búsqueda del nombre de host sin depender de Winsock y el `"php_config.h"`
  de la capa de bytecode por versión protegido (`#ifndef PHP_WIN32`). Las 8 DLL (8.2–8.5 × NTS/TS)
  compilan con la capa de bytecode; el ciclo completo de bytecode está verificado con Wine en 8.4 y 8.5
  NTS. Consulta `docs/AUDITORIA.md` Pasada 18 y `docs/PLATAFORMAS.md`. El código fuente para macOS es
  portable (POSIX + `__APPLE__`), validado por la CI / un Mac real.
- **Autoglobales armados cuando se carga una imagen de bytecode (corrección para aplicaciones reales).**
  Una función cuyo primer uso de un autoglobal en una petición venía de una imagen `--bytecode` lo veía
  como `null`: un fichero compilado normalmente arma `$_SERVER`/`$_GET`/… la primera vez que el
  compilador encuentra cada uno, y un op_array deserializado se saltaba ese paso.
  `envelock_bc_load_image` ahora arma el conjunto estándar al cargar, la misma restauración que hace
  OPcache a partir de `ping_auto_globals_mask` (en las cuatro capas por versión). Encontrado ejecutando
  WordPress de extremo a extremo: `wp_fix_server_vars()` hace `array_merge($defaults, $_SERVER)`. Test de
  regresión con el servidor integrado; batería nativa 963/0/10.
- **Validación de extremo a extremo en WordPress (núcleo completo del CMS).** El núcleo completo (2086
  ficheros PHP) se cifró y se sirvió, tanto con cifrado del código fuente como en bytecode, y produjo una
  salida idéntica byte a byte a la de la referencia sin cifrar (página de inicio de 80867 B en tres
  peticiones, inicio de sesión y una ruta de escritura/lectura en la base de datos). Esto fijó la receta
  que ahora está en `docs/DEPLOYING-APPS.md`: distribuir los `.php` cifrados **más todos los assets sin
  cifrar** (css/js/json/imágenes), dejar el fichero de configuración fuera del paquete, ejecutar el
  loader con OPcache desactivado (o en su lista negra) y — para bytecode — compilar en la ruta de
  despliegue (`deploy_root`). El loader de Linux `php-8.3-nts` se recompiló **endurecido** (mediante
  `scripts/build-unix.sh`: visibilidad oculta + símbolos eliminados, cero símbolos `envelock_*`
  exportados) con la corrección; los demás loaders precompilados llevan el mismo cambio en el código
  fuente y están pendientes de recompilarse en la CI.
- **Más CMS validados de extremo a extremo.** **Joomla 6.2.0** (5902 ficheros PHP) se cifra y se sirve de
  forma idéntica byte a byte a su referencia, tanto en modo de cifrado del código fuente como en modo
  bytecode. **PrestaShop 8.2.8** (16716 ficheros) se cifra y se ejecuta, pero sacó a la luz un límite
  real documentado en `docs/DEPLOYING-APPS.md`: el código que lee su propio código fuente en tiempo de
  ejecución (el autoloader de PrestaShop que tokeniza — se resuelve desplegando el `class_index.php`
  pregenerado — y las anotaciones de Doctrine — excluye esas clases o usa atributos de PHP 8). **Drupal**
  necesita Composer y en este entorno no hay conexión; aplazado. Consulta `docs/AUDITORIA.md` Pasada 20.
- **Nuevo comando `preflight`: una comprobación de compatibilidad.** `envelock preflight --source <dir>`
  analiza estáticamente un árbol en busca de código que lea su PROPIO código fuente en tiempo de
  ejecución — tokenizadores de código fuente/mapas de clases (`token_get_all`), lectores de cabeceras
  (`get_file_data`), autolectura (`highlight_file`, `file_get_contents(__FILE__)`) y anotaciones en
  docblocks de Doctrine/Symfony —, los patrones que se rompen tras el cifrado, e informa de cada uno con
  una solución (excluir el fichero, distribuir el artefacto pregenerado o usar atributos de PHP 8). Es de
  solo lectura, solo se ejecuta en el encoder en la máquina del desarrollador, nunca ejecuta el código
  analizado y nunca cambia lo que se cifra o se excluye, así que no añade nada al paquete ni al runtime y
  no puede debilitar la protección. `--strict` sale con un código distinto de cero si encuentra algo
  (para la CI); `--json` para salida legible por máquinas. `pack` ahora remite a él para el código de
  terceros/frameworks. Validado con los árboles reales: señala el autoloader tokenizador de PrestaShop y
  sus anotaciones ORM, y los lectores de cabeceras de WordPress.
- **Compatibilidad con Doctrine validada (sin cambios en tiempo de ejecución ni concesiones de
  seguridad).** El límite de las anotaciones de PrestaShop se resolvió con el `doctrine/annotations`
  real: el mapeo de una entidad cifrada se lee correctamente, bien mediante atributos de PHP 8
  (reflexión), bien mediante una caché de metadatos pregenerada (calentada en claro y desplegada sin modo
  debug) — verificado, con un control sin caché que demuestra que el código fuente nunca se lee. El
  loader sigue sin acoplarse a Doctrine; la receta está en `docs/DEPLOYING-APPS.md` §7 y `preflight`
  remite a ella. Consulta `docs/AUDITORIA.md` Pasada 21.

- **Corregido: el emisor de bytecode se caía con una clase de miles de métodos.** La arena de emisión es
  un mapeo bump fijo dimensionado de antemano (la capa no tiene una pasada de cálculo al estilo de
  OPcache); se dimensionaba solo a partir del op_array **principal**, así que una clase con pocos opcodes
  de nivel superior pero miles de op_arrays de métodos (un fichero de ~138 KB / 2000 métodos) dejaba la
  arena corta y el emisor escribía más allá del mapeo y provocaba un segfault. La arena se dimensiona
  ahora a partir del script completo — op_array principal, cada función global y cada método de cada
  clase — con un margen de 2× (en las cuatro capas por versión). Test de regresión con 2000 métodos;
  verificado el ciclo completo del fichero grande. Solo se veía afectado el emisor del lado de
  empaquetado (el loader del servidor no emite); batería nativa 964/0/10.
- **Revisadas las recomendaciones de rendimiento (dos informes externos de benchmark).** Se confirmaron
  las palancas ya existentes (vía rápida del manifiesto activa por defecto, cifrar solo el código de
  negocio + lista negra de OPcache, quitar comentarios, workers de FPM de larga duración) y que el
  bytecode es anti-root, no una aceleración (es más lento, lo que coincide con la medición del propio
  proyecto). Se añadieron a `docs/RENDIMIENTO.md` las dos novedades aplicables: **agrupar** el código
  propio en menos ficheros protegidos (medido −96 % con 240 métodos), y la nota de que
  `opcache.blacklist_filename` debe establecerse en el **proceso maestro de FPM**, no solo por pool.
  Consulta `docs/AUDITORIA.md` Pasada 22.

- **La emisión de bytecode ahora escala a árboles grandes (por lotes).** `_bytecode_pass` emitía todos
  los ficheros en un solo proceso PHP, que acumulaba cada op_array compilado y se quedaba sin memoria con
  decenas de miles de ficheros (un árbol completo de Drupal o PrestaShop). Ahora emite en lotes de
  `BYTECODE_BATCH` (500) ficheros por proceso — cada proceso libera su memoria al salir — y eleva
  `memory_limit` durante el paso de compilación, de modo que un lote queda acotado por su tamaño, no por
  la configuración del equipo. Cada fichero se compila de forma independiente, así que la salida no
  cambia. Verificado con 14000 ficheros (antes, un solo proceso se quedaba sin memoria); test de
  regresión a lo largo de varios lotes; batería nativa 966/0/10. Esto desbloquea `--bytecode` en árboles
  grandes de terceros.

Corregido y cambiado (auditoría profunda del código + validación de bytecode, 9 de noviembre):

- **Dimensionado de la arena de emisión de bytecode — corrección de gravedad alta.** Nueve ficheros de
  Drupal (tablas de juegos de caracteres de polyfill-iconv, fixtures de migrate, la baseline de PHPStan)
  hacían caer el emisor (`rc=139`): la arena bump fija se dimensionaba con una heurística que contaba el
  *número* de literales/ops pero no los *bytes* de los arrays/cadenas literales grandes, del AST de
  expresiones constantes ni de los property hooks de PHP 8.4/8.5, así que el escritor se pasaba del mapeo
  — una sobrescritura silenciosa del heap en las rutas de hash, agravada por una reubicación al crecer
  que dejaba colgando los punteros absolutos ya escritos (use-after-munmap). La arena tiene ahora un
  mínimo de `source_size * 32` (una cota correcta para todo byte derivado del código fuente), se elimina
  la reubicación al crecer (falla en cerrado) y una **página de guarda** `PROT_NONE` al final convierte
  cualquier desbordamiento residual en un fallo determinista en lugar de en corrupción. Aplicado a las
  cuatro capas por versión (`php82/83/84/85`). Los 13637 ficheros de Drupal y los 34138 de PrestaShop se
  emiten ahora sin ninguna caída; test de regresión
  `test_bytecode_emitter_handles_large_constant_arrays`. Consulta `docs/AUDITORIA.md` Pasada 25.
- **Drupal 11 validado de extremo a extremo en bytecode.** El árbol completo empaquetado con `--bytecode`
  y servido por el loader de producción endurecido se renderiza de forma idéntica byte a byte a la
  referencia en claro. La emisión de bytecode de PrestaShop 9 se validó en el 100 % de sus ficheros.
  Batería nativa **966/0/10**, batería de Python **474/5**.
- **Separación de dominios del nonce de envoltura de la bóveda (endurecimiento).** La clave de contenido
  cifra los ficheros con nonces de contador y además envuelve la clave de datos de la bóveda de cada
  fichero con un nonce aleatorio; el nonce de envoltura se fuerza ahora a la mitad con el bit superior a
  uno, de modo que los dos espacios de nonces bajo esa clave son demostrablemente disjuntos. Sin cambios
  en el loader; el formato no cambia. Test `test_vault_key_nonce_is_domain_separated`.
- **Los ficheros fuente temporales de `--bytecode` se crean con `0600`/`O_EXCL`.** Los ficheros fuente en
  claro que hay en disco durante el paso de compilación ya no son legibles por todos. Test
  `test_bytecode_temp_sources_are_owner_only`.
- **Endurecimiento de la compilación/publicación.** `build-unix.sh`: los `CFLAGS`/`LDFLAGS` heredados ya
  no anulan el endurecimiento (orden corregido), y una barrera posterior a la compilación falla si el
  módulo exporta algún símbolo `envelock_*`/`bc_emit`/`bc_run`. `build-static-php.sh`: ahora compila con
  el conjunto completo de endurecimiento, incl. `-fvisibility=hidden`, y la misma barrera de símbolos.
  `build-windows.ps1`: copia el árbol `extension/` completo en lugar de una lista desfasada de 6 ficheros
  que no podía compilar el código fuente actual. Consulta `docs/AUDITORIA.md` Pasada 26.

Corregido (dos auditorías externas del ZIP de código fuente, reproducidas y corregidas, 9 de noviembre):

- **Anti-rollback, dos fallos reales (alta).** Un `envelock.clock_tolerance` negativo (lo establece el
  administrador, con signo) se convertía en un `uint64` enorme y desactivaba en silencio la comprobación
  del reloj retrasado — ahora se acota (NU-01). Y la limitación de escrituras de la marca de agua medía
  el avance a partir del valor en memoria, no del valor en disco, así que un worker de larga duración que
  avanzaba a pasos pequeños nunca reescribía el fichero y un reinicio perdía el avance — ahora se mide a
  partir del registro en disco (ENV-01). Ambos llevan un test de regresión nativo.
- **Robustez de la entrega y del almacenamiento.** El `pack` de la GUI rechaza que no coincidan en número
  los destinatarios y las contraseñas en lugar de truncar en silencio (ENV-02); los mínimos por proyecto
  se indexan por `(project, developer)`, de modo que un desarrollador no puede sobrescribir los de otro
  con un id de proyecto compartido (ENV-03); la limpieza de `--bytecode` borra solo los directorios que
  creó, nunca un `deploy_root` preexistente (ENV-04); el serial por defecto de pack está en nanosegundos,
  no en segundos enteros (ENV-05).
- **Endurecimiento de secretos y huellas.** La comprobación de 0600 del fichero de contraseña se ejecuta
  sobre el descriptor abierto (`fstat`, sin TOCTOU con enlaces simbólicos) y `bounded_read` usa
  `O_CLOEXEC` (NU-02/07); `secret_write` fuerza a 0700 una carpeta de secretos preexistente (NU-04); el
  análisis de credenciales de los assets se ejecuta sobre todos los assets, no solo sobre una lista fija
  de extensiones (NU-05); la huella de IP del encoder enumera ahora con `getifaddrs`, igual que el loader
  en equipos con varias IP (NU-03); se eliminó una rama muerta de `host_domain()` (NU-06). Se documentan
  los límites de DNS/lectura de `trusted_time` y la distinción entre verify y el manifiesto binario
  (ENV-06 y la nota operativa de la segunda pasada). Nativos 968/0/10, Python 481/5. Consulta
  `docs/AUDITORIA.md` Pasada 27.

Añadido (compatibilidad de opciones con los CMS + WordPress FSE, 9 de noviembre):

- **Medido qué flags de ofuscación/endurecimiento mantienen idéntico el renderizado de un CMS real**
  (Drupal 11 y WordPress), con una tabla por opción en `docs/DEPLOYING-APPS.md`. El conjunto seguro
  (strip-comments, compact, encode-strings, obfuscate locals, obfuscate-flow, obfuscate-methods,
  include-protection, no-ffi, no-prepend) se renderiza idéntico byte a byte en ambos;
  `--obfuscate-properties` y `--sealed` rompen un CMS, y `--include-protection` es en realidad compatible
  (corregida la indicación anterior).
- **Temas de bloques (FSE) de WordPress:** un tema FSE cifrado se renderizaba vacío porque WordPress lee
  la cabecera de cada `patterns/*.php` con `get_file_data()` (el texto del fichero) para registrar los
  patrones de bloques. Mantén en claro los patrones del tema
  (`--exclude 'wp-content/themes/*/patterns/*'`); `preflight` ahora los señala (`wp-file-header`). No es
  un fallo de la criptografía ni del loader — es de la misma clase que las anotaciones de Doctrine.
  Consulta `docs/AUDITORIA.md` Pasada 28.

Esta versión adopta y verifica una continuación independiente del proyecto; consulta `docs/AUDITORIA.md`
(Pasadas 15–28) para las revisiones y la verificación por objetivo, y `docs/VERIFICACION.md` para los
recuentos.

## 1.0.0 — 2026-11-02 (correcciones de la auditoría de seguridad)

Correcciones de tres auditorías externas, cada una reproducida en el código antes de aplicarla (consulta `docs/AUDITORIA.md`, Pasada 14). Cada corrección lleva un test que falla sin ella; los elementos de Windows se probaron con Wine.

### Seguridad

- **Anti-rollback vinculado al desarrollador (ENV-AUD-14).** Un mínimo por proyecto registra ahora el desarrollador que lo estableció y el loader lo aplica solo a los paquetes firmados por ese mismo desarrollador, así que en un servidor que confía en varios desarrolladores uno no puede dejar inservible el proyecto de otro. El formato de identidad sube a `ENVLKID3` (entradas de mínimo de 56 bytes, `developer_pub | project | serial`); el fichero antiguo `ENVLKID2` se sigue leyendo y se reescribe al nuevo formato en el siguiente `minimum set`.
- **La protección de includes abarca las claves principal y de recuperación de un desarrollador (ENV-AUD-17).** Un paquete queda vinculado al desarrollador, no a la ranura de firmante concreta, así que un hotfix firmado después de `promote-recovery` sigue siendo "su propia aplicación".
- **Árbol sellado: corregido el include con `../`, el enlace simbólico se sigue rechazando (ENV-AUD-04).** La ruta solicitada se normaliza léxicamente (sin acceso al sistema de ficheros y sin seguir enlaces simbólicos), de modo que un `include '../plain.php'` legítimo que se resuelve fuera del árbol se ejecuta, mientras que un enlace simbólico dentro del árbol hacia PHP plano externo se sigue rechazando.
- **Manifiesto de ejecución en rutas UNC/largas (ENV-AUD-18).** Las aplicaciones `--enforce-manifest` alojadas en un recurso compartido (`\\server\share\…`) o en una ruta de longitud extendida ahora funcionan; el fichero de identidad mantiene el rechazo de UNC (contiene claves privadas). La reafirmación por petición de que el proceso no es volcable ya no usa un `static int` expuesto a carreras con ZTS.
- **Actualizaciones de identidad en Windows (A2/A3, validado con Wine).** Actualizar una identidad cuya DACL no concede `DELETE` al usuario actual ya no falla con `WinError 5`; la petición de la contraseña de la clave usa `GetConsoleMode`, de modo que un `NUL` redirigido falla en cerrado en lugar de quedarse colgado.
- **Asistente/GUI (ENV-AUD-16).** `promote-recovery` en la GUI siempre ofrece cifrar el nuevo fichero owner y solo escribe en claro con una confirmación explícita; el redistribuible de Visual C++ se verifica y se lanza en un único proceso de PowerShell (sin TOCTOU) con un RDN de Microsoft anclado, el EKU de Code Signing y una raíz de Microsoft.

### Encoder / CLI

- `pack --recipient` acepta una clave pública **o tu propio `recipient.json`** (se deriva su parte pública); un recipient cifrado se rechaza con un mensaje que indica qué hacer (ENV-AUD-16).
- `pack` muestra un aviso informativo cuando todas las capas opcionales de endurecimiento están desactivadas (solo cifrado base + firma); los valores por defecto no cambian (ENV-AUD-15).
- `inspect` informa del desarrollador vinculado a cada mínimo.

### Herramientas / tests

- El test de símbolos de los binarios precompilados se omite en un árbol de código fuente sin `prebuilt/`; `bandit` analiza `fuzz_obfuscator.py`; los comentarios `# nosec` usan la forma `# nosec <id> # reason` (ENV-AUD-19). La herramienta de compilación PyInstaller se fija por hash cuando hay un lock por sistema operativo.

### No aplicado (descartado al no reproducirse)

- ENV-AUD-05 (exfiltración de la bóveda) — falso: un fichero plano que llama a `__envelock_lit` obtiene su propia bóveda (vacía). ENV-AUD-19.3 (falta documentación) — falso: `docs/MANUAL.md` y `docs/BUILDING.md` existen. ENV-AUD-15.2 (rechazar ante `zend_observer`/APM) — impediría que el código protegido se ejecutase bajo la monitorización estándar de producción; en su lugar, se documenta como límite conocido en `docs/SEGURIDAD.md`.

## 1.0.0 — 2026-10-24

Primera versión pública.

### Criptografía (formato v2 `ENVLK02`)

- Modelo **asimétrico por destinatario**: la clave de contenido se envuelve con X25519 + HKDF-SHA256 + AES-256-GCM para cada destinatario; Ed25519 firma. Solo descifra quien posee la clave privada X25519. Tener el motor público o las claves de otra persona no abre los paquetes destinados a otros.
- Una clave de contenido aleatoria nueva de 256 bits por cada `pack`; nonces derivados por contador dentro de cada paquete (sin colisiones bajo una misma clave).
- La derivación del KEM (`info` de HKDF) y el AAD de la envoltura autentican el dominio de uso, la versión, el proyecto, la release, la clave efímera y la clave del destinatario: una entrada no es válida para otro destinatario ni para otra release.
- **Anti-downgrade**: el loader solo acepta `ENVLK02`/versión 2 y rechaza el anterior `ENVLK01`; el número mágico y la versión están dentro de la región firmada.

- Cada fichero lleva su **ruta relativa** (firmada, en el AAD): solo se ejecuta desde una ubicación que termine en esa ruta, así que los ficheros no se pueden renombrar ni intercambiar dentro de un paquete. En una misma petición, todos los ficheros protegidos bajo la carpeta de un paquete deben compartir proyecto y release (ningún fichero colado desde otra release).
- Cada paquete lleva un **serial** firmado (por defecto, la hora del `pack` — en nanosegundos desde epoch desde ENV-05 — o `--serial`); un **mínimo** por proyecto en el fichero de identidad rechaza las versiones anteriores (`minimum set`).
- **Flags** de cabecera: `pack --include-protection` (los ficheros protegidos solo se ejecutan como punto de entrada o cuando hay un fichero protegido del mismo proyecto en la pila de llamadas; otro script no puede cargarlos) y `pack --no-prepend` (rechaza `auto_prepend_file`/`auto_append_file`).

### Confianza y gestión de claves

- **Binario genérico**: el loader no incrusta ningún secreto. La identidad del servidor (clave privada X25519 + firmante de confianza) se lee de un fichero de identidad externo al que apunta la directiva `envelock.identity` de `php.ini`. En POSIX ese fichero se rechaza si lo pueden leer el grupo u otros o si su propietario no es el usuario del proceso.
- **Varias identidades por servidor**: el fichero de identidad es un conjunto (hasta 64); un único módulo sirve varios proyectos desde carpetas distintas con claves distintas.
- **Almacén de confianza por instalación** (`ENVLKID3`; consulta la entrada del 2026-11-02 para el cambio de formato): separa las claves de destinatario de los desarrolladores de confianza; `developer_id = SHA256(public key)`; **clave de recuperación** opcional (`init-owner --with-recovery`) para rotar un firmante comprometido sin recompilar ni actualizar antes los servidores. Los firmantes de confianza se configuran por separado y nunca se toman del paquete; la confianza es global por instalación.

### CLI del encoder

- `init-owner` / `init-recipient` (alias `keygen owner|recipient`), `export-public`, `export-identity`.
- Rotación de claves: `owner new-recovery` (añade o reemplaza la clave de recuperación), `owner promote-recovery` (principal robada: la clave de recuperación pasa a ser la principal; sus paquetes ya se ejecutan en todos los servidores), `export-developer` (descriptor público), `developer set` / `developer remove` y `recipient remove` sobre los ficheros de identidad del servidor. Los comandos de ficheros de identidad muestran los desarrolladores de confianza antes y después, se niegan a quitar el último desarrollador o recipient, conservan el propietario y la ACL del fichero en Windows (copiados antes de escribir ninguna clave) y te recuerdan reiniciar PHP. Una clave de recuperación de confianza nunca se cambia en silencio: `developer set` necesita `--remove-recovery` para quitar una, y `recipient add` rechaza un owner cuya clave de recuperación sea distinta. `owner new-recovery` conserva la contraseña del fichero y cifra un fichero sin cifrar salvo con `--no-encrypt`. `inspect` muestra las claves públicas de recuperación de confianza.
- `recipient add` para crear/ampliar el almacén de confianza del servidor de forma incremental y atómica.
- `pack --recipient` (repetible; el modo personal empaqueta para tu propia clave).
- `inspect` muestra los metadatos **no secretos** de un paquete, un fichero de identidad o una configuración (nunca claves privadas).
- Configuraciones privadas **cifradas por defecto** con scrypt + AES-GCM (sin cifrar solo con un `--no-encrypt` explícito, que avisa); `ENVELOCK_PASSWORD_FILE` para uso no interactivo; el encoder se ejecuta con `umask 0077`.

### Convivencia con OPcache

- Los ficheros protegidos se **rechazan por defecto** (falla en cerrado) cuando la caché SHM de OPcache está activa. Activarlo expresamente con `envelock.allow_opcache=1` más `opcache.blacklist_filename` sobre el árbol protegido permite ejecutarlos sin que se cacheen (medido), mientras el resto de la aplicación aprovecha OPcache.
- `opcache.file_cache` / `file_cache_only` / la precarga se **rechazan siempre** (persisten opcodes descifrados). Las mediciones mostraron que OPcache vuelve a imponer el hook de compilación más externo en cada petición, así que un loader no puede saltárselo; la lista negra es el mecanismo fiable.

### Asistente gráfico

- Una ventana multiplataforma (Tkinter), en español o en inglés, que cubre todo el flujo (claves, identidad del servidor, rotación de claves, mínimos por proyecto, varios destinatarios y empaquetado). Reutiliza el encoder a través de una capa fina, probada por separado, y no hace criptografía propia. Se ejecuta desde el código fuente (`gui/envelock_gui.py`) o como ejecutable autónomo compilado con PyInstaller (`scripts/build-gui.sh`), que incluye Python y `cryptography`, así que el usuario final no instala nada. Los campos muestran el tipo de fichero esperado y filtran el diálogo de búsqueda, sugieren nombres de fichero, avisan cuando un fichero es del tipo equivocado (owner frente a recipient, una clave pública donde se espera una privada), sugieren la carpeta de salida y aceptan una existente vacía, ajustan el tamaño de la ventana a su contenido y nunca recurren a una petición en el terminal (una aplicación con ventanas no tiene consola). Encuentra una CLI de PHP 8 para las opciones de quitar comentarios y de ofuscación (PATH, WampServer, XAMPP, Laragon, ...), te deja buscar `php.exe`, lo comprueba antes de empezar y lo ejecuta sin ventana de consola. Cuando no hay ninguno, en Windows ofrece descargar el PHP 8 oficial (NTS x64) de php.net, verificando su SHA-256 contra el índice oficial y extrayéndolo de forma segura junto al asistente (o en la carpeta del usuario si esa está protegida), e instalar el runtime de Visual C++ de Microsoft cuando PHP lo necesita (solo se ejecuta si su firma Authenticode es válida y de Microsoft); en Linux/macOS muestra el comando de instalación para el sistema. La pestaña *Identidad del servidor* también puede quitar un recipient (por su clave pública) o un desarrollador (por id). `docs/ASSISTANT.md` explica cada pestaña y da el comando equivalente de cada botón.

### Seguridad, compilación y verificación

- Análisis estático limpio (Clang analyzer, bandit, ruff, compilación estricta con `-Wconversion`/`-Werror`); ejercitador con ASan/UBSan de gcc del núcleo en C sin errores.
- Endurecimiento del binario: stack-protector-strong, stack-clash-protection, Intel CET, visibilidad oculta, `_FORTIFY_SOURCE=2`, format-security, RELRO/NOW, noexecstack, separate-code; los flags se concatenan, un `CFLAGS` heredado no los descarta.
- Búferes de Zend reservados antes de descifrar (no queda texto en claro sin borrar en un bailout por falta de memoria); todo el material de clave intermedio se borra con `OPENSSL_cleanse`.
- `scripts/check_release.py`: guarda de publicación que rechaza material privado (identidades, claves, contraseñas), binarios compilados fuera de `prebuilt/` (y de los fuentes originales bloqueados por hash en `third_party/`), datos personales/del servidor o marcas de atribución.
- `docs/reports/` regenerado ejecutando las herramientas (`scripts/regen-reports.sh`, con los hashes del código fuente en `targets.json`). El rendimiento medido por fichero está documentado en `docs/VERIFICACION.md`.
- Revisado de forma independiente en cada cambio importante. Una segunda auditoría completa e independiente no encontró problemas críticos ni altos y sí dos medios, ambos corregidos con tests de regresión:
  - Las directivas de OPcache se interpretan ahora como booleanos exactamente igual que lo hace OPcache: antes, un `"On"` entre comillas en `php.ini` podía ocultar un OPcache activado y dejar que se cachearan opcodes descifrados sin haberlo activado expresamente.
  - `pack` detecta ahora los secretos por su contenido además de por su nombre: los ficheros de identidad (`ENVLKID2`), los descriptores de claves y las claves privadas PEM ya no se pueden copiar como assets con otro nombre o extensión.
- Windows: el loader comprueba ahora el fichero de identidad con una lista de permitidos (propietario y entradas de acceso limitados a la cuenta de servicio de PHP, SYSTEM, Administrators y OWNER RIGHTS) y rechaza cualquier otra cosa, como Users, Everyone u otro grupo de aplicaciones de IIS; consulta el ejemplo de `icacls` del manual.
- Un fichero de identidad rechazado se notifica con su motivo (aviso al arrancar y error de compilación) en lugar de con un genérico "no identity configured".
- Carga más rápida: la firma se verifica una vez por include y cada par de claves de destinatario una vez al arrancar (sobrecoste por fichero medido: −42 %).
- Corregido: con OPcache cargado pero sin cachear en la CLI (`opcache.enable=1`, `opcache.enable_cli=0`, los valores por defecto de serie y siempre el caso en PHP 8.5), se rechazaban los scripts protegidos ejecutados desde la línea de comandos (tareas cron, comandos de consola). El loader decide ahora exactamente igual que OPcache.
- Encoder: rechaza las uniones (junctions) de Windows y cualquier cosa cuya ruta real salga del árbol de código fuente; un JSON muy anidado da un error en lugar de un traceback.
- Una tercera revisión completa no encontró problemas críticos ni altos; se corrigieron sus hallazgos medios: el propietario documentado del fichero de identidad (debe ser el usuario que arranca PHP, p. ej. root para el proceso maestro de PHP-FPM, no el usuario del pool — lo que además es más seguro, porque así los workers no pueden leer las claves), la nota que faltaba de que los cambios de identidad requieren reiniciar PHP, y las ACL de Windows que se perdían cuando el encoder reescribía el fichero de identidad. Además: escrituras duraderas (fsync) de los ficheros de claves, una FIFO como fichero de identidad ya no bloquea el arranque de PHP, la guarda de publicación ya no pasa sin comprobar nada en árboles preparados bajo `release/` (y analiza la carpeta `private/` propia de una aplicación; también detecta ficheros de identidad por su contenido y valores `recovery_private`), y varias discrepancias entre documentación y código.
- Memoria medida y documentada (`docs/VERIFICACION.md`, *Memoria medida*): el loader no añade memoria de PHP ni tiene fugas; OPcache no cachea los ficheros protegidos, así que los proyectos grandes deberían cifrar solo su propio código y dimensionar `memory_limit`/PHP-FPM en consecuencia (secciones 14 y 19 del MANUAL).
- Menos memoria, sin conservar código descifrado entre peticiones: cada fichero protegido se descifra en el sitio dentro del búfer en el que PHP lo leyó y se entrega directamente al compilador, así que nunca está dos veces en memoria (pico de RSS para un fichero de 11.4 MB: 72.6 → 50.8 MB; un fichero plano necesita 46.9 MB). Las claves de los paquetes y las firmas verificadas se cachean por worker (solo claves, nunca código).
- Endurecimiento: el código descifrado se compila a través del handle de fichero original (sin un nuevo handle por nombre de fichero que otro hook de compilación pudiera volver a abrir, descartando el búfer descifrado sin borrarlo), y el búfer se borra justo después de compilar.
- `pack --strip-comments` (`--php`): elimina los comentarios y docblocks antes de cifrar, conservando los números de línea y rechazando los ficheros que dejan de analizarse correctamente; PHP ya no guarda esos docblocks en memoria (−25 % de memoria de PHP en un proyecto con muchos docblocks). No apto para código que lee docblocks en tiempo de ejecución.
- `pack --obfuscate`: las variables locales dentro de funciones con nombre y métodos reciben nombres cortos; los parámetros, propiedades, funciones, clases y constantes conservan los suyos, y las funciones que usan nombres en tiempo de ejecución o tienen ámbitos anidados se dejan sin tocar.
- `pack --compact`: reduce cada secuencia de espacios en blanco y cada comentario a un solo espacio antes de cifrar (elimina la sangría, las líneas en blanco y los comentarios). Nunca une dos tokens, así que el comportamiento no cambia, pero no se conservan los números de línea. También en el asistente gráfico.
- `pack --encode-strings`: reescribe los literales de cadena como escapes de bytes `\xNN` antes de cifrar (mismo valor, así que el comportamiento y los números de línea no cambian), ocultando el SQL, los mensajes y las rutas legibles que sobreviven a la ofuscación. Las cadenas interpoladas y heredoc se dejan como están. Aumenta el tamaño de los ficheros con muchas cadenas (~4× los bytes de las cadenas). También en el asistente gráfico.
- `pack --obfuscate-methods`: renombra los métodos privados a los que solo se llega mediante `$this->`/`self::`/`static::`. Un método se omite si su nombre se usa dinámicamente, sobre otro objeto, como identificador suelto, como propiedad/constante o en un literal de cadena; una clase con acceso dinámico a miembros o con `__call` se omite entera. El comportamiento y los números de línea no cambian, pero una llamada dinámica que el análisis no pueda ver se rompería, así que prueba el paquete. Los métodos públicos, protegidos y mágicos nunca se renombran. También en el asistente gráfico.
- `pack --obfuscate` ahora también renombra las variables locales **dentro de closures y funciones flecha** (antes esas funciones se omitían); una variable capturada se renombra igual dentro y fuera, y todos los parámetros conservan su nombre, así que el comportamiento no cambia.
- `pack --obfuscate-properties` (**ALTO RIESGO**, opcional): renombra las propiedades privadas de instancia que solo se usan como `$this->name`. Rompe los objetos serializados antes de la ofuscación (`serialize`, sesiones, cachés), así que las clases que serializan o usan `get_object_vars`/Reflection/accesores mágicos, y cualquier nombre usado en otro sitio o dinámicamente, se dejan sin tocar; prueba el paquete. Las propiedades públicas y protegidas nunca se renombran. También en el asistente gráfico.
- `pack --manifest` y el nuevo comando `verify`: un `envelock-manifest` firmado de todo el árbol permite comprobar si en un paquete desplegado hay un fichero borrado, añadido, modificado o intercambiado (`verify --package DIR --developer dev.pub.json`). Es una comprobación que ejecutas tú, no la aplica el loader; solo necesita el descriptor público de desarrollador/owner y no contiene secretos.
- Los ficheros protegidos fallan en cerrado cuando se está usando una extensión de depuración (Xdebug, VLD, uopz, runkit7) o la SAPI phpdbg, salvo con `envelock.allow_debuggers=1`.
- Dependencias: locks universales fijados por hash (`requirements.lock`, `requirements-dev.lock`) que la CI usa con `--require-hashes`; checkouts sin credenciales persistidas.

### Plataformas y CI

- Soporte declarado: PHP 8.2–8.5 NTS. Verificado en Linux x86-64 con PHP 8.2, 8.3, 8.4 y 8.5 (batería de tests completa en cada uno, más peticiones reales a PHP-FPM con y sin OPcache) y una campaña local de libFuzzer.
- Workflow de CI: matriz PHP 8.2–8.5 en Linux/macOS/Windows más Linux ARM64, una campaña de libFuzzer, un test real de PHP-FPM (`scripts/fpm_smoke.py`), jobs de análisis estático y de guarda de publicación, y artefactos DEMO con SHA256SUMS. Se ejecuta en GitHub.
- Los binarios de Windows, macOS y ARM64 solo se compilan y prueban en la CI; no se han ejecutado en el entorno de desarrollo (la comprobación de ACL de Windows se compiló para Windows y se ejercitó parcialmente con Wine).

### Repositorio autocontenido

- `third_party/`: el código fuente de todas las bibliotecas externas — cryptography 50.0.2 con sus 32 crates de Rust incluidos (compila sin conexión), cffi 2.1.1, pycparser 3.11/3.12, typing_extensions 4.16.0 y OpenSSL 4.0.3 — a partir de los archivos oficiales (con el SHA-256 registrado), eliminando solo los ficheros que nombran productos de IA (enumerados en `third_party/README.md`).
- `prebuilt/`: loaders de Linux x86-64 para PHP 8.2, 8.3, 8.4 (NTS y ZTS) y 8.5; loaders de Windows x64 para PHP 8.2–8.5, NTS y TS, compilados desde Linux con el compilador de Microsoft bajo Wine (`scripts/build-windows-wine.sh`); los ejecutables del asistente para Linux y Windows; cada loader probado con la batería nativa (los de Windows con PHP para Windows bajo Wine); y los wheels oficiales de cryptography/cffi/pycparser/typing_extensions para Windows x64, Linux x86-64/ARM64 y macOS Apple silicon (Python 3.10–3.14), todos listados en `prebuilt/SHA256SUMS`. No hay loader de macOS (necesita un Mac; `docs/PLATAFORMAS.md` explica cómo compilarlo, la excepción de Gatekeeper y la firma/notarización con una cuenta de desarrollador).
- Los tests nativos se adaptan al PHP con el que se ejecutan (un PHP de Windows bajo Wine desde un equipo Linux): mensajes de permisos, carga de OPcache por nombre, rutas de Windows para `opcache.file_cache` y el test de rutas que no distinguen mayúsculas de minúsculas.
- **Python portable** (`prebuilt/python/`): las compilaciones oficiales independientes de CPython 3.13.15 para Windows x64, Linux x86-64/ARM64 (glibc 2.28+) y macOS Apple silicon, comprobadas contra sus hashes publicados, con cryptography, cffi y pycparser instalados; los lanzadores `envelock` (Linux/macOS, también Git Bash/MSYS/Cygwin; sigue enlaces y explica los casos de musl, 32 bits o glibc anterior a 2.28) y `envelock.cmd` (Windows) de la raíz ejecutan el encoder con él, así que los comandos funcionan nada más clonar. Cada carpeta lleva los textos de licencia de las bibliotecas compiladas en ella (`licenses/`), listadas con versiones y enlaces al código fuente en `prebuilt/README.md`. El código fuente de CPython está en `third_party/cpython-3.13.15/`; las bibliotecas compiladas en esas builds se referencian con versiones y enlaces.
- `docs/BUILDING.md`: cómo compilar el loader, OpenSSL, cryptography/cffi/pycparser y los ejecutables del asistente (Linux, macOS, Windows y Windows bajo Wine) y cómo se monta el Python portable, indicando lo que se ejecutó.
- La guarda de publicación bloquea `prebuilt/` y `third_party/` con un `SHA256SUMS` que lista todos los ficheros (se rechazan los ficheros no listados o modificados: salidas de compilación, sustituciones, conversiones de fin de línea); detecta los ficheros compilados por su contenido además de por su nombre y los rechaza fuera de esas carpetas; en ambas sigue rechazando los ficheros de clave/identidad de Envelock (third_party), los valores de claves privadas, los términos prohibidos (palabras completas, en cualquier codificación de texto; no se buscan en datos binarios) y los enlaces a sesiones de IA, pero no los correos de los autores originales, las claves de test ni los créditos de coautores humanos; allí se rechazan los enlaces simbólicos; en `prebuilt/` cada área contiene solo su tipo de fichero (loaders, wheels) y ninguna clave, contraseña, copia de seguridad ni log. Cada contenido distinto se busca una sola vez (los Python portables comparten la mayoría de los ficheros). Ahora también se analizan los formatos de informes y scripts (`.xml`, `.cmd`, `.bat`, `.spec`, `.lock`, `.html`, `.rst`), y la comprobación de atribución no nombra ningún producto (busca el formato de los enlaces de sesión).
- `scripts/regen-reports.sh` escribe los informes con rutas relativas al repositorio y se niega a terminar si algún informe no pasa la guarda de publicación (un informe JUnit anterior llevaba las rutas absolutas de esta máquina en los mensajes de omisión; los ids de los tests ya no incrustan los secretos falsos que usan).
- `prebuilt/.gitattributes` (`* -text`), como `third_party/`: sin él, un viaje de ida y vuelta por git alteraba ~1250 ficheros de los Python portables. Los `.gitignore` de ambas carpetas vuelven a ignorar los ficheros de clave/identidad/contraseña de Envelock; `CONTEXTO-PROYECTO.md` (notas internas) está ignorado por git. `third_party/.gitattributes` impide que git convierta los finales de línea (rompería las sumas de comprobación de los crates incluidos). `tests/test_prebuilt.py` comprueba ambas listas y ejecuta el loader que corresponde al PHP local.
- `scripts/fetch_wheels.py` descarga los wheels a partir del lock, evaluando los marcadores para cada Python de destino (esto añadió typing_extensions 4.16.0, que cryptography necesita en Python 3.10, a `prebuilt/` y `third_party/`).
- Corregido: el ejecutable del asistente de Windows hacía que el PHP que ejecuta (para *Quitar comentarios* / *Ofuscar*) cargase el runtime de Visual C++ propio del ejecutable, más antiguo, así que un PHP compilado con uno más reciente se negaba a arrancar ("VCRUNTIME140.dll 14.29 is not compatible with this PHP build linked with 14.44"). El ejecutable ahora restaura la ruta de búsqueda de bibliotecas del sistema antes de iniciar otros programas (`SetDllDirectoryW(NULL)` en Windows, `LD_LIBRARY_PATH` en Linux, como documenta PyInstaller), y se compila con CPython 3.13.15, que incluye el runtime 14.44. `--e2e` puede ejecutar un PHP concreto (`ENVELOCK_E2E_PHP`).
- `docs/MANUAL.md` §11: Apache en Windows paso a paso (WampServer, XAMPP).
- `scripts/build-gui.sh` instala cryptography desde `prebuilt/` (sin conexión, tras comprobar los hashes; el lock en musl) o desde el lock fijado por hash, y un PyInstaller con versión fijada, en lugar de las últimas versiones sin fijar.

### Corregido

- La protección de includes (`pack --include-protection`) rechazaba incluso el punto de entrada solicitado directamente con el `mod_php` de Apache y con el servidor web integrado. El loader reconocía el script de entrada solo a través de `file_handle->primary_script`, que las SAPI CLI y CGI/FPM establecen pero `mod_php` y el servidor integrado no, así que el primer fichero protegido de una petición se trataba como un include ilegítimo (`include protection: it can only be loaded by its own application`). El loader ahora acepta además el fichero que la SAPI ejecuta como script principal de la petición (`SG(request_info).path_translated`, comparado como rutas reales resueltas), de modo que la protección de includes funciona con todas las SAPI. Un fichero que no es el script principal de la petición y al que no se llama desde código protegido del mismo proyecto se sigue rechazando, así que la protección no se debilita. Lo cubre `test_php_include_protection_entry_under_web_sapi`, que sirve el paquete mediante el servidor integrado (una SAPI que, como `mod_php`, no establece `primary_script`) y falla sin la corrección; verificado con los loaders de Linux (PHP 8.2–8.5) y los loaders de Windows bajo Wine.

### Revisión de seguridad (auditorías independientes)

Se reprodujo en el código una revisión externa de 1.0.0; solo se aplicó lo que se reprodujo, cada cosa con un test que falla sin ella.

- **La protección de includes se podía eludir con un stream wrapper de usuario** que falsificaba la ruta del fichero compilado haciéndola pasar por la del script principal, de modo que un fichero incluido parecía el punto de entrada. La alternativa del punto de entrada exige ahora además que no se esté ejecutando ningún marco de usuario, así que solo cumple los requisitos la entrada real.
- **Protección de includes entre desarrolladores:** con varios desarrolladores de confianza en un mismo fichero de identidad, uno podía empaquetar un contenedor con el id de proyecto de otro (firmado con su propia clave de confianza) y cargar los ficheros protegidos de ese proyecto. El desarrollador verificador queda ahora vinculado al seguimiento por fichero, así que un contenedor debe compartir tanto el proyecto como el desarrollador firmante para contar como "su propia aplicación".
- **La caché de memoria compartida de OPcache ahora se autocomprueba:** con `envelock.allow_opcache=1` pero un `opcache.blacklist_filename` ausente o incorrecto, el loader detecta que OPcache está a punto de cachear el fichero (`ZEND_COMPILE_IGNORE_OTHER_FILES`) y falla en cerrado en la primera petición, en lugar de cachear en silencio opcodes descifrados.
- **`zend.multibyte`** (un INI por directorio / por usuario) hace ahora que los ficheros protegidos fallen en cerrado: sus filtros de codificación son una vía de análisis léxico ambigua para el código protegido.
- **Corrección del ofuscador:** `new readonly class` y `new #[Attr] class` se reconocen como ámbitos de clase (sus propiedades públicas ya no se renombran como si fueran locales); se sigue el alias `use function compact as …`; y un fichero que usa `__halt_compiler()` se deja pasar sin tocar (se perdían sus datos finales).
- **El análisis de assets** rechaza más ficheros de PHP legible y de secretos: PHP detectado también en el texto decodificado (plantillas UTF-16, etiquetas cortas `<?`), más extensiones de PHP (`.php5/.php7/.phps/.phar/.ctp`) y bases de datos / credenciales locales (`.sqlite/.sql/.htpasswd/.ppk`).
- **Los ficheros secretos de Windows** recién creados (identidad, descriptores de claves) reciben una ACL protegida (SYSTEM, Administrators, el usuario que los crea) en lugar de heredar los permisos de la carpeta; si falla, el fichero se elimina y el comando te pide que eleves privilegios.
- **Endurecimiento de memoria opcional** (`envelock.harden_memory=1`): las claves privadas cargadas se bloquean en RAM y se excluyen de los volcados, y el proceso se marca como no volcable.
- Correcciones menores: se valida la cabecera antes de reservar memoria en `open_alloc` (sin reservas grandes para una entrada truncada); se rechaza una clave de recuperación igual al firmante principal; la longitud de la contraseña en la GUI cuenta caracteres, no bytes UTF-8; `/CETCOMPAT` en los loaders de Windows; el loader de Linux se distribuye legible por todos (0644).

### Revisión de seguridad (segunda ronda)

Se reprodujo en el código otra revisión externa; de nuevo solo se aplicó lo que se reprodujo, cada cosa con un test que fallaba (comprobado por mutación).

- **La compilación endurecida podía distribuir en silencio un módulo sin endurecer:** en GCC ≥ 14, `-Werror=format-security` sin `-Wformat` es un error fatal que abortaba la compilación endurecida y se recurría a un módulo simple (que exportaba su API interna `envelock_*`). Ahora se establece `-Wformat` en Unix, y la compilación con el SDK de Windows (`config.w32`) aplica los mismos flags de endurecimiento que la compilación con Wine. Un test comprueba que los loaders de Linux incluidos en el repositorio no exportan ningún símbolo `envelock_*`.
- **El endurecimiento de memoria ahora está activo por defecto** (`envelock.harden_memory=1`) y se vuelve a aplicar después del arranque (`RINIT`), así que sobrevive a un worker que renuncia a privilegios; también se bloquean las claves de contenido por fichero en caché, no solo la identidad. Establece `envelock.harden_memory=0` para permitir un profiler o un volcado de memoria.
- **La detección de depuradores/hooks de compilación** se amplía a más extensiones de instrumentación (xhprof, tideways, ddtrace, spx, pcov, blackfire, memprof) y a cualquier hook de `zend_ast_process` registrado.
- **`pack` rechaza las claves de demostración PÚBLICAS** (sus mitades privadas están publicadas) salvo que se indique `--allow-demo` para pruebas.
- Correcciones menores: `parse_package` da un error limpio ante una ruta incrustada que no es UTF-8 o no es relativa; la salida del paquete tiene permisos deterministas (directorios `0755`, ficheros `0644`) sea cual sea el umask; el directorio padre de un secreto se crea con `0700`; la longitud de la contraseña en la CLI cuenta caracteres (igual que la GUI); el lanzador `./envelock` sale con `2` y con indicaciones cuando no hay ningún Python portable.
- **Documentación:** `envelock.identity` es `PHP_INI_SYSTEM`, así que un `php_admin_value[envelock.identity]` por pool se ignora (se lee una vez al arrancar); el manual indica ahora que se use un fichero de identidad con varias entradas o procesos maestros de FPM separados.

### Revisión de seguridad (tercera ronda)

Otra pasada reprodujo los hallazgos restantes de los informes externos y buscó defectos nuevos; solo se corrigieron los fallos reproducidos, cada uno con un test que fallaba.

- **Ruta de la identidad en Windows:** el loader abría el fichero de identidad con `fopen()`, que lee el valor de `php.ini` en la página de códigos ANSI y falla con cualquier ruta no ASCII (p. ej. el nombre de una carpeta con tildes). Ahora lo abre a través de la API de caracteres anchos (`MultiByteToWideChar(CP_UTF8)` + `_wfopen`), de modo que funciona una ruta de identidad en UTF-8, y rechaza los espacios de nombres UNC y de dispositivo (`\\server\share`, `\\?\`, `\\.\`): la identidad debe ser un fichero local con control de acceso.
- `envelock.cmd` sale con `2` y con indicaciones cuando falta el Python portable, igual que el lanzador `./envelock`.
- Revisado y considerado correcto (sin cambios): los límites del núcleo criptográfico (ningún descifrado fuera de límites; AddressSanitizer/UndefinedBehaviorSanitizer limpios), el rechazo de enlaces simbólicos y de colisiones Unicode del encoder, las cachés de firmas y de claves de contenido (la firma se verifica antes de cada descifrado), los límites de tamaño del almacén de identidades y el esquema de nonces por paquete.

### Auditoría completa del código (31 de octubre)

Se reprodujo y corrigió una revisión independiente de todo el código (loader en C, encoder en Python, GUI, scripts). El loader en C no tuvo hallazgos altos ni medios.

- **Ofuscación frente a traits (corregido; cambiaba el comportamiento):** `--obfuscate-methods` y `--obfuscate-properties` podían renombrar un miembro privado al que llama un método de un **trait** de la misma clase (el cuerpo del trait está fuera de los tokens de la clase, así que la llamada quedaba colgando — un error fatal, o una lectura silenciosa de `null`, en tiempo de ejecución). Ahora ninguna de las dos pasadas toca una clase que hace `use` de un trait.
- Nuevo **fuzzer diferencial** `scripts/fuzz_obfuscator.py`: genera muchos programas PHP deterministas (clases, traits, closures, miembros privados, cadenas), transforma cada uno con una combinación aleatoria de flags y ejecuta los programas original y transformado para confirmar que se comportan igual. Integrado en la batería de tests; detecta automáticamente las transformaciones que cambian el comportamiento (como el caso de los traits).
- La guarda de publicación (`check_release.py`) analiza ahora el **contenido de todos los ficheros no binarios, sea cual sea su extensión** (antes solo una lista fija de extensiones de texto), así que también se detecta un secreto, un correo real, una IP o una ruta de usuario en un `.sql`/`.csv`/`.conf`/...
- Correcciones menores: el manifiesto firmado/`verify` ganó una batería de tests completa; `verify` lee los ficheros con el lector acotado endurecido (sin seguir enlaces simbólicos, con límite de tamaño); una transformación de PHP que agota el tiempo informa con un error limpio en lugar de un traceback; `--obfuscate-properties` deja totalmente intactas las declaraciones de varias propiedades (`private $a = 1, $b = 2;`). Se corrigió la nota del ofuscador sobre llamadas dinámicas (PHP prohíbe llamar a `compact`/`extract`/`get_defined_vars` a través de una variable).

### Bloqueo de la vía de lectura de memoria mediante FFI/`dl()` (31 de octubre)

- Nuevo flag de cabecera y `pack --no-ffi` (también en el asistente gráfico): un paquete creado con él se niega a cargarse mientras FFI o `dl()` sean accesibles desde PHP, lo que cierra una vía por la que código que se ejecute en el mismo proceso podría leer de la memoria el código fuente descifrado. FFI cuenta como accesible cuando su extensión está cargada y `ffi.enable` está en On (o `ffi.enable=preload` en la CLI, que siempre activa FFI); `dl()` cuenta cuando `enable_dl` está activado. La comprobación es estrictamente **opcional** y por paquete, así que nunca afecta a los paquetes existentes; para ejecutar un paquete `--no-ffi`, establece `ffi.enable=0` y `enable_dl=0` (o quita la extensión `ffi`). La aplica el loader en todas las plataformas (verificado de forma nativa en Linux y con Wine en Windows) con un test de regresión que falla si se elimina la comprobación.

### Árbol sellado: rechaza el PHP plano bajo él y `eval()` (1 de noviembre)

- Nuevo flag de cabecera y `pack --sealed` (también en el asistente gráfico): una vez que se ha cargado en una petición un fichero protegido del paquete, el loader se niega a compilar cualquier `.php` plano (sin cifrar) cuya ruta esté bajo la carpeta del paquete — así un script legible inyectado o colado no puede ejecutarse dentro de la pila de llamadas protegida y leer el código descifrado — y rechaza `eval()` (y cualquier compilación de cadenas en tiempo de ejecución, mediante un hook de `zend_compile_string`) durante el resto de la petición. Estrictamente **opcional** y por paquete: un paquete creado sin él no se ve afectado, el PHP plano fuera de la carpeta sellada sigue funcionando y no tiene ningún coste hasta que se carga un paquete sellado. Depende del orden (el árbol se marca como sellado cuando se compila el primer fichero protegido), así que se combina con `--include-protection` y un punto de entrada protegido. Lo aplica el loader en todas las plataformas (verificado de forma nativa en Linux y con Wine en las ocho DLL de Windows, NTS y TS) con tests de regresión que fallan si se elimina cualquiera de las dos comprobaciones. La ejecución thread-safe (ZTS) en Windows detectó un fallo de inicialización a cero (TSRM no limpiaba el estado por petición `sealed_active`, lo que rechazaba `eval()` sin motivo y provocaba fallos en las compilaciones TS); corregido inicializándolo en GINIT y RINIT, con su propio test de regresión. No apto para despliegues que mantienen `.php` plano en el árbol o que dependen de `eval()`.

### `minimum set` confía en la cabecera firmada, no en los metadatos del paquete (1 de noviembre)

- `minimum set --package DIR` lee ahora el proyecto y el serial de la **cabecera firmada** de un fichero protegido, verificada contra los desarrolladores de confianza que ya hay en ese fichero de identidad, en lugar del `envelock-package.json` sin firmar (que era informativo y se podía falsificar o sustituir). Se rechaza un paquete que no esté firmado por un desarrollador en el que confíe el fichero de identidad. La forma manual `--project/--serial` no cambia.
- Rebajar un mínimo existente se **rechaza ahora salvo que se indique `--allow-downgrade`**, para que la barrera anti-rollback no retroceda por accidente (p. ej. al apuntar a un paquete más antiguo o manipulado). Tanto la CLI como el asistente gráfico lo respetan (el asistente ganó una casilla "Permitir bajar un mínimo ya fijado").

### Aplicación del manifiesto en tiempo de ejecución (1 de noviembre)

- Nuevo flag de cabecera y `pack --enforce-manifest`: escribe un manifiesto **binario** firmado (`envelock-manifest.bin`, con una estructura fija que el loader en C analiza sin biblioteca JSON) que lista todos los ficheros del paquete. Con el primer fichero protegido cargado del paquete en una petición, el loader verifica la firma Ed25519 del manifiesto contra los desarrolladores de confianza del fichero de identidad del servidor y confirma que todos los ficheros listados siguen existiendo bajo la carpeta del paquete; un fichero ausente o renombrado (p. ej. una comprobación de autorización protegida que se ha quitado del despliegue) hace fallar la petición en cerrado. La manipulación del contenido de los ficheros protegidos ya la detecta su etiqueta GCM, así que el manifiesto no vuelve a calcular hashes en tiempo de ejecución. Estrictamente **opcional** y por paquete, se comprueba una vez por paquete y petición (sin coste en otro caso). Complementa el `verify` que ejecuta el operador al desplegar (que usa el `--manifest` JSON). Se aplica en todas las plataformas (verificado de forma nativa en Linux NTS y ZTS y con Wine en las ocho DLL de Windows) con un test de regresión que falla si se elimina la comprobación. También en el asistente gráfico.

### Robustez: una operación cada vez, e inspect valida su entrada (1 de noviembre)

- El asistente gráfico ejecuta ahora **una operación cada vez**: mientras hay en curso un empaquetado, una escritura de claves o una rotación, se rechaza iniciar otra con un aviso en lugar de competir por los mismos ficheros. (La extracción segura del ZIP del PHP descargado — comprobando la ruta de cada miembro del archivo antes de extraerlo — y la comprobación Authenticode del redistribuible de Visual C++ de Microsoft antes de ejecutarlo ya existían.)
- `inspect` convierte cualquier entrada no reconocida en un error limpio en lugar de un `UnicodeDecodeError`/traceback de JSON sin tratar: un fichero binario o con una codificación incorrecta que no es ni un paquete protegido ni un almacén de identidades ni una configuración JSON se notifica como "unrecognized file", no como una excepción no capturada.

### Ofuscación del flujo de control, conservadora (1 de noviembre)

- Nuevo `pack --obfuscate-flow`: inserta una **rama muerta con predicado opaco siempre falso** al principio de cada función con nombre y de cada método (el `strlen()` de una ruta nunca es negativo, `__LINE__ & 0` nunca es 1, el `count()` de un array de dos elementos nunca es ≠ 2). Aumenta el esfuerzo necesario para seguir el código y derrota a los limpiadores automáticos que no modelan esas funciones integradas, sin cambiar nunca el comportamiento (la rama no puede ejecutarse) y **conservando los números de línea** (se emite en la línea de la llave de apertura). Se omiten las funciones que usan `goto`. Es deliberadamente una capa modesta — **inserción de código muerto, no aplanamiento del flujo de control**; un aplanamiento real necesita reescribir por completo el AST/CFG y queda para una versión futura. Validado como neutral respecto al comportamiento por el fuzzer diferencial (miles de programas generados, combinaciones aleatorias de flags, 0 divergencias) más un test de regresión específico. Solo encoder/transformación (sin cambios en el loader); también en el asistente gráfico.

### Auditoría completa del código, ronda 2 (1 de noviembre)

Una auditoría independiente en tres partes (loader en C, encoder en Python, GUI/scripts/tests/documentación) de todo lo añadido en esta ronda. Ningún hallazgo de gravedad alta; se confirmó que eran correctos la seguridad de memoria del nuevo código C del manifiesto/sellado, las comprobaciones de cabecera firmada de ENV-09 y la pasada `--obfuscate-flow`. Corregido:

- **El manifiesto de ejecución queda ahora vinculado a la versión cargada (medio, corregido):** `--enforce-manifest` verificaba la firma del manifiesto y que existían todos los ficheros listados, pero no comprobaba que el manifiesto perteneciera a *este* paquete. Se podría haber colado un manifiesto con firma de confianza de otra versión (p. ej. más antigua) que casualmente listara un subconjunto de los ficheros presentes, para ocultar un fichero borrado. El loader rechaza ahora un manifiesto cuyo proyecto o versión difiera del fichero que se está cargando. Test de regresión + comprobado por mutación.
- **Bucle de vaciado de la GUI a prueba de excepciones (medio, corregido):** si un callback de finalización lanzaba una excepción, el bucle de vaciado de estados podía dejar de reprogramarse y la ventana se quedaba atascada en "trabajando". Ahora cada elemento se despacha en su propio `try/except` y el bucle siempre se reprograma.
- **`inspect` de un descriptor de owner/desarrollador mal formado (bajo, corregido):** un descriptor al que le falta `signing_public` o lo tiene en formato no hexadecimal da ahora un error limpio en lugar de un `KeyError`/traceback de bajo nivel.
- **Documentado** que `--sealed` es defensa en profundidad: rechaza `eval()` y el PHP plano bajo la carpeta del paquete (desde ENV-2026-28, el PHP plano de cualquier sitio mientras el paquete sellado está activo), pero un include de PHP plano desde una ruta *fuera* del árbol (una subida, o `data://`/`php://input` cuando `allow_url_include` está activado) no se distingue de un include legítimo de `vendor/` — combínalo con `--no-ffi` y mantén `allow_url_include` desactivado.
- Corregidos los recuentos de tests desactualizados de `VERIFICACION.md` y `BUILDING.md`.

### Bóveda de literales (1 de noviembre)

- Nuevo `pack --vault-strings`: los literales de cadena que están en una **posición de tiempo de ejecución** se sacan del código a una bóveda por fichero que el loader resuelve mediante una llamada interna `\__envelock_lit(idx)`, así que **no se guardan como constantes en el op_array compilado** ni están presentes en el código fuente descifrado que compila el motor. Esto encarece recuperar SQL, mensajes, endpoints y rutas a partir de un volcado del código cargado; los literales viajan dentro de la carga útil ya cifrada del fichero (sin criptografía nueva) y el loader los borra de la memoria al final de cada petición. Es opcional por paquete y **compatible hacia atrás** (los paquetes existentes no se ven afectados). Límite honesto: como el resto de Envelock, no derrota al administrador del servidor/root, que puede leer la memoria del proceso; derrota la recuperación a partir del código compilado y del texto fuente.
- Un literal en una **expresión constante** (un `const`, el valor por defecto de una propiedad o de un parámetro, un inicializador `static`, un argumento de atributo, un caso de `enum`, un `declare`) no puede convertirse en una llamada a función, así que se deja en línea. El encoder modela los casos habituales y, como red de seguridad estricta, pasa el lint a cada fichero transformado y deja en línea cualquier literal cuya línea no compilaría — nunca puede producirse un fichero roto. Los literales idénticos comparten una ranura; los literales de 0/1 caracteres se quedan en línea. Se conservan los números de línea. Añade aproximadamente una llamada a función interna por cada acceso a un literal de la bóveda (un microbenchmark A/B en PHP 8.3 lo situó en unos 15 ns por acceso; despreciable fuera de bucles intensivos). Validado como neutral respecto al comportamiento por el fuzzer diferencial (combinaciones aleatorias de flags, incluida la bóveda, 0 divergencias) más tests unitarios, nativos y de rechazo de tablas mal formadas (comprobados por mutación). También en el asistente gráfico.
- Las transformaciones del código fuente fuerzan ahora `display_errors=stderr` para el PHP auxiliar que ejecutan, de modo que un aviso de PHP nunca puede acabar en el flujo de resultados JSON. Esto corrige `--strip-comments`/`--obfuscate`/`--compact`/`--encode-strings`/`--vault-strings` en las compilaciones de PHP 8.5 cuya CLI tiene `display_errors` activado por defecto (allí, una nueva deprecación de 8.5 corrompía la salida de la transformación); los auxiliares también silencian sus propias deprecaciones, que no cambian el comportamiento (el fuzzer diferencial lo comprueba entre versiones).

### Límites conocidos

- Sin protección frente al administrador del servidor/root (puede leer el fichero de identidad y el texto en claro en memoria). Sin manifiesto firmado de todo el despliegue (se pueden borrar ficheros, o sustituir la carpeta entera de un paquete por otro paquete para el mismo servidor). El código descifrado nunca se cachea entre peticiones (por diseño: mantendría el programa original en memoria). Consulta `docs/SEGURIDAD.md`.
