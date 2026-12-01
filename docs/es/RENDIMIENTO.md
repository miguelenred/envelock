# Rendimiento y despliegue

[English](../RENDIMIENTO.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Regla básica de este documento, fijada por el proyecto: **la seguridad prevalece, la velocidad va después.**
Cada opción de abajo se juzga primero por lo que expone y solo después por lo rápida que es. Nada de lo que
hay aquí sacrifica una protección para ir más rápido; cuando una opción cambia la exposición en lo más
mínimo, ese cambio se indica primero y se deja como decisión del operador.

## Lo que cuesta un fichero protegido (medido)

PHP 8.4/8.3, loader con la capa de bytecode, OPcache desactivado para el árbol protegido (como exige el
loader). Microsegundos por fichero protegido:

| Caso | µs/fichero | Qué se ejecuta |
|---|---|---|
| PHP en claro (sin proteger) | ~4 | compilar + ejecutar |
| Protegido, **en frío** (primera petición que sirve un worker) | ~130–180 | verificación de la firma Ed25519 **+** acuerdo de claves X25519 **+** descifrado AES-GCM **+** compilar |
| Protegido, **en caliente** (peticiones posteriores, mismo worker) | ~10 | descifrado AES-GCM **+** resumen de caché (SHA-256 o BLAKE3) **+** compilar |
| Modo bytecode frente a modo código fuente (1.2.0) | más rápido en caliente (−17 % con ficheros de 19 KB); primera petición de cada worker más lenta en CPU sin instrucciones SHA | deserializar en vez de compilar |

Costes de las primitivas en este hardware: verificación Ed25519 ≈ 155 µs, X25519 ≈ 32 µs, AES-256-GCM va
acelerado por hardware y es despreciable en comparación.

Dos hechos lo deciden todo:

1. **La parte cara es la criptografía asimétrica, y se paga una vez por worker, no una vez por petición.**
   El loader mantiene dos cachés por worker (globales del módulo, destruidas al terminar el worker, nunca
   vaciadas entre peticiones): el resumen de caché (SHA-256, o BLAKE3 en CPU sin instrucciones SHA;
   `envelock.cache_digest`, abajo) de cada contenedor cuya firma Ed25519 ya se verificó, y la clave
   de contenido de cada paquete (así el acuerdo de claves X25519 se ejecuta **una vez por paquete**, no por
   fichero). No se guarda en caché nada descifrado — solo el resultado de la verificación y la clave
   simétrica (la clave se guarda en memoria bloqueada y no volcable). Así, la primera petición que sirve un
   worker paga los ~155 µs/fichero completos; cada petición posterior que sirve ese worker paga solo
   descifrar + compilar.

2. **El modo bytecode se elige por la protección, no por la velocidad.** Existe por la propiedad
   anti-root (objetivo O1: ningún código fuente descifrado en el paquete ni en memoria). Desde la 1.2.0
   también es más rápido que el modo código fuente en las peticiones en caliente (medido abajo), pero la
   primera petición que sirve cada worker es más lenta en CPU sin instrucciones SHA, así que la ganancia
   depende del hardware y de cuánto vive cada worker.

El único coste que es realmente por petición, y que no se puede eliminar con una caché, es la
**recompilación**: el loader rechaza la caché en memoria compartida de OPcache para los ficheros protegidos
(persistiría opcodes descifrados en SHM), así que en una SAPI no residente cada petición recompila los
ficheros que toca. Ese rechazo es una decisión de seguridad deliberada, y la sección siguiente trata del
único despliegue que elimina el coste *sin* deshacerla.

## Opciones de despliegue, ordenadas con la seguridad primero

### A. SAPI no residente (PHP-FPM, mod_php) — aislamiento máximo

Cada petición es una ejecución nueva: los op_arrays se construyen y se destruyen dentro de la petición, así
que **ningún código descifrado sobrevive a una sola petición**. Es la postura más fuerte y la garantía
documentada ("el código fuente o los opcodes descifrados nunca se conservan entre peticiones") se cumple al
pie de la letra.

Coste: cada petición recompila los ficheros que toca, a los ~10 µs/fichero en caliente (la criptografía
asimétrica ya está en la caché del worker tras su primera petición). Una app que toca 200 ficheros por
petición paga del orden de ~2 ms de sobrecarga del loader por petición. Acotado y a menudo aceptable.

Hazlo tan rápido como permite esta opción, sin ningún cambio de seguridad:

- Mantén los workers de larga duración para que las cachés por worker sigan calientes: `pm.max_requests = 0`
  (o un valor alto). Un worker reciclado tras cada petición paga cada vez el coste en frío de ~155 µs/fichero.
- Deja OPcache activado para las partes *sin proteger* de la pila (el `vendor/` del framework, si no lo
  protegiste) y pon en la lista negra solo el árbol protegido (`opcache.blacklist_filename`), con
  `envelock.allow_opcache=1`. El loader sigue fallando en cerrado (fail-closed) si la lista negra no cubre
  realmente un fichero protegido. `opcache.file_cache` y `opcache.preload` siguen desactivados (persisten
  opcodes descifrados en disco / SHM) — el loader los rechaza.
  - **Fija `opcache.blacklist_filename` en el proceso maestro de FPM** (`php.ini`, o `-d` en la línea de
    comandos de `php-fpm`), no solo como `php_admin_value` por pool. OPcache carga la lista negra en MINIT,
    en el proceso maestro, antes de que se aplique la configuración del pool; un valor solo en el pool se lee
    demasiado tarde y el fichero protegido se rechaza ("OPcache is about to cache this protected file").
    Comprobado en pruebas.

### B. SAPI con workers residentes (modo worker de FrankenPHP, Laravel Octane, RoadRunner) — la más rápida

Un worker residente arranca la aplicación una vez y después sirve muchas peticiones en bucle sin volver a
incluir las clases ya cargadas. Así, cada fichero de clase protegido se descifra y se compila **una vez por
worker**, y su op_array se reutiliza en cada petición posterior exactamente como ocurriría con OPcache. **La
sobrecarga del loader por petición cae prácticamente a cero** tras el calentamiento.

La contrapartida honesta en seguridad — hazla explícita antes de elegir esto:

- En un worker residente los op_arrays descifrados de las clases cargadas **se quedan en la memoria de ese
  worker durante toda su vida**, reutilizados entre peticiones. Esto es inherente a cómo estas SAPI ejecutan
  *cualquier* aplicación, no algo que añada el loader, y el loader no puede impedirlo sin romper la SAPI.
  Significa que la propiedad "nunca se conserva entre peticiones" de la opción A **no** se cumple aquí: el
  programa descifrado está residente.
- Lo que sigue cumpliéndose, y es la razón de que esto no sea una regresión de seguridad del propio loader:
  el código descifrado nunca llega al **disco** ni a la **SHM de OPcache** (file_cache/preload/SHM siguen
  rechazados); cada worker descifra en su **propia memoria privada y no volcable** y **no se comparte nada
  entre workers**; la memoria se borra cuando el worker muere. El atacante que puede leer la memoria
  residente de otro proceso es `root`, y el modelo de amenazas ya admite que `root` puede leer el programa
  descifrado durante la ejecución — la residencia alarga esa ventana de "durante una petición" a "durante la
  vida del worker", no abre una nueva clase de atacante.
- Es la misma exposición por la que se descartó el objetivo **O9** (una caché de opcodes por worker en FPM).
  La diferencia que hace aceptable B donde O9 no lo era: aquí la residencia es la elección explícita del
  operador, a nivel de arquitectura, de una SAPI residente, no el loader guardando en caché en silencio
  opcodes descifrados dentro de una SAPI (FPM) cuya razón de ser es el aislamiento por petición.

Elige B cuando el objetivo de latencia lo necesite y el operador acepte a cambio un programa descifrado
residente; en otro caso A es más fuerte. La configuración es la misma que en A en cuanto a la SHM de OPcache,
file_cache y preload (todo sigue rechazado/en la lista negra para el árbol protegido); el modo worker solo
cambia con qué frecuencia se compila, no lo que se permite que persista.

## Memoria, y proyectos grandes

El loader descifra y compila **un fichero cada vez, bajo demanda** — nunca todo el proyecto de golpe.
Envelock se instala como el hook `zend_compile_file` de PHP, al que el motor llama una vez por cada fichero
al que llega un `include`/`require`, exactamente igual que con PHP sin proteger. Cuando se compila un
fichero, el loader descifra solo el código fuente de ese fichero en un búfer transitorio, se lo pasa al
compilador, y después borra (`OPENSSL_cleanse`) y libera el búfer antes de seguir. Ningún paso lee el árbol
del paquete entero, y no se conserva nada descifrado (solo se guardan en caché el *resultado de la
verificación* por worker y la *clave* simétrica, no el código fuente ni los opcodes).

Dos consecuencias para dimensionar un servidor:

- **El tamaño total del proyecto no tiene que "caber" en memoria.** El pico de memoria de una petición es lo
  que usarían el código y los datos de esa petición como PHP en claro, más el búfer transitorio de código
  fuente del único fichero que se compila en ese instante (liberado justo después). Un paquete de 5 000
  ficheros y 500 MB usa la misma memoria por petición que la misma aplicación sin proteger *sin OPcache*: se
  carga por partes, siguiendo el grafo normal de includes, no todo de golpe. Solo un único fichero
  patológicamente grande añadiría su propio tamaño al pico, y solo mientras se compila ese fichero.
- **`memory_limit` es un límite por petición y es independiente del tamaño del paquete.** Fíjalo para lo que
  una petición usa realmente, medido con `memory_get_peak_usage(true)` en una ejecución protegida. La única
  presión específica de Envelock sobre él es la **recompilación sin la SHM de OPcache** (arriba): en una SAPI
  no residente los ficheros protegidos se recompilan en cada petición, así que sus op_arrays compilados viven
  en la memoria de esa petición en vez de en el OPcache compartido — en una base de código protegida grande
  eso pueden ser decenas de MB más por petición de lo que costaría el mismo código con OPcache activado.
  Mitígalo cifrando solo tu propio código (deja el framework y `vendor/` a OPcache), agrupando en bundles
  (abajo), y con un worker residente (opción B), que compila cada fichero una vez por worker. Consulta
  [VERIFICACION.md](VERIFICACION.md#memoria-medida) y MANUAL.md §14.
- **Las herramientas ya aplican la primera de esas medidas.** `envelock recommend` y la pestaña Recomendar
  del asistente dejan el `vendor/` de Composer y las cachés de tiempo de ejecución fuera del cifrado,
  sugieren `--strip-comments` solo cuando nada lee docblocks en tiempo de ejecución, e indican cuánto PHP
  cifrarían con la memoria extra por petición en el peor caso (de 3 a 9 veces ese tamaño de código, medido);
  `pack` (línea de comandos y asistente) indica el mismo techo para lo que acaba de cifrar, citando el
  `memory_limit` por defecto de PHP (128 MB) cuando el techo lo supera, y avisa cuando el `vendor/` de
  Composer entra cifrado en un paquete. El techo supone que una petición carga todos los ficheros
  protegidos; una petición real carga solo los que usa, así que mide una. En una
  app real de Laravel 13 bajo PHP-FPM con OPcache esta es toda la diferencia: alrededor de 1 MB por petición
  con solo el código de la aplicación protegido, lo mismo que sin proteger, frente a 22 MB con `vendor/`
  también cifrado ([VERIFICACION.md](VERIFICACION.md#memoria-medida)). Dimensionar `memory_limit` y
  `pm.max_children`, los bundles y un worker residente siguen siendo decisiones del operador.

**Es en el empaquetado, no en el servidor en marcha, donde la memoria del árbol entero puede dar problemas.**
Las pasadas de transformación opcionales de `pack` (`--obfuscate`, `--strip-comments`, `--compact`,
`--bytecode`, `--virtualize`) pasan lotes de ficheros a un proceso PHP en la **máquina de empaquetado**. El
encoder ejecuta cada una de esas pasadas con `memory_limit=-1`, así que el límite del `php.ini` por defecto
del host (128 MB en un ZIP de Windows sin php.ini) no las limita; el único límite en un árbol muy grande es
la RAM física de la máquina de empaquetado, y el tamaño de lote mantiene el pico de memoria muy por debajo.
Es un coste único, de la máquina de compilación, no una propiedad del servidor en marcha.

**Dónde se pone a prueba.** Las aplicaciones protegidas se ejecutan bajo **PHP-FPM** (una SAPI de servidor
web) y como apps reales de **Laravel** y **Symfony** en la CI en cada push (consulta
[TEST-STATUS.md](TEST-STATUS.md)), además de las ejecuciones por CLI. El comportamiento de memoria por
fichero y por petición descrito arriba se deriva directamente del diseño basado en el hook de compilación y
es lo que ponen a prueba esas ejecuciones.

## Verificación anclada en el manifiesto (`envelock.manifest_fastpath`, activada por defecto con `--enforce-manifest`)

**Activada por defecto** para los paquetes `--enforce-manifest`, y **solo cuando el fichero de identidad del
servidor confía en un único desarrollador**. Una entrada del manifiesto prueba que su desarrollador
*calculó el hash* de esos bytes, no que una clave de confianza *firmara* ese contenedor, así que un fichero
sembrado se atribuye al desarrollador del manifiesto. Con un único desarrollador de confianza esa es la
confianza que el desarrollador ya tiene (podría firmar los mismos bytes). Con varios, una versión anterior
permitía al desarrollador B incluir el contenedor del desarrollador A (o uno firmado por una clave en la que
el servidor no confía en absoluto) en el propio manifiesto firmado de B y ejecutarlo como si fuera de B,
burlando la protección de includes entre aplicaciones (encontrado en la auditoría de noviembre de 2026 y
confirmado experimentalmente), así que la ruta rápida está ahora desactivada siempre que se confíe en más de
un desarrollador, y los digests solo se siembran después de que todo el manifiesto se haya validado. Fija
`envelock.manifest_fastpath=0` para forzar la verificación por fichero; no tiene efecto en paquetes sin
manifiesto.

**Medido (paquete de 120 ficheros, primera petición en frío, este hardware):** desactivada 24.5 ms →
activada 9.0 ms, es decir, ~130 µs/fichero menos — la Ed25519 por fichero de cada fichero tras el primero se
reduce a la única firma del manifiesto.

**Qué hace.** El manifiesto binario firmado ya lleva un SHA-256 de confianza de cada fichero empaquetado (una
firma Ed25519 sobre toda la lista). Con `envelock.manifest_fastpath=1`, una vez verificado ese manifiesto
(sus bytes se leen y se les calcula el hash en cada petición, vinculados a esta versión; la verificación
Ed25519 en sí se ejecuta una vez por worker para los mismos bytes, ver abajo), cada digest listado se siembra
en una tabla propia del worker (una vez por worker para el mismo manifiesto). Un fichero protegido
posterior cuyo propio SHA-256 está en ese conjunto queda entonces avalado por el (único) desarrollador
de confianza que firmó el manifiesto, así que `envelock_signature_ok()` devuelve sin la Ed25519 por
fichero. Las firmas por fichero **siguen en el paquete**; el loader simplemente deja de volver a
verificar bytes que cubre un manifiesto más fuerte y ya verificado.

**Falla en cerrado, por construcción.** Unos bytes alterados dan otro hash, no están en el conjunto sembrado
y pasan por la verificación completa por fichero (que entonces falla). Un manifiesto que falta o mal firmado
rechaza la petición y no siembra nada. Un manifiesto de otra versión se rechaza antes de sembrar nada
(vinculación a la versión). Con el flag desactivado, no se siembra nada y la ruta es byte a byte el
comportamiento anterior.

**Por qué esto es, razonablemente, igual o más fuerte, no más débil:**

- Un manifiesto firmado de hashes criptográficos es la forma estándar y sólida de firmar un conjunto de
  ficheros (gestores de paquetes de los sistemas operativos, firma de código). Falsificar un fichero requiere
  una colisión de SHA-256 o la clave de firma del desarrollador.
- El manifiesto vincula **ruta → hash**, así que detecta la sustitución dentro del paquete y el rollback (una
  versión más antigua, aún válidamente firmada, de un fichero puesta en su lugar) que las firmas por fichero
  por sí solas **no** detectan — que es justo por lo que `--enforce-manifest` existe como defensa en
  profundidad.

**Condiciones necesarias para que sea seguro (todas deben cumplirse, con fallo en cerrado):**

- Solo cuando `--enforce-manifest` está activo; un manifiesto que falta o sin verificar debe negarse a
  ejecutar, como hace hoy — nunca recurrir a "sin verificación".
- El hash por fichero debe compararse con el manifiesto **antes** de descifrar/ejecutar. Cada petición
  vuelve a calcular el resumen de caché del fichero entero: los bytes que este worker ya comprobó contra el
  manifiesto se encuentran en la caché de verificados, y cualquier otro contenido se resume con SHA-256 y
  se compara de nuevo (en una CPU sin instrucciones SHA es un segundo resumen, que se paga una vez por
  fichero y worker).
- La firma del manifiesto en sí se verifica por worker, y está vinculada a la versión del paquete (los
  offsets del proyecto y de la versión se comprueban en cada petición). Hasta el 2026-11-17 el código la
  verificaba en **cada petición**, una vez por paquete — una verificación Ed25519 (~120–155 µs) en cada
  petición de un paquete por defecto, para bytes que el worker ya había verificado. Ahora se verifica la
  primera vez que un worker ve esos bytes exactos y después se encuentra por su resumen de caché en la
  caché de verificados (una clave que no puede coincidir con la de un contenedor); los bytes cambiados se verifican
  de nuevo, y fallan. La comprobación de presencia por fichero y la vinculación a la versión siguen
  ejecutándose en cada petición.

## Licencias vinculadas a la máquina o a la IP

Una licencia vinculada a la máquina hace que el loader calcule la huella de este host (`/etc/machine-id` y
todas las tarjetas de red de `/sys/class/net`), y una vinculada a la IP, su huella IPv4 (un volcado netlink
de `getifaddrs()`). Hasta el 2026-11-17 ambas se ejecutaban para **cada fichero protegido** — unas veinte
llamadas al sistema cada una. La huella de la máquina se calcula ahora una vez por proceso (se calcula por
primera vez al arrancar, en el proceso maestro de FPM, así que también funciona en un pool con `chroot`,
donde falta `/sys`), y la huella de IP una vez por petición (las direcciones pueden cambiar durante la vida
de un worker). La caducidad y el dominio se siguen comprobando para cada fichero.

**Medido (2026-11-17, WSL1, PHP 8.4.27 NTS, `php-cgi` sirviendo un paquete por defecto de 300 ficheros,
peticiones en caliente, loader antiguo frente al nuevo):** con una licencia vinculada a máquina+IP una
petición bajó de 84 ms a 44 ms, y las llamadas al sistema de cuatro peticiones de 39 682 a 9 381. Sin
licencia el tiempo real no cambió de forma medible (41.6 frente a 41.9 ms, dentro del ruido de WSL1): la
verificación Ed25519 del manifiesto que ya no se ejecuta en cada petición es alrededor del 1 % de una
petición así allí — valgrind cuenta una verificación por petición antes y ninguna después de la primera, y
un 0.8 % menos de instrucciones. WSL1 encarece las llamadas al sistema, así que en un servidor Linux nativo
la ganancia de la licencia es menor en términos absolutos.

**Hallazgos de la revisión (resueltos):** la verificación por fichero sigue disponible fijando
`envelock.manifest_fastpath=0`. La identidad `signer` que registra un fichero sembrado pasa a ser el
firmante del manifiesto; la revisión confirmó que esto falla en cerrado, no es un debilitamiento — en un
paquete de un solo desarrollador correctamente empaquetado el manifiesto y todos los ficheros comparten el
mismo índice de desarrollador, y donde difieren la discrepancia solo provoca rechazos *adicionales* (la
comprobación de raíces por paquete y la protección de includes se endurecen, nunca se relajan), nunca una
forma de saltárselo. Los rangos de SHA-256 de ambos lados son el fichero entero en disco, así que el hash +
el manifiesto firmado no dejan ningún hueco que estuviera cerrando la firma por fichero. Se atendieron dos
notas de rendimiento (no de seguridad) de la revisión: la siembra deja margen por debajo del tope de la
caché de verificados para que los digests de assets inertes no puedan expulsar entradas calientes, y un
manifiesto firmado pero mal formado que siembra unas pocas entradas antes de ser rechazado es inofensivo
(cada digest sembrado es auténtico del desarrollador; la petición sigue fallando en cerrado).

## Costes menores por fichero y por llamada (2026-11-17)

- **Digest del paquete:** cada fichero protegido volvía a calcular el hash de toda la tabla de destinatarios
  de su contenedor (hasta 127 KB con 1 024 destinatarios) para encontrar su clave en caché; ahora se recuerda
  por worker, mediante el SHA-256 del contenedor que la comprobación de la firma calcula de todos modos.
- **Extensiones de depuración:** las doce búsquedas en el registro de módulos se ejecutaban para cada
  fichero; se ejecutan una vez por petición, y de nuevo cada vez que se añade un módulo (`dl()`).
- **Ficheros en claro:** la comprobación de paquete sellado hacía su trabajo en cada include en claro incluso
  cuando nada en la petición estaba sellado; ahora en ese caso vuelve de inmediato.
- **Mini-VM (`--virtualize`, solo laboratorio):** cada llamada a una función virtualizada decodificaba el
  base64 del programa, validaba el programa entero y ponía a cero una pila de 64 KiB. Un programa se prepara
  una vez por petición (se sigue rechazando en cada llamada si está mal formado), y la pila empieza con 16
  huecos. Medido (WSL1, PHP 8.4.27 NTS, cinco ejecuciones intercaladas, loader de antes frente al de
  después): una función de una línea 1.65 → 0.15 µs por llamada; un bucle de 50 iteraciones 11.8 → 10.2 µs
  por llamada.

## Menos ficheros protegidos y más grandes (bundles)

Cada fichero protegido paga un coste fijo (cabecera, verificación Ed25519 en un worker en frío,
desenvoltura X25519 de la clave, descifrado, compilación). Agrupar muchas clases pequeñas en menos ficheros
multiplica ese coste fijo por una N menor. Medido en frío, 240 métodos: 240 ficheros 37.6 ms → 12 ficheros
2.9 ms → 1 fichero 1.3 ms (−96 %). Ningún cambio criptográfico — cada bundle sigue firmado y cifrado.

- Agrupa TU PROPIO código cerrado por módulo (p. ej. `src/ModuleA/bundle.php` con las clases del módulo),
  cargado mediante un autoload `classmap-authoritative` de Composer o un bootstrap que haga `require_once`
  de los bundles. No agrupes `vendor/` ni el framework — déjalos planos para OPcache (arriba).
- Contrapartida: un bundle se descifra entero aunque se use una sola clase, así que agrupa por cohesión de
  módulo, no toda la app en un fichero. Mantén una clase por fichero solo donde un autoloader PSR-4 lo exija.

## El resumen de la caché de verificación (`envelock.cache_digest`, desde la 1.2.0)

Un worker en caliente ya no verifica ninguna firma, pero tiene que reconocer el fichero: calcula el
resumen del contenedor ENTERO en cada petición (texto cifrado incluido, porque quien tenga la clave de
contenido podría falsificar un texto cifrado para un tag GCM dado) y lo busca en la caché del worker. Ese
resumen era el mayor coste por petición de un fichero en caliente, y crece con el fichero: las imágenes de
bytecode, más grandes que su fuente, eran las que más pagaban. Es SHA-256 donde la CPU lo calcula por
hardware (extensiones SHA: todos los AMD Zen, Intel desde Ice Lake y Goldmont, ARMv8) y, en las demás,
BLAKE3 desde la versión siguiente a la 1.2.0 (BLAKE2b en la 1.2.0). Medido en un Core i3-9100, la mejor
de 5 pasadas: un fichero de 20 KB tarda 8 µs con BLAKE3, 25 µs con BLAKE2b y 41–59 µs con SHA-256
(200 KB: 64, 224 y 414 µs). Todos son resúmenes resistentes a colisiones de todos los bytes; las firmas y
los resúmenes del manifiesto no cambian. `envelock.cache_digest` (por defecto `auto`; `sha256`, `blake3`
o `blake2b` fuerzan uno) se lee al arrancar, y phpinfo() muestra el que se usa. BLAKE3 es la
implementación oficial en C, incluida sin modificar en `extension/third_party/blake3/` (sin su ruta
AVX-512, que la cadena de compilación de las releases no puede compilar y que ninguna máquina de aquí
puede probar).

### 1.1.2 frente a 1.2.0, medido con los loaders publicados

Los loaders publicados de Linux x86-64 para PHP 8.4 (8.4.27 NTS), cada paquete hecho con el encoder de su
propia versión y las opciones por defecto de `pack` (manifiesto en tiempo de ejecución activado), OPcache
desactivado en todos los casos, en el Core i3-9100 de arriba (sin instrucciones SHA, así que la 1.2.0 usa
BLAKE2b): una máquina virtual VMware con 2 vCPU, bajo WSL1. Cada caso es un proceso `php-cgi -T` que sirve
muchas peticiones: la primera es la petición **en frío** (ese worker aún no tiene nada en caché) y el resto
son **en caliente** (lo que sirve un worker de PHP-FPM todo el día). 9 rondas, con los casos alternados y el
orden de las versiones invertido en cada ronda. "Mejor" es el valor más bajo de las 9 rondas, el coste sin
interferencias externas; "típico" es la mediana. Menos es más rápido.

**Un proyecto de 300 ficheros PHP de unos 19 KB**, µs por fichero, peticiones en caliente:

| | Mejor | Típico |
|---|---|---|
| PHP sin cifrar, sin OPcache | 268.5 | 403.2 |
| Cifrado, 1.1.2 | 329.4 (+23 %) | 497.9 |
| Cifrado, 1.2.0 | **282.7 (+5 %)** | **443.3** |
| Modo bytecode, 1.1.2 | 309.0 (+15 %) | 417.6 |
| Modo bytecode, 1.2.0 | **234.1 (−13 %)** | **408.7** |

Lo que el cifrado añade a cada fichero en una petición en caliente bajó de 61 a 14 µs (valores mejores), y
el modo bytecode es ahora más rápido que el mismo código sin cifrar y sin OPcache: se salta el compilador.

**Una aplicación Laravel 13 real** (ruta `/widgets`: enrutado, una consulta SQLite, una escritura de sesión,
JSON), ms por petición, peticiones en caliente:

| | Mejor | Típico |
|---|---|---|
| Sin cifrar, sin OPcache | 224.9 | 378.4 |
| Solo el código propio cifrado (26 ficheros), 1.1.2 | 233.5 (+4 %) | 383.1 |
| Solo el código propio cifrado (26 ficheros), 1.2.0 | 230.2 (+2 %) | 330.0 |
| Todo cifrado, también `vendor/` (8 235 ficheros), 1.1.2 | 316.4 (+41 %) | 488.1 |
| Todo cifrado, también `vendor/` (8 235 ficheros), 1.2.0 | 337.2 (+50 %) | 443.6 |

Cifrar el código propio de la aplicación, que es lo recomendado, cuesta un 2–4 %. Cifrar también `vendor/`
cuesta un 40–50 % en cada página, y por eso no se recomienda. Entre las dos versiones no hay aquí una
diferencia medible: esta máquina varía un 10–15 % de una ronda a otra, más que la diferencia (en los valores
típicos el orden incluso se invierte).

**La primera petición de cada worker, en modo bytecode, en CPU sin instrucciones SHA.** Es más lenta en la
1.2.0: unos 130 µs más por fichero (medianas en frío: 770 → 899 µs en esta medición, 653 → 786 en una
segunda medición de 9 rondas), que se pagan una vez por fichero y worker. Con el manifiesto en tiempo de
ejecución activado (el valor por defecto), un fichero que el worker aún no ha visto se resume dos veces en
una CPU así: con el resumen de caché (BLAKE2b) y con SHA-256, el resumen que lista el manifiesto firmado. La
1.1.2 usaba SHA-256 para las dos cosas, una sola pasada. Las imágenes de bytecode, unas diez veces más
grandes que su fuente, hacen visible la segunda pasada; en modo código fuente queda dentro del ruido. Forzar
`envelock.cache_digest=sha256` la elimina (mediana en frío de 583 µs en esa segunda medición), pero renuncia
a la ganancia en caliente en esa CPU (mejor valor de 291.5 en lugar de 239.9 µs). Lo ahorrado en caliente
(75 µs por fichero en los valores mejores) compensa el resumen extra en pocas peticiones de cada worker, así
que el valor por defecto sigue siendo `auto`; `sha256` es para workers que sirven muy pocas peticiones cada
uno (un `pm.max_requests` bajo, CGI). Donde la CPU tiene instrucciones SHA, la 1.2.0 ya usa SHA-256 y el
fichero se resume una sola vez, como en la 1.1.2 (no se ha medido aquí: esta CPU no las tiene).

El modo bytecode, además, ya no borra en cada petición el texto cifrado, que es público, del buffer de la
petición. Las cifras absolutas salen infladas por la máquina virtual: compara las filas, no los tiempos entre
máquinas.

## Microoptimizaciones seguras (sin cambios de seguridad)

- Subir a RINIT las consultas INI que se hacen por fichero en el hook de compilación (`opcache.*`,
  `envelock.*`), leyéndolas una vez por petición en lugar de una vez por fichero. Menos de un microsegundo
  por fichero; ganancia pura.
- `--strip-comments` / `--compact` recortan el tiempo de compilación ~7–10 % (PHP guarda los docblocks en el
  código compilado); gratis si no lees docblocks en tiempo de ejecución. Consulta `docs/MANUAL.md` §14.
- Son pequeñas al lado de las opciones A/B, la ruta rápida del manifiesto y los bundles, y se incluyen por
  completitud.

## Medir en tu entorno

`python3 scripts/bench.py <envelock.so> <php>` informa de los µs/fichero en claro frente a protegido frente a
bytecode para el PHP que se le da (compila primero el loader para ese PHP exacto; un loader sin la capa de
bytecode no puede medir el modo bytecode). Ejecútalo en el hardware de destino: las cifras absolutas de
arriba son de una sola máquina y, en particular, el coste de la criptografía asimétrica escala con la CPU.
La regla del proyecto "nada más lento que antes" se comprueba comparando esta salida entre cambios.
