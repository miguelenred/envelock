# Formato v2 de Envelock

[English](../FORMATO.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Formato binario, común a Windows/Linux/macOS. No depende del endianness, del tamaño de los punteros ni de la serialización de las estructuras internas de Zend. Los cambios incompatibles deben usar una firma de formato/versión distinta.

En v2, la clave de contenido se **envuelve por destinatario** con criptografía asimétrica: nadie puede descifrar un paquete sin tener la clave privada X25519 del destinatario. El loader es **genérico** (no incrusta ningún secreto); su clave privada y el firmante de confianza se leen de un fichero de identidad externo (véase `MANUAL.md`). Tener el motor público o las claves de otro desarrollador no permite descifrar paquetes destinados a otros.

## Disposición de los bytes

```text
fixed PHP stub | 70-byte header | relative path | recipient table (N×124) | ciphertext | GCM tag 16 | Ed25519 signature 64
```

El stub que escribe Envelock desde la 1.1 (también la 1.2.0), terminado en LF, es:

```php
<?php /* Envelock 1.1 */ http_response_code(500);exit(1);__halt_compiler();
```

Los paquetes creados antes de la 1.1 llevan el stub anterior, que el loader sigue aceptando (ambos tienen exactamente la misma longitud, así que el offset de la cabecera no cambia):

```php
<?php /* Envelock */ exit("Envelock loader required\n"); __halt_compiler();
```

Sin la extensión, el stub de la 1.1 fija el estado HTTP a 500 y termina con un código de proceso distinto de cero, así que un servidor sin loader **falla en cerrado** (fail-closed; el stub anterior a la 1.1, en cambio, imprimía un mensaje y terminaba con 0, lo que una ejecución de cron/CLI o una comprobación de salud web podían interpretar erróneamente como éxito); ninguno de los dos imprime la carga útil binaria. El stub contiene `__halt_compiler()` para detener el parser normal; el código fuente original NO se transforma en un script que use `eval()`.

La cabecera empieza inmediatamente después del LF del stub. Todos los offsets siguientes son relativos al inicio de esa cabecera:

| Offset | Bytes | Campo |
|---:|---:|---|
| 0 | 8 | Magic `ENVLK02` seguido de NUL |
| 8 | 1 | Versión del formato (2) |
| 9 | 1 | Flags (por paquete; opcionales salvo el bit 4, que `pack` activa por defecto salvo con `--no-manifest`): bit 0 = protección de inclusión, bit 1 = rechazar `auto_prepend_file`/`auto_append_file`, bit 2 = rechazar mientras FFI/`dl()` sea accesible, bit 3 = árbol sellado (rechazar el PHP en claro bajo él y `eval()`), bit 4 = aplicar en tiempo de ejecución el manifiesto binario firmado, bit 5 = bóveda de literales de cadena (el texto en claro lleva un prefijo con la tabla de literales, véase más abajo), bit 6 = bytecode (el texto en claro es un `zend_op_array` serializado, no código fuente, véase más abajo), bit 7 = bóveda de literales de cadena cifrada (objetivo O7: la tabla de literales está cifrada en reposo dentro del texto en claro; `--vault-strings` activa los bits 5 y 7 a la vez y el loader usa entonces la tabla cifrada, véase más abajo). Bits conocidos = 0..7 (`0xFF`); se rechaza cualquier otro bit activado |
| 10 | 2 | Longitud de la ruta relativa, uint16 big-endian (1..1024) |
| 12 | 16 | UUID del proyecto |
| 28 | 16 | UUID de la release |
| 44 | 2 | Número de destinatarios, uint16 big-endian (1..1024) |
| 46 | 12 | Nonce GCM del fichero |
| 58 | 4 | Longitud del texto en claro cifrado, uint32 big-endian (el código fuente original; con el flag de bóveda, el prefijo de la tabla de literales más el código fuente; con el flag de bytecode, la imagen de bytecode — véase más abajo) |
| 62 | 8 | Número de serie de la release, uint64 big-endian (por defecto, la hora de `pack` en **nanosegundos** desde la época Unix) |

La **ruta relativa** sigue a la cabecera: la ruta del fichero dentro del paquete, en UTF-8, separada por `/`, sin componentes vacíos, `.` ni `..`. El loader solo ejecuta el fichero desde una ubicación que termine en esa ruta.

El código fuente máximo es de 16 MiB por fichero. No se usa compresión. No se ocultan las longitudes de los ficheros ni la estructura del árbol.

**Bóveda de literales de cadena (bit 5 de los flags).** Cuando el flag de bóveda está activado, el texto en claro cifrado no es solo el código fuente, sino un prefijo con la tabla de literales seguido del código fuente:

```
u32 table_bytes (BE) | u32 count (BE) | count × ( u32 len (BE) | len bytes ) | PHP source
```

`table_bytes` es el tamaño del bloque de `count` y entradas que le sigue. Cada entrada es un literal de cadena que el encoder sacó de una posición de tiempo de ejecución del código fuente y sustituyó por una llamada interna `\__envelock_lit(idx)` (`idx` es el número de entrada empezando por 0; los literales idénticos se guardan una sola vez). La tabla viaja dentro del mismo texto cifrado AES-256-GCM y de la misma firma Ed25519 que el código fuente, así que está autenticada y vinculada a este fichero; no añade criptografía nueva. El loader analiza el prefijo, guarda los literales en una tabla por petición indexada por fichero, compila solo el código fuente y devuelve cada literal de la tabla bajo demanda, borrándolos al final de la petición. Los literales en expresiones constantes se quedan en línea. Un paquete sin el flag no tiene prefijo: el texto en claro es exactamente el código fuente.

**Bóveda de literales de cadena cifrada (bit 7 de los flags, objetivo O7).** `--vault-strings` activa los bits 5 y 7 a la vez; cuando el bit 7 está presente, el loader ignora la tabla en claro anterior y lee en su lugar una tabla *cifrada*. El motivo: el contenedor se descifra una vez al cargarlo y su texto en claro — y con él toda la tabla de literales — permanece después en la memoria del proceso durante el resto de la petición. Con la tabla cifrada, el contenedor descifrado contiene texto cifrado, y un literal solo pasa a texto en claro cuando el programa lo lee de verdad, entrada a entrada, y se vuelve a borrar al final de la petición. Disposición del texto en claro (todas las longitudes en big-endian):

```
u32 table_bytes | u32 count | key_nonce 12 | wrapped_key 48 |
  count × ( u32 len | nonce 12 | ciphertext | tag 16 )  | PHP source
```

Una clave de datos de 256 bits por fichero se envuelve con la clave de contenido del paquete (`key_nonce` + `wrapped_key` de 48 bytes = clave de 32 B + tag GCM de 16 B); cada literal se sella con AES-256-GCM bajo esa clave de datos (`len` cuenta nonce + texto cifrado + tag, es decir, todos los bytes que le siguen). Límite honesto: un lector que pueda descifrar el contenedor puede desenvolver la clave de datos — esto no frena a un lector que pueda ejecutar el código o volcar el proceso en el momento adecuado, ni lo pretende. Elimina la propiedad que menos esfuerzo exigía: todas las cadenas secretas en un único bloque contiguo y ya descifrado. Un paquete solo con el bit 5 (sin el bit 7) es la forma anterior con la tabla en claro, y se sigue leyendo por compatibilidad.

**Carga útil de bytecode (bit 6 de los flags, objetivo O1).** Con este flag, el texto en claro cifrado no es código fuente PHP en absoluto, sino una *imagen de bytecode*: el `zend_op_array` del fichero, serializado con el código de persistencia de Zend OPcache adaptado a Envelock. El loader lo deserializa in situ y lo ejecuta; el compilador nunca ve el fichero, así que no hay código fuente descifrado en el proceso que interceptar. Su disposición:

```text
0   4   tag "EVB1"
4   8   magic "ENVELBC1"
12  32  bytecode identity of the PHP build that produced it (ASCII hex)
44  4   padding, always 0
48  8   u64be mem_size       size of the serialized program
56  8   u64be str_size       reserved, always 0
64  8   u64be script_offset  offset of the script record inside the program
72  8   u64be timestamp      reserved, always 0
76  4   u32be adler32        over the program bytes
80  …   the serialized program (pointers rewritten as offsets from here)
```

De lo que es una imagen se derivan dos vinculaciones, y ambas se aplican fallando en cerrado:

- **Vinculación a la compilación.** La identidad es un MD5 sobre la versión de PHP en ejecución, el build id de la extensión Zend (número de API, thread safety, debug, compilador), el modelo de datos y el tamaño de cada estructura que contiene la imagen, el tipo de VM y el último opcode, y el número de ranuras de extensión del op_array (más el propio `zend_system_id` en las compilaciones `-dev`). El loader la compara antes de desreferenciar nada y rechaza el fichero si difiere, así que una imagen solo se ejecuta en la versión y compilación de PHP que la produjo; vuelve a empaquetar para cada compilación de destino. Deliberadamente **no** es `zend_system_id`, que además incluye en su hash los hooks que instaló el proceso y por eso difiere entre las SAPI de una misma compilación (el manejador de Ctrl+C de la CLI de Windows, `pcntl` en una CLI de Linux): con él, `php-cgi` o PHP-FPM de la misma compilación rechazaban una imagen empaquetada con la CLI. Los manejadores se vuelven a seleccionar en tiempo de carga y las funciones internas se resuelven en tiempo de ejecución, así que se aplican los propios hooks del servidor.
- **Vinculación a la ruta.** `__DIR__`, `__FILE__` y la ruta de un `include`/`require` resuelto estáticamente son valores *de compilación*: quedan incrustados en la imagen como la ruta absoluta que tenía el fichero mientras se compilaba. Por eso `pack --bytecode` compila cada fuente en su ruta de despliegue (`--deploy-root`) y luego la vuelve a eliminar, y el paquete solo se ejecuta desde ahí. Esto es inherente al bytecode precompilado — la propia caché de ficheros de OPcache está vinculada a una ruta absoluta de la misma forma —, no una propiedad de este contenedor.

Aunque la firma Ed25519 verificada antes del descifrado es la frontera de confianza (la misma postura que el propio `file_cache` de OPcache), el deserializador además **trata una imagen firmada como hostil** como defensa en profundidad, y cada una de las comprobaciones siguientes falla en cerrado: valida que todo destino de rama o salto — `JMP`, los saltos condicionales, `CATCH`, `FE_FETCH`, las tablas de saltos de `SWITCH`/`MATCH` y los `BIND_INIT_STATIC_OR_JMP`/`JMP_FRAMELESS` específicos de cada versión — caiga en una opline real y alineada del mismo op_array (calculado exactamente como lo calcula la VM), rechaza los nombres de interfaces y traits NULL y, en PHP 8.5, rechaza los zvals `IS_PTR` sueltos, de modo que solo un literal genuino de constante con atributos pueda llevar uno. Todo esto se suma al endurecimiento anterior guiado por fuzzing (un mapa de propiedad de 1 byte por gránulo sobre la región serializada, el rechazo de reubicaciones solapadas y la guarda de seguridad frente a caídas que convierte cualquier acceso descontrolado restante en un rechazo limpio).

El flag es mutuamente excluyente con la bóveda (bit 5): la bóveda reescribe los literales como llamadas a `\__envelock_lit()` *en el código fuente*, y una imagen de bytecode no lleva código fuente en el que resolverlas.

Como el bit 6 quedaba fuera de la máscara de bits conocidos de un loader anterior a este formato (esa máscara antigua era `0x3F`), un loader así ve un bit desconocido y rechaza el fichero entero: un paquete de bytecode falla en cerrado en un loader que no puede ejecutarlo, en lugar de interpretarse erróneamente como código fuente. En el formato v2 actual, el bit 6 es un flag conocido y la máscara de bits conocidos es `0xFF` (`ENVELOCK_FLAGS_KNOWN`, véase la tabla de flags de arriba).

Cada entrada de la **tabla de destinatarios** ocupa 124 bytes:

| Offset | Bytes | Campo |
|---:|---:|---|
| 0 | 32 | Clave pública X25519 del destinatario (identifica la entrada) |
| 32 | 32 | Clave pública X25519 efímera de esta envoltura |
| 64 | 12 | Nonce GCM de la envoltura |
| 76 | 48 | Clave de contenido envuelta: 32 bytes + tag de 16 bytes |

La tabla se crea una vez por paquete y se copia idéntica en cada fichero.

## Envoltura de clave por destinatario (X25519 + HKDF + AES-GCM)

Para cada destinatario con clave pública `R_pub` se genera un par efímero `(E_priv, E_pub)`:

```text
secret       = X25519(E_priv, R_pub)
info         = "Envelock/kem/v2\0" || version(1) || project(16) || release(16) || E_pub(32) || R_pub(32)
wrap_key     = HKDF-SHA256(ikm = secret, salt = "", info = info, L = 32)
wrapped_key  = AES-256-GCM(wrap_key, wrap_nonce, content_key, AAD = info)
```

El `info` vincula la envoltura a la versión, al proyecto, a la release, a la clave efímera y al destinatario concreto, de modo que una entrada no puede reutilizarse para otro destinatario ni para otra release. El descifrado recrea `secret = X25519(R_priv, E_pub)`, deriva la misma `wrap_key` y autentica la clave de contenido. Sin `R_priv` no es posible.

## Cifrado y firma de los ficheros

```text
file_AAD = stub || header || relative path || recipient table
payload  = AES-256-GCM(content_key, file_nonce, original_source, file_AAD)
signature = Ed25519(maker_private_key, stub || header || path || table || payload)
```

`payload` incluye el tag de 16 bytes. `pack` usa una clave de contenido nueva en cada ejecución y contadores de 96 bits como nonces de fichero: no hay colisiones entre ficheros del mismo paquete. El nonce de fichero por defecto tiene el **bit más alto a cero**, lo que mantiene el dominio de nonces del cuerpo de los ficheros demostrablemente disjunto del dominio de nonces de la envoltura de la bóveda (el `key_nonce` que envuelve la clave de datos por fichero de la bóveda de literales cifrada, también bajo la clave de contenido), de modo que ambos nunca pueden colisionar bajo la misma clave en la propia primitiva. La firma del autor es común a sus paquetes; la capacidad de descifrar depende de tener la clave privada del destinatario.

## Orden de validación del loader

1. Detectar el stub a través del buffer del fichero que abre Zend; rechazar si hay cargada una extensión de depuración (salvo con `envelock.allow_debuggers=1`).
2. Comprobar el magic, la versión, los flags conocidos, la longitud de la ruta, el número de destinatarios, los límites de tamaño y la longitud exacta.
3. **Verificar Ed25519 antes de cualquier operación con claves o descifrado** (el magic, la versión, los flags, la ruta y el número de serie están dentro de la región firmada).
4. Política, todavía antes de descifrar: número de serie mínimo del proyecto (fichero de identidad), vinculación a la ruta, un solo proyecto y una sola versión por carpeta de paquete en la petición, y los flags del paquete (sin prepend/append, protección de inclusión, rechazo de FFI/`dl()`, árbol sellado, aplicación del manifiesto). Tras descifrar, con el flag de bóveda, se separa y analiza el prefijo de la tabla de literales y solo se compila el código fuente.
5. Para cada identidad configurada, localizar su entrada en la tabla por la clave pública X25519 (comparación en tiempo constante).
6. Derivar el secreto X25519 y la clave de envoltura (HKDF), y autenticar/desenvolver la clave de contenido.
7. Autenticar y descifrar el código fuente in situ, en el buffer en el que Zend leyó el fichero.
8. Compilar ese mismo handle de fichero con el compilador de ficheros original de PHP y, después, limpiar el buffer.

El fichero original permanece cifrado en disco. Se respetan las rutas y los mecanismos de apertura de Zend, incluidos `include_path` y las restricciones normales sobre las inclusiones.

## Anti-downgrade

El loader v2 acepta **solo** el magic `ENVLK02` y la versión 2. Un paquete v1 (`ENVLK01`, modelo simétrico más débil) se rechaza. Como el magic y la versión están dentro de la región firmada, no pueden alterarse sin invalidar la firma Ed25519.

## Fichero de identidad del servidor

Lo consume el loader mediante la directiva `envelock.identity` de `php.ini`. Es **secreto** (contiene claves privadas) y nunca se distribuye. Separa las claves de **destinatario** del **almacén de confianza** de desarrolladores de confianza (una lista de confianza por instalación, nunca tomada del paquete):

```text
magic "ENVLKID4" (8)        # 1.1 (C-29); pre-1.1 "ENVLKID3" and legacy "ENVLKID2" are still read
recipient_count  uint16 BE (1..64)
developer_count  uint16 BE (1..64)
recipients:  recipient_count × (x25519_priv 32 | x25519_pub 32)
developers:  developer_count × (ed25519_primary 32 | ed25519_recovery 32)
minimums:    optional, until the checksum (or the end of the file in ENVLKID3/ENVLKID2):
             n × (developer_primary_pub 32 | project UUID 16 | serial uint64 BE), n ≤ 256
checksum:    SHA-256 (32) over everything above (ENVLKID4 only; absent in ENVLKID3/ENVLKID2)
```

Un `ed25519_recovery` todo a ceros significa "sin clave de recuperación". El loader aplana los desarrolladores en una lista de firmantes de confianza (la clave principal y, si existe, la de recuperación). La confianza es **global por instalación**: un paquete se acepta si está destinado a cualquiera de las claves de destinatario y está firmado por **cualquier** firmante de confianza (principal o de recuperación). `developer_id = SHA256(primary_Ed25519_public_key)` identifica a cada desarrollador (para configurar, referenciar y auditar; no viaja en el paquete). El loader rechaza el fichero si otros usuarios locales pueden leerlo: en POSIX, si lo pueden leer el grupo u otros o si no pertenece al usuario del proceso; en Windows, si su propietario o alguna entrada de acceso no es la cuenta con la que se ejecuta PHP, SYSTEM, Administrators u OWNER RIGHTS. La clave pública de cada destinatario debe derivarse de su clave privada; si no, el fichero se rechaza.

Un **mínimo** rechaza los paquetes de ese proyecto cuyo número de serie sea menor (sin rollback a una versión firmada más antigua); se fija con `minimum set`. Cada mínimo está **vinculado al desarrollador** que lo fijó: su campo `developer_primary_pub` registra la clave principal del desarrollador cuyo paquete firmado lo justificó (o, para un mínimo `--project/--serial` fijado por el administrador, todo ceros = sin vincular). El loader aplica un mínimo a un paquete solo cuando el mínimo no está vinculado o lo fijó el **mismo** desarrollador que firmó el paquete, de modo que en un host que confía en varios desarrolladores uno no puede imponer una barrera de rollback sobre el proyecto de otro (ENV-AUD-14). Se siguen leyendo el cuerpo `ENVLKID3` anterior a la 1.1 y la disposición heredada `ENVLKID2` (mínimos de 24 bytes, sin vincular); `minimum set` reescribe el fichero en el formato actual (`ENVLKID4`, con el SHA-256 final, de modo que una inversión de bit — p. ej., en el número de serie de un mínimo, que el formato antiguo aceptaba en silencio — se detecta y el loader se niega a ejecutar).

## Metadatos y actualizaciones

`envelock-package.json` contiene identificadores, el número de serie, las opciones usadas y recuentos, sin claves. Es informativo y no lo consulta nada que tome decisiones: ni para descifrar ni tampoco `minimum set --package`, que lee el proyecto y el número de serie de la cabecera firmada de un fichero protegido del paquete (verificada contra los desarrolladores de confianza de la identidad). Cada fichero lleva su propia cabecera, ruta, tabla y firma. Dentro de una petición, el loader rechaza ficheros de distintos proyectos o versiones bajo la misma carpeta de paquete, así que no se puede colar un fichero de otra versión; no impone una actualización atómica: sustituye el paquete como un todo coherente (por ejemplo, cambiando un enlace simbólico).

## Configuraciones privadas cifradas (encoder)

Esta envoltura sirve para salvaguardar las identidades en la máquina del autor; **no se distribuye al cliente** y no altera el contenedor v2 de PHP.

```text
external JSON: kind=envelock-encrypted, format=1, kdf=scrypt-131072-8-1,
              salt=16 bytes hex, nonce=12 bytes hex, ciphertext=hex
key = scrypt(password, salt, N=131072, r=8, p=1, length=32)
AAD = UTF8("Envelock/private-config/v1")
ciphertext = AES-256-GCM(key, nonce, original private JSON UTF-8, AAD)
```

Los parámetros de la KDF se validan contra ese identificador fijo: no se aceptan costes arbitrarios proporcionados por el fichero. Las configuraciones se leen con un límite de 64 KiB y se comprueba la integridad antes de validar su esquema interno. La contraseña no se guarda en ese JSON.

El almacén por usuario (`store.sqlite`, 1.2.0) y sus copias de seguridad también son solo del lado del encoder y nunca llegan al cliente; su cifrado se resume en [TECHNICAL.md](TECHNICAL.md) §3 y [MANUAL.md](MANUAL.md) §7.1.
