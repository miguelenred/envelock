# Visión técnica de Envelock

[English](../TECHNICAL.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Un resumen condensado, para desarrolladores, de cómo funciona Envelock de extremo a extremo. Enlaza
con las referencias detalladas para la disposición exacta de los bytes, el modelo de amenazas
completo y el detalle de cada comando: [FORMATO.md](FORMATO.md) (formato binario y criptografía),
[SEGURIDAD.md](SEGURIDAD.md) (modelo de seguridad y límites), [MANUAL.md](MANUAL.md) (uso completo),
[HOSTING.md](HOSTING.md) (requisitos del servidor) y [RENDIMIENTO.md](RENDIMIENTO.md) (rendimiento).
Página del proyecto:
<https://miguelenred.es/envelock>.

## 1. En un párrafo

Envelock mantiene tu PHP fuera del texto legible. En la máquina del desarrollador, un **encoder**
(una CLI de Python) convierte un árbol de código fuente en **contenedores cifrados y firmados**. En
el servidor del cliente, un **loader nativo genérico** (una extensión de PHP) verifica la firma de
cada contenedor, recupera la clave del proyecto con la clave privada del propio servidor, autentica
el contenido y lo compila **en memoria**, de modo que el `.php` original nunca existe en claro en el
disco. El loader no lleva secretos incrustados: el mismo binario sirve a todos los clientes, y las
claves privadas solo están en un fichero de identidad secreto por servidor.

## 2. Los dos lados

```text
DEVELOPER'S PRIVATE MACHINE                 CLIENT'S SERVER
---------------------------                 ----------------
encoder (encoder/envelock.py)               PHP 8.2-8.6 + GENERIC loader (extension)
  signing identity (Ed25519)                identity file (secret):
  recipient public key (X25519)               x25519_private + trusted signer(s)
  original source tree                              |
        |                                           v
        |  pack                              verify Ed25519 signature
        v                                    locate the matching recipient entry
  encrypted + signed containers  ----ship--> X25519 + HKDF  ->  content key
  (ENVLK02 v2)                               authenticate + decrypt source in place
                                             compile with PHP's own compiler, run
```

- **Lado del encoder** — `encoder/envelock.py`, una CLI en Python puro (su única dependencia en
  tiempo de ejecución es `cryptography`; las opciones de transformación del código fuente también
  invocan una CLI de PHP 8, cuyo `tokenizer` les permite editar el código sin analizarlo mal). Nunca
  se ejecuta en el servidor del cliente.
- **Lado del loader** — una extensión de PHP compilada (`envelock.so` / `php_envelock.dll`), una
  compilación por versión menor de PHP / sistema operativo / CPU / modo de hilos (thread safety). Es
  **genérico**: no lleva claves dentro, así que un mismo binario sirve a cualquier identidad.
  Consulta [MANUAL.md §8-9](MANUAL.md#8-compilar-loaders) y [PLATAFORMAS.md](PLATAFORMAS.md).

## 3. Identidades y objetos

- **Owner (firmante).** Un par de claves Ed25519 que **firma** cada paquete. Su mitad privada nunca
  sale de la máquina del desarrollador. `developer_id = SHA256(primary public key)` lo identifica en
  un almacén de confianza. Una clave de **recuperación** opcional (un segundo firmante Ed25519)
  puede pasar a ser la principal sin recompilar los loaders ni tocar los servidores.
- **Destinatario (recipient).** Un par de claves X25519. Su mitad **pública** se usa para
  empaquetar; su mitad **privada** está en el fichero de identidad del servidor. Es una identidad
  lógica, no un candado ligado a una máquina. Cifrar para tu propia clave es el «modo personal».
- **Proyecto.** Un UUID estable para una aplicación; independiente del nombre o la ubicación de su carpeta.
- **Versión (release).** Un UUID nuevo y una clave de contenido nueva en cada ejecución de `pack`;
  todos los ficheros de esa ejecución comparten la clave, pero usan nonces distintos por fichero.
- **Fichero.** Un stub de seguridad + una cabecera autenticada + la carga útil cifrada + una
  etiqueta GCM + una firma Ed25519. Es autocontenido: lleva sus propios ID y su clave envuelta, y no
  necesita ningún servicio externo ni fichero de licencia.
- **Fichero de identidad del servidor.** Un binario secreto que vincula una o más claves
  **privadas** de destinatario al **almacén de confianza** de firmantes de confianza de cada
  instalación. Lo señala `envelock.identity` en `php.ini` (una directiva `PHP_INI_SYSTEM`, que se
  lee una vez al arrancar). Nunca se distribuye. Disposición exacta en
  [FORMATO.md](FORMATO.md#fichero-de-identidad-del-servidor).
- **Almacén del desarrollador** (opcional, solo del lado del desarrollador; el loader nunca lo lee).
  Un fichero SQLite por usuario con claves y proyectos (UUID, carpetas, claves, todas las opciones de
  pack, historial de versiones). Sin contraseña maestra, cada clave privada conserva su propio sobre
  scrypt + AES-256-GCM. Con ella, una clave de datos aleatoria sella cada fila con AES-256-GCM (AAD: id
  del almacén, tabla, id de fila), un HMAC con ella cubre todo el conjunto de filas y las claves públicas
  de los dos **accesos**, y se envuelve para esos dos accesos: la contraseña maestra y un código de
  recuperación de 125 bits, cada uno un par de claves X25519 derivado de scrypt(secreto), de modo que
  una clave de datos nueva se puede envolver para el acceso que no cambia sin conocer su secreto.
  Cambiar cualquiera de los dos secretos sustituye la clave de datos y vuelve a cifrar todas las filas.
  Las copias de seguridad vuelven a cifrar el fichero entero con su propia contraseña scrypt. Detalles:
  [MANUAL.md](MANUAL.md) §7.1.

## 4. El flujo del encoder

El ciclo de vida típico (todo el detalle en [MANUAL.md §6-7](MANUAL.md#6-crear-owner-y-destinatarios)):

1. `init-owner`: crea la identidad de firma Ed25519, con clave de recuperación por defecto (`--no-recovery` la omite).
2. `init-recipient`: crea el par X25519 de un destinatario; `export-public` extrae su clave pública
   (todo lo que el owner necesita para empaquetar).
3. `new-project`: genera un UUID de proyecto.
4. `pack`: cifra y firma un árbol de código fuente para uno o más destinatarios en una carpeta de salida nueva.
5. `export-identity` / `server-install`: construye el fichero de identidad secreto por servidor para el cliente.

Con el almacén, `store add-owner` / `store add-recipient`, `project new` y `project pack` hacen los
pasos 1–4 con las claves y opciones guardadas ([MANUAL.md](MANUAL.md) §7.1).

Las configuraciones privadas (`*.enc.json`) están **cifradas en reposo por defecto** con una
contraseña, mediante scrypt (`N=131072, r=8, p=1`) + AES-256-GCM; `--no-encrypt` existe solo para
material de prueba desechable y muestra una advertencia.

**`pack` por defecto** cifra `.php`, `.phtml`, `.inc` y `.php8` (sin distinguir mayúsculas de
minúsculas) y no copia nada más salvo que un patrón `--asset` lo autorice; se niega a copiar
ficheros que parecen secretos (`.env*`, ficheros de credenciales, claves) aunque un patrón glob de
assets coincida con ellos. Cada fichero registra su ruta relativa dentro del paquete (firmada), de
modo que los ficheros no pueden renombrarse ni intercambiarse, mientras que el paquete completo sí
puede moverse.

### Modos de protección (mutuamente excluyentes donde se indica)

- **Código fuente cifrado (por defecto).** La carga útil es el código fuente PHP original,
  descifrado en memoria y entregado al compilador normal de PHP.
- **Bytecode (`--bytecode`, objetivo O1).** La carga útil es una imagen `zend_op_array` precompilada
  (serializada con código de persistencia derivado de OPcache), así que el servidor nunca compila
  PHP para ese fichero y no queda código fuente descifrado en el proceso. Está ligada a la
  **compilación** exacta de PHP y a la **ruta de despliegue** (`--deploy-root`): ambas se exigen y,
  si no se cumplen, falla en cerrado (fail-closed). Es incompatible con la bóveda de literales.
  Desde la versión siguiente a la 1.2.0 también lo ejecutan los loaders thread-safe (ZTS/TS): el estado
  del deserializador es por hilo (`ZEND_TLS`), el búfer de salto y la pila de señales de la protección
  contra fallos son por hilo detrás de un puntero TLS initial-exec, y los manejadores de
  SIGSEGV/SIGBUS/SIGFPE/SIGILL se instalan una sola vez y encadenan con los anteriores los fallos que no
  son de la protección. La imagen debe venir de un CLI thread-safe de la misma compilación (el build id
  dice TS), y allí el emisor solo se ejecuta en la SAPI de línea de comandos.
- **Bóveda de literales (`--vault-strings`, objetivo O7).** Los literales de cadena de tiempo de
  ejecución se sacan del código compilado a una tabla por fichero que el loader resuelve bajo
  demanda (`\__envelock_lit(idx)`); desde O7, esa tabla está **cifrada en reposo** dentro del
  contenedor y cada literal se descifra solo cuando se lee, y se borra al final de la petición.

Transformaciones opcionales del código fuente (todas necesitan la CLI de PHP 8, todas hay que
activarlas de forma explícita y las arriesgadas indican **prueba el paquete**): `--strip-comments`,
`--compact`, `--encode-strings`, `--obfuscate` (variables locales) y las pasadas de nombres/flujo de
mayor riesgo. Políticas a nivel de contenedor que puede llevar un paquete: `--include-protection`,
`--no-prepend`, `--no-ffi`, `--sealed`, un manifiesto firmado para `verify` (`--manifest`), el
manifiesto firmado de tiempo de ejecución (se escribe por defecto; `--no-manifest` lo desactiva), y un
`--serial` que se compara con el mínimo de rollback del servidor. Consulta
[MANUAL.md §7 y §14](MANUAL.md#7-crear-y-cifrar-proyectos).

## 5. El contenedor (ENVLK02 v2)

`MAGIC = b"ENVLK02\0"`, `FORMAT_VERSION = 2`. Independiente del orden de bytes (endianness) y del
tamaño de los punteros; idéntico en Windows, Linux y macOS. Disposición de los bytes (tabla completa
en [FORMATO.md](FORMATO.md#disposición-de-los-bytes)):

```text
fixed PHP stub | 70-byte header | relative path | recipient table (N x 124) | ciphertext | GCM tag 16 | Ed25519 signature 64
```

El stub hace que un servidor sin loader **falle en cerrado** (`http_response_code(500); exit(1)`) y
usa `__halt_compiler()` para detener el parser: el código fuente **no** se reescribe como un script
basado en `eval()`.

**Criptografía.** La clave de contenido se **envuelve por destinatario**, de modo que nadie puede
descifrar sin la clave privada X25519 del destinatario:

```text
secret      = X25519(ephemeral_private, recipient_public)
wrap_key    = HKDF-SHA256(secret, info = version|project|release|ephemeral_pub|recipient_pub)
wrapped_key = AES-256-GCM(wrap_key, content_key)        # one entry per recipient
payload     = AES-256-GCM(content_key, source, AAD = stub|header|path|table)
signature   = Ed25519(owner_private, stub|header|path|table|payload)
```

El `info` vincula cada envoltura a la versión, el proyecto, la release, la clave efímera y el
destinatario, de modo que una entrada no puede reutilizarse en otro sitio. Se usa una clave de
contenido nueva en cada ejecución de `pack`, con nonces de contador que no pueden colisionar. El
loader v2 acepta **solo** `ENVLK02` versión 2 y rechaza la v1, más débil; y como el magic y la
versión están dentro de la región firmada, no se pueden degradar sin romper la firma.

## 6. Orden de validación del loader (en tiempo de ejecución)

El loader se engancha a la ruta de apertura de ficheros de PHP y, **antes de cualquier operación con
claves o de descifrar nada**:

1. Detecta el stub; rechaza el fichero si hay cargada una extensión de depuración (salvo con `envelock.allow_debuggers=1`).
2. Comprueba el magic, la versión, los flags conocidos, la longitud de la ruta, el número de
   destinatarios, el tamaño y la longitud exacta.
3. **Verifica la firma Ed25519** (el magic, la versión, los flags, la ruta y el serial están todos firmados).
4. Aplica la política, todavía antes de descifrar: mínimo de rollback, vinculación a la ruta, un
   proyecto/release por carpeta de paquete y por petición, y los flags del paquete.
5. Localiza la entrada de destinatario de esta instalación por clave pública X25519 (en tiempo
   constante), deriva la clave de envoltura (HKDF) y desenvuelve la clave de contenido.
6. Autentica y descifra el código fuente **in situ**, en el búfer en el que Zend ya leyó el fichero.
7. Compila ese mismo manejador con el propio compilador de PHP y después limpia el búfer.

Toda comprobación **falla en cerrado**. La firma Ed25519 es la frontera de confianza (la misma
postura que el `file_cache` del propio OPcache); además, el deserializador de bytecode trata una
imagen firmada como hostil y valida cada destino de salto, con un mapa de propiedad guiado por
fuzzing y una protección contra caídas (detalles en [FORMATO.md](FORMATO.md#disposición-de-los-bytes), «Carga
útil de bytecode»). La confianza es **global por instalación**: un paquete se ejecuta si va dirigido
a cualquiera de las claves de destinatario del host **y** está firmado por cualquier desarrollador
de confianza. Tras cambiar el fichero de identidad, hay que **reiniciar** PHP (se lee una vez al
arrancar).

## 7. Lo que protege y lo que no

Envelock impide que los ficheros distribuidos se lean como código fuente, e impide que el motor
público o las claves de otro desarrollador descifren paquetes destinados a otros destinatarios,
siempre sujeto a los supuestos criptográficos y a una implementación correcta. **No** es un
compilador a código máquina ni ofrece seguridad absoluta frente al propio operador de la máquina:
quien pueda leer el fichero de identidad del servidor, depurar el proceso de PHP o volcar la memoria
después del descifrado puede llegar al código. El cifrado complementa el aislamiento (separación de
procesos, permisos de ficheros); no lo sustituye. El modelo de amenazas completo está en
[SEGURIDAD.md](SEGURIDAD.md).

## 8. Notas de rendimiento

Las cachés por worker (firmas verificadas, paquetes desenvueltos, claves derivadas) hacen que el
coste asimétrico (Ed25519 + KEM X25519 + AES-GCM) se pague una vez por worker, no por petición. El
digest que indexa la caché por worker de ficheros verificados es SHA-256 en las CPU con instrucciones
SHA y BLAKE3 en las demás (la implementación oficial en C, incluida en
`extension/third_party/blake3/`); `envelock.cache_digest` (`auto`, `sha256`, `blake3`, `blake2b`)
fuerza uno. Para paquetes con el manifiesto de tiempo de ejecución (el valor por defecto) en un host
con un solo desarrollador, `envelock.manifest_fastpath` (activado por defecto) permite que el único
manifiesto firmado del paquete sustituya a la verificación de firma de cada fichero en su primera
carga (primera petición ~5 veces más rápida), y falla en cerrado. Las entradas del manifiesto son
SHA-256; con un digest de caché BLAKE3, el loader siembra desde `envelock-manifest-blake3.bin`, una
lista del BLAKE3 de cada fichero que el propio manifiesto lista (así su firma la cubre), y la primera
carga de un fichero necesita un digest, no dos. La seguridad prevalece sobre la
velocidad: una SAPI con workers residentes es la más rápida, pero mantiene residente el programa
descifrado. Las cifras medidas y los compromisos están en [RENDIMIENTO.md](RENDIMIENTO.md).

## 9. Por dónde seguir

| Tema | Documento |
|---|---|
| Cifrar un proyecto paso a paso | [QUICKSTART.md](QUICKSTART.md) |
| Uso completo, instalación, actualización, rotación de claves | [MANUAL.md](MANUAL.md) |
| Formato binario y criptografía (bytes exactos) | [FORMATO.md](FORMATO.md) |
| Modelo de seguridad, modelo de amenazas y límites | [SEGURIDAD.md](SEGURIDAD.md) |
| Requisitos del servidor, php.ini, hosting | [HOSTING.md](HOSTING.md) |
| Desplegar con Docker (imágenes listas para usar) | [DOCKER.md](DOCKER.md) |
| El asistente gráfico, pestaña a pestaña | [ASSISTANT.md](ASSISTANT.md) |
| Compilar loaders, bibliotecas y el asistente | [BUILDING.md](BUILDING.md) · [PLATAFORMAS.md](PLATAFORMAS.md) |
| Rendimiento y compromisos de despliegue | [RENDIMIENTO.md](RENDIMIENTO.md) |
| Revisiones, hallazgos y correcciones | [AUDITORIA.md](AUDITORIA.md) |

---

Envelock — protección de código fuente PHP. Página del proyecto: <https://miguelenred.es/envelock> (Apache-2.0).
