# Desplegar con Docker

[English](../DOCKER.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

El proyecto publica una imagen lista para usar, `ghcr.io/miguelenred/envelock`: la imagen oficial de PHP
CLI con el loader de Envelock ya instalado y activado, y **sin claves**. Le das el fichero de identidad
de tu servidor y tu paquete cifrado; no hay nada más que configurar. Esta guía explica la imagen, cómo
elegir su versión de PHP y cómo crear tu propia imagen para un servidor web. Lo que necesita un servidor,
en detalle, está en [HOSTING.md](HOSTING.md) §4.2.

## 1. En tres pasos

1. **Cifra tu proyecto** (con el asistente o con `pack`; consulta [QUICKSTART.md](QUICKSTART.md)) para
   la clave del servidor, y crea el fichero de identidad del servidor (`export-identity`, o la pestaña
   *Identidad del servidor* del asistente). Ese fichero es secreto.
2. **Elige la imagen de tu versión de PHP** (apartado 2).
3. **Ejecútala** con el fichero de identidad montado en `/run/secrets/envelock-identity`:

   ```bash
   docker run --rm --tmpfs /run/envelock \
     -v "$PWD/private/identity.bin:/run/secrets/envelock-identity:ro" \
     -v "$PWD/release/cliente-001/proyecto-a:/app:ro" \
     ghcr.io/miguelenred/envelock:1.2.0-php8.4 php /app/index.php
   ```

   `--tmpfs /run/envelock` es opcional pero recomendable: ahí guarda el entrypoint su copia de la
   identidad, en una memoria que solo ve este contenedor (apartado 5).

Sin comando, el contenedor muestra el estado del loader: `Trust store => loaded` significa que la
identidad está cargada, y `not configured`, que no ha encontrado ninguna.

## 2. Elegir la versión de PHP

Hay una imagen por versión de PHP, y se elige con la **etiqueta**, lo que va detrás de los dos puntos.
Usa la versión que necesite tu proyecto: el requisito `"php"` de su `composer.json`, o el PHP del servidor
para el que se escribió.

| Imagen | PHP |
|---|---|
| `ghcr.io/miguelenred/envelock:<version>-php8.2` | 8.2 |
| `ghcr.io/miguelenred/envelock:<version>-php8.3` (también `:<version>` y `:latest`) | 8.3 |
| `ghcr.io/miguelenred/envelock:<version>-php8.4` | 8.4 |
| `ghcr.io/miguelenred/envelock:<version>-php8.5` | 8.5 |
| `ghcr.io/miguelenred/envelock:<version>-php8.6` | 8.6 |

Cada versión tiene también una imagen **PHP-FPM**, `<version>-php8.x-fpm` (por ejemplo
`1.3.0-php8.4-fpm`), desde la versión siguiente a la 1.2.0: sobre la imagen oficial
`php:8.x-fpm-bookworm`, con su propia configuración de pool (el maestro arranca como root y lee la
identidad una vez, los workers se ejecutan como `www-data` y escuchan en el puerto 9000). La imagen FPM
oficial de PHP 8.6 es thread-safe, así que `-php8.6-fpm` lleva el loader thread-safe.

`<version>` es la versión de Envelock, por ejemplo `1.2.0`. Cada imagen lleva el último parche de su
versión de PHP en el momento de publicarse (por ejemplo 8.4.28). Se construyen sobre las imágenes oficiales
`php:8.x-cli-bookworm`, salvo la 8.6, sobre `php:8.6-nts-bookworm`: desde PHP 8.6 las imágenes oficiales
son thread-safe (ZTS) por defecto y solo las etiquetas `-nts` no lo son, y el loader de estas imágenes es
el no thread-safe. Comprueba cuál tienes:

```bash
docker run --rm ghcr.io/miguelenred/envelock:1.2.0-php8.4 php -v
```

El mismo nombre va en todas partes: en `docker run`, en el `image:` de Compose y en una línea `FROM`.

- Los **paquetes de código fuente** (lo normal) funcionan en cualquiera que cumpla lo que pide tu propio
  código.
- Los **paquetes bytecode** (`--bytecode`) quedan ligados a la compilación exacta de PHP que los generó:
  el loader los rechaza en cualquier otra. Fija la etiqueta exacta y cifra con ese mismo PHP.
- `:latest` es la imagen de PHP 8.3 de la última versión estable; no cambia por una versión preliminar
  ni porque se vuelva a compilar una versión anterior. En producción, fija una etiqueta de versión.
- Las etiquetas por versión se publican a partir de la 1.2.0; la 1.1.2 solo existe para PHP 8.3
  (`:1.1.2`).

## 3. Docker Compose

El fichero de identidad entra como secreto; para probar un sitio basta el servidor integrado de PHP:

```yaml
services:
  app:
    image: ghcr.io/miguelenred/envelock:1.2.0-php8.4
    command: ["php", "-S", "0.0.0.0:8080", "-t", "/app"]
    ports: ["8080:8080"]
    volumes: ["./release/cliente-001/proyecto-a:/app:ro"]
    tmpfs: ["/run/envelock"]
    secrets: [envelock-identity]
secrets:
  envelock-identity:
    file: ./private/identity.bin
```

## 4. Kubernetes

Crea un Secret con una clave llamada `envelock-identity`:

```bash
kubectl create secret generic envelock --from-file=envelock-identity=identity.bin
```

Monta solo esa clave en `/run/secrets/envelock-identity` (con `subPath`: un volumen Secret montado sobre
toda la carpeta `/run/secrets` tapa el token de la cuenta de servicio que Kubernetes monta en
`/run/secrets/kubernetes.io`, y el pod no arranca), y dale al contenedor un volumen en memoria propio en
`/run/envelock` para la copia:

```yaml
    spec:
      containers:
        - name: app
          image: ghcr.io/miguelenred/envelock:1.2.0-php8.4
          args: ["php", "-S", "0.0.0.0:8080", "-t", "/app"]
          volumeMounts:
            - { name: envelock, mountPath: /run/secrets/envelock-identity, subPath: envelock-identity, readOnly: true }
            - { name: envelock-private, mountPath: /run/envelock }
      volumes:
        - name: envelock
          secret: { secretName: envelock, defaultMode: 0400 }
        - name: envelock-private
          emptyDir: { medium: Memory, sizeLimit: 1Mi }
```

- Usa `args:`, no `command:`: `command:` sustituye el entrypoint de la imagen, que es el que instala la
  identidad.
- Un pod que no se ejecuta como root tiene que poder leer el secreto: define `securityContext.fsGroup`
  (y `defaultMode: 0440`), o el entrypoint se detiene con "is not a readable file".
- Monta `envelock-private` solo en este contenedor: todos los contenedores de un pod comparten
  `/dev/shm`, que es donde va la copia si no.

## 5. Cómo se instala la identidad

El loader rechaza un fichero de identidad que sea un enlace simbólico, cuyo dueño no sea el usuario que
arranca PHP o que puedan leer otros ([HOSTING.md](HOSTING.md) §3.2). Un bind mount conserva el dueño y el
modo de tu host, y Kubernetes presenta cada clave de un secreto como un enlace simbólico, así que el
entrypoint de la imagen no usa el fichero montado directamente: lo **copia** a una carpeta privada en
memoria, `envelock-<uid>`, cuyo dueño es el usuario con el que se ejecuta el contenedor (carpeta `0700`,
fichero `0400`), y apunta PHP a la copia. La carpeta se crea dentro de:

1. `ENVELOCK_PRIVATE_DIR`, si la defines (una ruta absoluta de letras, cifras y `/ . _ -`);
2. si no, `/run/envelock`, cuando hay un tmpfs montado ahí (`--tmpfs /run/envelock`, el `tmpfs:` de
   Compose, un `emptyDir` de tipo `Memory` en Kubernetes): memoria que no ve ningún otro contenedor;
3. si no, `/dev/shm`, con un aviso en el registro: los contenedores que comparten el espacio de nombres
   IPC de este (todos los de un pod de Kubernetes, `--ipc=host` o `--ipc=shareable`) pueden leerla ahí
   si se ejecutan con el mismo usuario.

**Sin la copia, desde tu propia imagen:** `envelock.identity_follow_symlinks = 1` permite que el loader lea
un secreto de Kubernetes donde está montado (`identity.bin -> ..data/identity.bin`), siempre que el
fichero al que llevan los enlaces sea **de root** y tenga modo `0400`/`0600`. Encaja con un maestro de
PHP-FPM que arranca como root y un secreto con `defaultMode: 0400` (los ficheros de los secretos son de
root). Un pod que ejecuta PHP con un usuario que no es root recibe el secreto legible por el grupo
(`fsGroup`), y el loader lo rechaza con la directiva o sin ella: sigue usando la copia de arriba, o un
init container que lo copie con el dueño adecuado.

- `docker exec <container> php …` también la encuentra cuando el contenedor se ejecuta como root (lo
  normal). Con `--user`, define tú `ENVELOCK_IDENTITY_PATH` para esos procesos, o arráncalos a través de
  `envelock-entrypoint`.
- Sin el secreto no se configura nada: el PHP sin cifrar funciona como siempre y los ficheros protegidos
  se rechazan ("no identity configured").
- Otra ruta para el secreto: `ENVELOCK_IDENTITY_SECRET` (el contenedor se detiene si ese fichero no
  existe). Un fichero que ya tengas colocado correctamente (un fichero normal cuyo dueño es el usuario
  del contenedor, con modo `0600` o más estricto): `ENVELOCK_IDENTITY_PATH`, que se usa tal cual.
- En estas imágenes OPcache no guarda en caché los scripts de línea de comandos `php`
  (`opcache.enable_cli=0`). Pero PHP 8.5 y 8.6 siempre cargan OPcache, y el servidor integrado
  (`php -S`) no es la línea de comandos: en las imágenes `-php8.5` y `-php8.6` arráncalo con
  `php -d opcache.enable=0 -S …`. Para un servidor web con OPcache, configúralo como en
  [HOSTING.md](HOSTING.md) §3.3.

**Ajustes de PHP en la imagen** (desde la versión siguiente a la 1.2.0), en
`conf.d/40-envelock-defaults.ini`: `enable_dl = Off` y `ffi.enable = 0` (un paquete `--no-ffi`, que
`recommend` activa, se niega a cargar mientras `dl()` o FFI puedan leer la memoria, y PHP sin `php.ini`
deja `enable_dl` activado), y `opcache.enable = 0` con `opcache.enable_cli = 0` (OPcache guardaría
opcodes descifrados; PHP 8.5 y posteriores lo cargan siempre). Para usar OPcache con el código en claro
de la misma aplicación, añade un ini posterior con `opcache.enable = 1`, `envelock.allow_opcache = 1` y
el árbol protegido en `opcache.blacklist_filename` ([HOSTING.md](HOSTING.md)).

## 6. Tu propia imagen (PHP-FPM, Apache)

Para PHP-FPM, el proyecto publica imágenes `-fpm` (§2) desde la versión siguiente a la 1.2.0. Para
Apache, o para añadir tus propias extensiones, crea tu propia imagen sobre la oficial `php:8.x-fpm` o
`php:8.x-apache` y añade allí el loader, con PIE o con el loader
precompilado de la versión: [HOSTING.md](HOSTING.md) §4.2 tiene los dos Dockerfiles (desde PHP 8.6
las etiquetas oficiales `fpm` y `apache` son thread-safe, así que el loader precompilado no
thread-safe no encaja en ellas: consulta ese mismo apartado). El fichero de identidad entra igual (un
secreto; dueño root, modo `0600`, porque el proceso maestro de FPM y Apache arrancan como root).

## 7. Comprobar la imagen

Cada imagen se compila desde el propio tag de su versión, sobre una imagen base fijada por digest; el
loader que lleva se comprueba contra el SHA-256 del asset de la versión, cuya atestación de GitHub
verificó la compilación como hecha por el workflow de release para ese tag; cada imagen pasa una prueba
de humo antes de publicarse; y la propia imagen lleva una atestación de procedencia:

```bash
gh attestation verify oci://ghcr.io/miguelenred/envelock:1.2.0-php8.4 --repo miguelenred/envelock \
  --signer-workflow miguelenred/envelock/.github/workflows/docker.yml --deny-self-hosted-runners
```

Las imágenes de la 1.2.0 las compiló una ejecución manual de `docker.yml` desde `main`, con el código
del tag 1.2.0, así que su atestación indica `refs/heads/main`: no añadas `--source-ref`.
