# Manual completo de Envelock 1.2.0

[English](../MANUAL.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

## Índice

1. [Qué protege y qué no](#1-qué-protege-y-qué-no)
2. [Arquitectura e identidades](#2-arquitectura-e-identidades)
3. [Requisitos y versiones](#3-requisitos-y-versiones)
4. [Instalar el encoder](#4-instalar-el-encoder)
5. [Custodia de claves y contraseñas](#5-custodia-de-claves-y-contraseñas)
6. [Crear owner y destinatarios](#6-crear-owner-y-destinatarios)
7. [Crear y cifrar proyectos](#7-crear-y-cifrar-proyectos)
8. [Compilar loaders](#8-compilar-loaders)
9. [Usar los binarios genéricos](#9-usar-los-binarios-genéricos)
10. [Instalar en Linux](#10-instalar-en-linux)
11. [Instalar en Windows](#11-instalar-en-windows)
12. [Instalar en macOS](#12-instalar-en-macos)
13. [Varios proyectos y clientes](#13-varios-proyectos-y-clientes)
14. [Frameworks, Composer y recursos](#14-frameworks-composer-y-recursos)
15. [Actualizar y rotar claves](#15-actualizar-y-rotar-claves)
16. [Diagnóstico y errores](#16-diagnóstico-y-errores)
17. [Tests y auditoría](#17-tests-y-auditoría)
18. [Publicar el repositorio y generar artefactos](#18-publicar-el-repositorio-y-generar-artefactos)
19. [Lista de comprobación para producción](#19-lista-de-comprobación-para-producción)
20. [Preguntas frecuentes](#20-preguntas-frecuentes)

## 1. Qué protege y qué no

El objetivo es que el cliente nunca reciba tus ficheros PHP en texto legible. En disco recibe contenedores cifrados. Cuando se ejecutan, un loader nativo comprueba su firma, recupera la clave del proyecto, autentica el contenido y lo compila en memoria.

El sistema no convierte automáticamente PHP a C, a ensamblador ni a opcodes independientes de Zend. Tampoco impide que un administrador modifique PHP, depure el proceso o capture el código fuente después del descifrado. El loader es genérico y no contiene claves, pero la clave privada del destinatario reside en el fichero de identidad del servidor, y quien lo lea puede descifrar. No existe seguridad absoluta frente al propietario de la máquina. Lo que sí está garantizado: sin esa clave privada (teniendo solo el motor público o las claves de otros) los paquetes no se pueden descifrar.

La protección sí impide la lectura directa del código fuente en los ficheros distribuidos y puede ser una barrera adicional para usuarios sin control del entorno. Si otra persona no debe ni siquiera acceder al loader o a los ficheros, también debes restringir permisos y separar procesos. El cifrado no sustituye al aislamiento.

Envelock se ofrece «tal cual» ("AS IS"), sin garantías y sin responsabilidad por lo que un tercero malintencionado pueda hacer con las aplicaciones, los servidores o los datos con los que se usa: consulta la [Exención de responsabilidad](../../README.es.md#exención-de-responsabilidad).

## 2. Arquitectura e identidades

```text
OWNER'S PRIVATE MACHINE                        CLIENT'S SERVER

Signing identity (Ed25519)                     PHP 8.2–8.6 + GENERIC loader
  private key: do NOT distribute               identity file (secret):
  public key -> identity file                    x25519_priv + trusted signer
        |                                             |
Recipient (X25519)                                    v
  private key -> identity file                 verify signature (Ed25519)
  public key -> for packaging                  locate the matching entry
        |                                      X25519 + HKDF -> content key
        v                                      authenticate and decrypt source
Encoder + original code                        compile and execute
        |
        v
Encrypted and signed files ------------------> application installation
```

**Owner:** identidad Ed25519 que firma los paquetes. Puede servir a varios clientes. Su clave privada nunca se distribuye.

**Destinatario:** un par X25519. Su clave **pública** se usa para empaquetar; su clave **privada** reside en el fichero de identidad del servidor que lo recibe. Es una identidad lógica, no un bloqueo a un ordenador concreto. «Modo personal» = cifrar para tu propia clave.

**Identidad del servidor:** un fichero binario (secreto) que combina la clave privada X25519 de uno o varios destinatarios con los firmantes de confianza. Se apunta a él con `envelock.identity` en `php.ini`. Un host puede tener varias identidades y así servir varios proyectos con claves distintas.

**Proyecto:** un UUID estable para una aplicación concreta. No se deriva de su carpeta. Puedes renombrar o mover la carpeta sin cambiar su identidad.

**Versión:** un UUID nuevo y una clave de contenido nueva en cada ejecución de `pack`. Todos los ficheros PHP seleccionados en esa ejecución comparten esa clave, pero usan nonces distintos por fichero.

**Fichero:** un stub de seguridad, una cabecera autenticada, el código fuente cifrado, una etiqueta GCM y una firma Ed25519. Es autosuficiente para localizar sus ID y su clave envuelta. No necesita ni un servicio externo ni un fichero de licencia adicional.

## 3. Requisitos y versiones

### Máquina del owner

- Python 3.10+ y los paquetes fijados por hash de `requirements.lock` (sección 4). La distribución solo de código fuente no incluye Python portable ni wheels para instalar sin conexión; la completa los incluye (`prebuilt/python/`, `prebuilt/python-wheels/`).
- Para compilar: las herramientas y cabeceras del PHP de destino, un compilador de C y OpenSSL 3.x (en Windows, el de la compilación de PHP: 4.x para PHP 8.6).
- Un código fuente original y un árbol de entrada de confianza, sin modificaciones concurrentes.
- Una carpeta de trabajo y una carpeta padre de destino privadas, no compartidas con usuarios hostiles.

### Servidor del cliente

- PHP 8.2, 8.3, 8.4, 8.5 u 8.6 con un loader de la misma ABI, arquitectura y TS/NTS.
- Las dependencias nativas del binario: en Windows solo lo que ya incluye la compilación oficial de PHP (`libcrypto-3-x64.dll`, o `libcrypto-4-x64.dll` con PHP 8.6, y el runtime de Visual C++); en Linux solo glibc 2.28 o posterior para los loaders precompilados (OpenSSL va enlazado en ellos); un loader que compiles tú mismo usa el OpenSSL 3 del sistema. Lista exacta, tabla por sistema y comandos de instalación: [HOSTING.md](HOSTING.md) §2.
- Permiso para cargar extensiones de PHP y para editar el `php.ini` que se lee al arrancar. Un cliente de hosting compartido no puede hacer ninguna de las dos cosas: tiene que hacerlo el proveedor ([HOSTING.md](HOSTING.md) §4.3).
- OPcache: desactivado (en `php.ini`, o solo para el sitio protegido por directorio, vhost o pool de FPM — los loaders compilados a partir del 2026-11-11 lo aceptan; los anteriores lo rechazaban), o activado si lo permites explícitamente (`envelock.allow_opcache=1` + `opcache.blacklist_filename` sobre el árbol protegido). La precarga (preloading) y `opcache.file_cache`, desactivados. Ni ionCube Loader ni SourceGuardian en el mismo PHP ([HOSTING.md](HOSTING.md) §3.3–3.4).
- Para comprobar un servidor antes de instalar nada: `scripts/envelock-preflight.php` ([HOSTING.md](HOSTING.md) §1).
- Latencia y opciones de despliegue (por petición frente a worker residente, con la contrapartida de seguridad de cada una, medidas): [RENDIMIENTO.md](RENDIMIENTO.md). La seguridad prevalece sobre la velocidad; una SAPI de worker residente es la más rápida, pero mantiene residente el programa descifrado.
- No necesita ni Python ni Internet para ejecutar los paquetes.

**No hay un único binario para las cinco versiones ni para los tres sistemas.** Cada versión menor cambia la ABI de PHP. El formato cifrado es común; la aplicación original también debe ser compatible con el PHP elegido. Usar funcionalidades de PHP 8.5 no las hace compatibles con 8.2.

Consulta el estado real, sin suponer que se han probado todas las combinaciones: [VERIFICACION.md](VERIFICACION.md).

## 4. Instalar el encoder

Descarga o clona el repositorio y trabaja desde su raíz.

Los lanzadores `envelock` / `envelock.cmd` usan el intérprete portable de `prebuilt/python/`, **incluido en la distribución completa** (la distribución solo de código fuente no lo incluye, y entonces el lanzador termina con instrucciones). En POSIX, si tu copia no conservó el bit de ejecución, invócalo como `sh ./envelock` o restaura el bit con `chmod +x envelock`. Usa tu propio Python de la siguiente manera.

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python encoder/envelock.py --help
```

Windows PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.lock
python encoder\envelock.py --help
```

**Instalación sin conexión:** la distribución completa incluye wheels de Python en `prebuilt/python-wheels/`; la distribución solo de código fuente no, ni tampoco las fuentes upstream de esas dependencias. Aporta un wheelhouse para la plataforma de destino obtenido por separado y verificado por hash, o instala desde un índice de confianza usando el lock anterior. Consulta [BUILDING.md](BUILDING.md).

Si tu política de PowerShell impide activar el entorno, ejecuta `.venv\Scripts\python.exe` directamente; no hace falta debilitar la política de ejecución de forma global.

Las dependencias directas están fijadas. `requirements.lock` (ejecución) y `requirements-dev.lock` (tests y herramientas de análisis) fijan cada dependencia con hashes y se resuelven de forma universal (Linux, macOS y Windows; Python 3.10+), así que la instalación recomendada es `python -m pip install --require-hashes -r requirements.lock` en cualquier plataforma. La CI instala de esta forma. Regenéralos con `uv pip compile --universal --python-version 3.10 --generate-hashes`.

Los paquetes se descargan durante la instalación/compilación. La ejecución del software cifrado sigue sin necesitar conexión. Para entornos de compilación aislados, prepara y verifica de antemano un wheelhouse y las dependencias nativas.

### Asistente gráfico (opcional)

Para un usuario menos técnico hay un asistente con ventanas que hace todo lo que hacen los comandos `pack`/de claves, en español o en inglés, sin la consola. Reutiliza el encoder, así que no tiene lógica propia.

- **Ejecutarlo desde el código fuente:** `python gui/envelock_gui.py` (necesita los mismos `cryptography` y `blake3` que el encoder, además de Tkinter, que los instaladores oficiales de python.org incluyen en Windows y macOS; en Linux instala `python3-tk`).
- **Ejecutables ya compilados:** la distribución completa incluye ejecutables para Linux x86-64 y Windows x64 en `prebuilt/assistant/`; la aplicación de macOS (Apple silicon, macOS 13+, sin notarizar: [PLATAFORMAS.md](PLATAFORMAS.md#firma-cuarentena-y-la-excepción-de-gatekeeper)) solo es el recurso de la GitHub Release `envelock-assistant-1.2.0-macos-arm64.zip`.
- **Ejecutable independiente (nada que instalar):** `bash scripts/build-gui.sh` compila en `dist/` un único ejecutable de ventanas autocontenido para el sistema operativo actual. PyInstaller no hace compilación cruzada: compila el ejecutable de Linux en Linux, el de macOS en macOS y el de Windows en Windows — o, desde Linux, bajo Wine con un Python de Windows que incluya Tkinter (receta completa: [BUILDING.md](BUILDING.md) §5):

  ```bash
  # una sola vez: un CPython portable de Windows con Tcl/Tk, dentro de un prefijo de Wine
  export WINEPREFIX=~/.envelock-wine
  # las bibliotecas y PyInstaller solo desde sus locks con hashes (un pseudoterminal evita una rareza de stdio de Wine):
  script -qefc "wine python.exe -m pip install --require-hashes -r requirements.lock" /dev/null
  script -qefc "wine python.exe -m pip install --require-hashes -r scripts/pyinstaller-Windows-AMD64.lock" /dev/null
  # compilar el .exe:
  script -qefc "wine python.exe -m PyInstaller --clean --distpath dist/win gui/envelock-assistant.spec" /dev/null
  # autocomprobar el resultado sin una pantalla real:
  xvfb-run script -qefc "wine dist/win/envelock-assistant.exe --selftest" /dev/null
  ```

  El ejecutable incluye Python, `cryptography` y `blake3`, así que el usuario final no instala nada. El asistente tiene pestañas para todo el flujo: **Proyectos** y **Almacén** (tus proyectos, claves, contraseña maestra y copias de seguridad, apartado 7.1), **Cifrar un proyecto**, **Recomendar** (sugiere opciones de protección para un proyecto), **Claves**, **Identidad del servidor**, **Rotación de claves**, **Licencia**, **Inspeccionar** y **Verificar**.

  *Quitar comentarios* y *Ofuscar variables locales* ejecutan tu propio PHP 8 CLI (usan el tokenizer de PHP para que el código nunca se analice mal). El asistente solo ejecuta un PHP que haya descargado él mismo o uno encontrado a través de las carpetas absolutas de `PATH` (nunca uno de la carpeta actual) y rellena el campo *PHP 8*; las instalaciones de PHP en las carpetas habituales (WampServer, XAMPP, Laragon, `C:\php`, Homebrew, `/usr/bin`) solo se *listan* para que elijas una con *Examinar*, porque cualquier usuario local puede crear carpetas como `C:\php*`. Comprueba ese PHP antes de empezar y dice qué falla (no encontrado, anterior a 8, sin `tokenizer`). Si no hay ningún PHP utilizable, en Windows ofrece descargar el PHP 8 oficial de php.net en una carpeta `php` junto al asistente — solo por HTTPS (se rechaza una redirección que salga de HTTPS), con su SHA-256 comprobado contra el mismo índice oficial, lo que demuestra que la descarga está completa y sin alterar, pero no es una firma — e instalar el runtime de Visual C++ de Microsoft si PHP lo necesita (solo si la firma de Microsoft es válida); en Linux/macOS muestra el comando de instalación. También puedes elegir un `php.exe` con *Examinar*, o desmarcar esas dos opciones.

  **Guía paso a paso de cada pestaña, con el comando equivalente exacto de cada botón: [ASSISTANT.md](ASSISTANT.md).**

## 5. Custodia de claves y contraseñas

Las configuraciones privadas (`init-owner`, `init-recipient`, `keygen`, `owner promote-recovery` y `owner new-recovery` sobre un fichero que no estaba cifrado) se **cifran por defecto** con una contraseña, que se pide dos veces en el terminal o se lee de `ENVELOCK_PASSWORD_FILE`. Sin terminal y sin esa variable, el comando se niega y no escribe nada. Usa una contraseña larga y aleatoria, no una frase predecible. Se exige un mínimo de 16 bytes, lo que por sí solo no demuestra una entropía suficiente.

El formato privado usa scrypt con los parámetros fijos `N=131072, r=8, p=1`, una sal aleatoria y AES-256-GCM. La derivación requiere memoria; reserva aproximadamente 128 MiB más la sobrecarga por cada operación concurrente.

Al abrir un fichero cifrado, la contraseña se pide en el terminal. Para automatizar sin ponerla en los argumentos del proceso:

```bash
# Crea este fichero con un gestor de secretos o un editor seguro, no con una contraseña real en el historial.
chmod 600 /path/private/password.txt
export ENVELOCK_PASSWORD_FILE=/path/private/password.txt
```

PowerShell:

```powershell
$env:ENVELOCK_PASSWORD_FILE = 'C:\private\password.txt'
```

La variable contiene una **ruta**, no la contraseña. En Windows, restringe su ACL al usuario que compila: el encoder lo comprueba y rechaza un fichero que pueda leer cualquier otra cuenta o grupo (solo se aceptan tú, el propietario del fichero, SYSTEM, Administrators y OWNER RIGHTS). No uses enlaces simbólicos para las configuraciones ni para el fichero de contraseña.

No guardes la contraseña junto a los ficheros cifrados en un repositorio o en una copia de seguridad sin proteger. Cifrar ambos y publicar también la contraseña anula esa defensa. Guarda copias de seguridad cifradas sin conexión y verifica que se restauran.

Con `--no-encrypt` (explícito, y muestra un aviso) los ficheros JSON contienen secretos legibles y se crean con el modo Unix `0600`; existe para material de prueba desechable, no para claves reales. El encoder no puede garantizar el borrado de memoria de todos sus objetos Python. Usa una máquina de confianza, un disco cifrado y políticas adecuadas de swap/volcados de memoria.

## 6. Crear owner y destinatarios

Una vez por owner:

```bash
python encoder/envelock.py init-owner --out private/owner.enc.json --with-recovery
```

Se genera también, por defecto, una **clave de recuperación** (un segundo firmante Ed25519) (`--with-recovery`, que los ejemplos mantienen, lo dice explícitamente; `--no-recovery` la omite; hasta la 1.2.0 la línea de comandos solo la creaba con `--with-recovery`, mientras que el asistente siempre la ofrecía marcada). Es recomendable: si el firmante principal se ve comprometido, `owner promote-recovery` la convierte en la principal y los paquetes firmados con ella ya funcionan en todos los servidores, sin recompilar el loader ni tocar antes los servidores (sección 15). `developer_id = SHA256(primary public key)` identifica a este owner en el almacén de confianza. Guarda la clave de recuperación con el mismo cuidado que la principal, idealmente sin conexión: `owner split-recovery --owner private/owner.enc.json --out recovery.enc.json` mueve la clave privada de recuperación a su propio fichero, con su propia contraseña (el fichero del owner conserva solo la clave *pública* de recuperación, así que `pack` deja de descifrarla en cada ejecución), y `owner promote-recovery --recovery recovery.enc.json` la usa cuando llegue el momento. (La promoción de la clave de recuperación del asistente gráfico todavía espera un fichero de owner combinado.)

Una vez por destinatario/cliente (un par X25519 privado):

```bash
python encoder/envelock.py init-recipient \
  --out private/cliente-001.enc.json --label cliente-001
python encoder/envelock.py export-public \
  --recipient private/cliente-001.enc.json --out release/cliente-001.pub.json
```

`export-public` extrae la clave pública del destinatario: es todo lo que el owner necesita para empaquetar. Los ficheros de claves existentes no se sobrescriben. La lectura valida los tipos, las longitudes y la coherencia de cada par. Si pierdes la identidad de firma o la clave privada de un destinatario, no hay forma de recuperarlas mediante ingeniería inversa del binario (el binario es genérico y no las contiene).

El **fichero de identidad del servidor** combina la clave privada del destinatario con el firmante de confianza. Es secreto, se crea una vez por servidor y nunca se distribuye ni se incluye en un commit:

```bash
python encoder/envelock.py export-identity \
  --recipient private/cliente-001.enc.json --owner private/owner.enc.json \
  --out /private/folder/identity.bin
```

Lo consume el loader a través de `envelock.identity` (consulta las secciones 10–12). Haz que su propietario sea el usuario que **arranca** PHP, con modo `0600` — o `root:root` con modo `0400`, que es lo que deja `server-install` y la más fuerte de las dos opciones para un servidor que hace prefork: root para PHP-FPM (el proceso maestro lo lee al arrancar) y Apache, o el usuario que ejecuta un script CLI. No el usuario del pool/worker: el loader lo rechazaría, y con root como propietario los workers no pueden leer las claves privadas en absoluto (sección 10). En Windows, restringe su ACL (sección 11). Si el owner tiene clave de recuperación, `export-identity` la incluye en el almacén de confianza, para que un paquete firmado con la clave de recuperación también se verifique. En un servidor, prefiere **`server-install`** a copiar el fichero a mano: lo escribe como `root:root` con modo `0400` y después lo verifica en lugar de suponerlo (objetivo O5). En Windows crea el fichero de solo lectura con una ACL protegida (SYSTEM, Administrators y la cuenta que ejecuta el comando, nada heredado), establecida en el momento de la creación y verificada desde el fichero abierto; después concede lectura a la cuenta de servicio de PHP y elimina tu propia entrada si PHP se ejecuta con otra cuenta (sección 11). `--owner-user` es solo para POSIX.

```
sudo python encoder/envelock.py server-install \
  --recipient recipient.json --owner owner.json \
  --out /etc/envelock/identity.bin
```

  - **Requiere root** y, si no lo tiene, se niega en lugar de escribir un fichero que solo parece instalado: un fichero `0400` propiedad de quien ejecutó el comando sigue siendo legible por ese usuario y por cualquier cosa que comparta la cuenta, que es justo la exposición que esto existe para eliminar.
  - **Se niega a sobrescribir** un fichero existente. Un fichero de identidad decide qué proyectos puede servir un host y en qué desarrolladores confía; sustituir uno por accidente no es un error que deba pasar en silencio. Elimínalo primero si de verdad quieres sustituirlo.
  - `--recipient` se puede repetir, para un host que sirve varios proyectos desde un único fichero de identidad.
  - El resultado se verifica con `stat` antes de que el comando informe de éxito, y se elimina si el propietario o los permisos no se aplicaron (un `umask`, o un sistema de ficheros que ignora los bits de modo, pasarían si no inadvertidos).
  - Apunta `envelock.identity` a él en el `php.ini` **compartido**, no en un pool: el proceso maestro lo lee al arrancar, antes de aplicar la configuración de los pools. El fichero puede contener **varios destinatarios y varios desarrolladores de confianza** (un almacén de confianza por instalación); la confianza es global: el host abre cualquier paquete dirigido a una de sus claves y firmado por cualquier desarrollador de confianza.

Para construir ese almacén de confianza de forma incremental (añadiendo proyectos a un host sin regenerarlo entero), usa `recipient add`, que crea o amplía el fichero de identidad de forma atómica:

```bash
python encoder/envelock.py recipient add \
  --identity /private/folder/identity.bin \
  --recipient private/cliente-002.enc.json --owner private/owner.enc.json
```

`keygen owner` y `keygen recipient` son alias de `init-owner`/`init-recipient` (aceptan `--with-recovery`/`--no-recovery` y `--label`, respectivamente). Para revisar lo que contiene un artefacto **sin exponer secretos**, usa `inspect`:

```bash
python encoder/envelock.py inspect release/cliente-001/proyecto-a/index.php   # package: ids, number and public keys of recipients, size
python encoder/envelock.py inspect /private/folder/identity.bin              # trust store: recipients, developer_id, whether there is recovery
python encoder/envelock.py inspect private/owner.enc.json                    # config: public key and developer_id; never the private one
```

## 7. Crear y cifrar proyectos

Genera el ID:

```bash
python encoder/envelock.py new-project
```

Guarda el UUID que se emite. Para probar el ejemplo puedes usar `752581f8-d239-44f6-a85e-49a892040ca8`:

```bash
python encoder/envelock.py pack \
  --owner private/owner.enc.json --recipient release/cliente-001.pub.json \
  --project 752581f8-d239-44f6-a85e-49a892040ca8 \
  --source examples/project-a --output release/cliente-001/proyecto-a
```

Opciones de `pack`:

| Opción | Significado |
|---|---|
| `--owner` | Identidad de firma privada |
| `--recipient` | La clave **pública** de un destinatario (`.pub.json`) o tu propio `recipient.json` privado (se deriva su parte pública); se puede repetir. Cifra el paquete para cada uno. Un destinatario cifrado debe exportarse antes a una clave pública |
| `--project` | El UUID estable del proyecto |
| `--source` | Árbol original de confianza |
| `--output` | Una carpeta nueva, fuera del árbol de origen y sin anidamiento inverso |
| `--asset` | Patrón de ficheros que se copian sin cifrar; se puede repetir. `/` o `\` como separador; sin distinguir mayúsculas y minúsculas en Windows |
| `--exclude` | Patrón de ruta relativa que se excluye; se puede repetir. Una carpeta que coincide se excluye con todo su contenido (y nunca se recorre); `/` o `\` como separador; sin distinguir mayúsculas y minúsculas en Windows |
| `--php-ext` | Una extensión adicional que se trata como PHP, por ejemplo `.module` |
| `--strip-comments` | Elimina comentarios y docblocks antes de cifrar (menos memoria por petición; ver más abajo). Necesita un PHP 8+ CLI con la extensión `tokenizer` |
| `--obfuscate` | Da nombres cortos a las variables locales antes de cifrar (sección 14). Mismo requisito de PHP CLI |
| `--compact` | Colapsa los espacios en blanco y elimina los comentarios antes de cifrar (un espacio entre tokens; **no se conservan los números de línea**). Mismo requisito de PHP CLI. Combínalo con `--obfuscate`/`--strip-comments` |
| `--encode-strings` | Reescribe los literales de cadena como escapes de bytes `\xNN` antes de cifrar (mismo valor; oculta SQL, mensajes y rutas). Las cadenas interpoladas y heredoc/nowdoc se dejan como están. Mismo requisito de PHP CLI |
| `--obfuscate-methods` | Renombra los métodos **privados** que solo se llaman mediante `$this->`/`self::`/`static::`. Se omite cualquier método cuyo nombre se use dinámicamente, como cadena o sobre otro objeto (consulta la sección 14). Mismo requisito de PHP CLI. **Prueba el paquete.** |
| `--obfuscate-properties` | **ALTO RIESGO.** Renombra las propiedades **privadas de instancia** que solo se usan como `$this->name`. Rompe los objetos serializados antes de la ofuscación (`serialize`, sesiones, cachés). Las clases que serializan, usan los métodos mágicos `__get`/`__set`, `get_object_vars` o Reflection, o en las que el nombre se usa en otro sitio, no se tocan. Mismo requisito de PHP CLI. **Prueba el paquete.** |
| `--obfuscate-flow` | Inserta al principio de cada función/método una rama con un predicado opaco cuya sentencia muerta nunca se ejecuta. El comportamiento y los números de línea no cambian; se omiten las funciones que usan `goto`. Una capa modesta (no es aplanamiento del flujo de control). Mismo requisito de PHP CLI. **Prueba el paquete.** |
| `--obfuscate-flatten` | Reescribe el cuerpo de cada función/método con nombre cuyas sentencias sean código simple como un bucle de despacho (`while(true){switch($__envlk_st){ ... }}`) cuyas etiquetas de estado son **aleatorias**, no secuenciales. Se conservan el texto de las sentencias y los números de línea. Los generadores, `goto`, las declaraciones anidadas, `include`/`eval`, las variables dinámicas, `compact`/`extract`/`get_defined_vars`/`parse_str` y `declare` se dejan tal como están escritos y se cuentan en el informe de empaquetado. No se puede combinar con `--virtualize`. Mismo requisito de PHP CLI. **Prueba el paquete.** |
| `--obfuscate-names` | Renombrado opcional de las clases, interfaces, traits, enums y funciones globales elegibles en un paquete **cerrado**. Las referencias externas o las búsquedas dinámicas pueden romperse. Los paquetes con namespaces se rechazan salvo que también se indique la opción AST experimental, que es independiente. Nunca lo actives para código de frameworks. **Prueba el paquete completo.** (sección 14) |
| `--obfuscate-names-ast` | **Experimental, activación opcional adicional**; requiere `--obfuscate-names`. Activa el renombrado basado en AST para un paquete cerrado con namespaces; **no para frameworks, autoloaders PSR-4/classmap, reflexión ni nombres referenciados desde fuera**. Las heurísticas no pueden demostrar que sea seguro. (sección 14) |
| `--obfuscate-names-allow KIND:FQN` | **Lista de permitidos estricta** opcional para la pasada AST experimental; repítela para cada `type:FQN` o `function:FQN`. Requiere los dos flags de nombres. Solo se renombran las declaraciones listadas; una entrada desconocida, insegura o que no se puede reescribir aborta el empaquetado. Esto no demuestra que la aplicación esté cerrada (sección 14). |
| `--vault-strings` | Mueve los literales de cadena que están en una posición de ejecución a una bóveda por fichero que resuelve el loader (`\__envelock_lit(idx)`), para que no se conserven como constantes en el código compilado (oculta SQL, mensajes y rutas de un volcado del código cargado). Desde O7, la tabla de la bóveda está **cifrada en reposo** dentro del contenedor y cada literal se descifra solo al leerlo. Los literales de las expresiones constantes se quedan en línea. Añade aproximadamente una llamada por cada acceso a un literal de la bóveda. Mismo requisito de PHP CLI. **Prueba el paquete.** (sección 14) |
| `--bytecode` | Distribuye cada fichero como **bytecode precompilado** en lugar de código fuente cifrado: el servidor nunca compila PHP para él, así que no hay código fuente descifrado en memoria que interceptar (sección 14). Necesita un PHP CLI de la compilación exacta del servidor de destino con una compilación del loader con emisor (`--enable-envelock-bcemit`; ningún loader de producción ni precompilado lo tiene), y `--deploy-root`. Solo NTS: los loaders thread-safe ejecutan solo paquetes de código fuente. Incompatible con `--vault-strings`. **Prueba el paquete.** |
| `--deploy-root` | Ruta absoluta en la que se desplegará el paquete. **Obligatoria con `--bytecode`**: `__DIR__`, `__FILE__` y las rutas de `include` resueltas quedan grabadas en el bytecode, así que los fuentes se compilan ahí (y se vuelven a eliminar), y después el paquete solo funciona desde esa ruta |
| `--bytecode-php` | PHP CLI que se usa para compilar el bytecode (por defecto: `--php`). **Debe** ser la misma versión y compilación que el PHP que ejecutará el paquete |
| `--bytecode-loader` | Ruta de una compilación del loader de Envelock con emisor (`--enable-envelock-bcemit`) que se carga en ese PHP CLI, cuando su configuración no activa ya una |
| `--bytecode-compat exact\|minor` | A qué queda ligada una imagen de bytecode. `exact` (por defecto): a la compilación exacta de PHP que la generó, así que cualquier actualización de PHP en el servidor obliga a volver a empaquetar. `minor`: a cualquier versión de parche de la misma versión menor de PHP (empaquetada con 8.3.6, se ejecuta en 8.3.36) con las mismas opciones de compilación (thread safety, depuración, compilador, arquitectura); una versión menor nueva (8.3 → 8.4) sigue obligando a volver a empaquetar. Necesita un loader de empaquetado de esta versión o posterior, y el servidor también (un loader anterior rechaza estas imágenes) |
| `--manifest` | Escribe un `envelock-manifest` firmado de todo el árbol (el SHA-256 de cada fichero). Compruébalo después con `verify` para detectar un fichero eliminado, añadido, modificado o intercambiado |
| `--php` | PHP CLI que usan las transformaciones del código fuente, incluido `--obfuscate-names` y sus opciones AST/lista de permitidos (por defecto `php`). Un nombre sin ruta se busca solo en las carpetas absolutas de `PATH` — nunca en la carpeta actual, donde un proyecto que se está empaquetando podría colocar un `php.exe`. `--bytecode` usa `--bytecode-php`, o este cuando aquel no se indica |
| `--include-protection` | Los ficheros protegidos solo se ejecutan como punto de entrada o cuando los carga código protegido del mismo proyecto (sección 14) |
| `--no-prepend` | Se niega a ejecutarse cuando `auto_prepend_file` o `auto_append_file` están definidos (sección 14) |
| `--no-ffi` | Se niega a ejecutarse mientras FFI o `dl()` sean accesibles; pueden leer el código descifrado de la memoria del proceso (sección 14) |
| `--sealed` | Árbol sellado: una vez que un fichero protegido del paquete se ha cargado en el proceso PHP, rechaza el PHP plano (sin cifrar) durante el resto de la petición, esté donde esté (bajo la carpeta del paquete incluso antes: en cuanto el worker ha visto el paquete), y rechaza `eval()`. Defensa en profundidad, no una barrera por sí sola: no cubre un proceso nuevo ni la memoria compartida de OPcache (sección 14) |
| `--enforce-manifest` / `--no-manifest` | El manifiesto binario firmado de ejecución se escribe **por defecto** (detección de borrados al cargar, y el `manifest_fastpath` de ~5×, sección 14). `--enforce-manifest` es la forma explícita; `--no-manifest` lo desactiva |
| `--serial` | Número de versión, que se compara con el mínimo del servidor (por defecto: la hora actual en **nanosegundos** desde la época Unix, así que los empaquetados posteriores tienen un valor mayor; sección 15) |
| `--allow-demo` | Permite las claves de demostración PÚBLICAS (solo para pruebas). Por defecto `pack` las rechaza, porque sus mitades privadas están publicadas, así que un paquete hecho con ellas no protege nada |
| `--allow-secret-assets` | Permite recursos de configuración cuyo contenido parece una credencial (**no** se cifran); úsala solo después de revisarlos. El material de claves privadas se rechaza siempre |
| `--allow-asset PATRÓN` | Repetible. Incluye los recursos que nombra el patrón aunque su nombre (`.pem`, `.key`, `.sqlite`, `.db`, `.sql`, `.bak`, `credentials.json`, `.npmrc`...) o un contenido que parece una credencial los rechazaría: la forma acotada de `--allow-secret-assets`, para ficheros que has revisado. Nunca levanta el rechazo del PHP (por extensión o contenido), de los ficheros de claves de Envelock (`identity*.bin`, `owner*.json`, `recipient*.json`) ni del material de claves privadas, ni el de las carpetas excluidas y `.env*` |
| `--skip-symlinks` | Deja fuera del paquete los enlaces simbólicos y las uniones (junctions), con un aviso que los lista, en vez de negarse a empaquetar (lo que hace por defecto). Nunca se siguen |
| `--target {portable,linux}` | Portabilidad de los nombres de fichero: `portable` (por defecto) rechaza los nombres que rechazaría un servidor Windows o POSIX; `linux` permite los que acepta un servidor Linux pero Windows reserva (`aux.php`, `con.php`, puntos finales…) |

Por defecto se cifran `.php`, `.phtml`, `.inc` y `.php8`, sin distinguir mayúsculas y minúsculas. No se copia ningún otro fichero salvo los recursos autorizados. Un fichero PHP tiene prioridad sobre un patrón de recurso: no se copia en claro solo por `--asset '*'`. Un `--asset` que no copia nada — ningún fichero coincide con él, también está excluido, o nombra una ruta que `pack` nunca copia (`.env*`, `.git`, `.ssh`, `.netrc`, …) — se notifica con el motivo: una línea `WARNING` en la línea de comandos, `assets_not_copied` en el resultado de `pack_tree`, una línea en el resumen del asistente. Las versiones anteriores lo descartaban en silencio (auditoría externa 2026-11-12, H-08).

Ejemplo con recursos:

```bash
python encoder/envelock.py pack \
  --owner private/owner.enc.json --recipient release/cliente-001.pub.json \
  --project 752581f8-d239-44f6-a85e-49a892040ca8 \
  --source /path/application --output release/client-001/application \
  --asset '*.css' --asset '*.js' --asset '*.png' --asset '*.woff2' \
  --exclude 'tests/*' --exclude 'debug/*'
```

Los patrones se aplican a la ruta relativa completa, con `/`, y distinguen mayúsculas y minúsculas. `*` puede cruzar `/`. Inspecciona siempre el paquete; no uses patrones amplios sobre un árbol mezclado con secretos.

Se rechazan los recursos con etiquetas `<?php`/`<?=`, las copias de seguridad peligrosas, los ficheros de claves conocidos y los descriptores de Envelock renombrados. Es una defensa conservadora, no un detector universal de información sensible. Twig, SQL, JavaScript, las plantillas y los datos de negocio no se vuelven privados por copiarse como recursos.

`.env*`, los repositorios, los ficheros de credenciales (`.npmrc`, `.netrc`/`_netrc`, `.git-credentials`, `.pgpass`, `.docker/`) y otros directorios peligrosos se excluyen sin distinguir mayúsculas y minúsculas, y se rechaza un recurso cuyo contenido parezca una credencial (tokens, claves `"auth":`, URL `user:password@`, claves privadas); `--allow-secret-assets` deja pasar un recurso con aspecto de credencial ya revisado, pero nunca material de claves privadas. Las configuraciones de entorno reales se aprovisionan por separado. Se rechazan los enlaces simbólicos, los ficheros especiales, las rutas reservadas de Windows y las colisiones por mayúsculas/minúsculas o por normalización Unicode.

Límites: 16 MiB de código fuente por fichero y 64 MiB por recurso. Las lecturas están acotadas y se detectan los cambios de tamaño/mtime durante la lectura. Eso no crea una instantánea segura de un árbol hostil: trabaja con una copia de confianza e inmóvil.

Cada fichero protegido lleva su ruta relativa dentro del paquete (firmada): el loader solo lo ejecuta desde una ubicación que termine en esa ruta, así que los ficheros no se pueden renombrar ni intercambiar dentro de un paquete, mientras que el paquete entero sí se puede mover. En Windows y macOS la comparación ignora las mayúsculas y minúsculas ASCII, como sus sistemas de ficheros. En una misma petición, todos los ficheros protegidos bajo la misma carpeta de paquete deben proceder del mismo proyecto y de la misma versión: se rechaza un fichero copiado desde otra versión.

El destino se reserva en exclusiva. **Su publicación no es una transacción atómica del despliegue:** durante el movimiento puede existir un árbol parcial, y un apagado brusco puede dejarlo incompleto. Empaqueta fuera del directorio servido y despliega solo tras un resultado correcto y una revisión. `envelock-package.json` es información de diagnóstico, no una licencia ni un manifiesto global firmado.

### 7.1 Proyectos y claves en el almacén (SQLite)

En lugar de ficheros de clave sueltos y un UUID que tienes que apuntar, puedes guardarlo todo en un almacén por usuario: tus claves y cada proyecto con su UUID, sus carpetas, la clave de firma, las claves de los servidores, todas las opciones de `pack` y su historial de versiones. Lo usan las pestañas **Proyectos** y **Almacén** del asistente, y también los comandos `store` y `project`. Es solo del lado del desarrollador: un servidor nunca lo lee (lee `identity.bin`).

- Dónde: `%LOCALAPPDATA%\Envelock\store.sqlite` en Windows, `~/.local/share/Envelock/store.sqlite` en los demás; `ENVELOCK_STORE` o `--store` eligen otro fichero. Se crea con modo `0600` (una ACL solo del propietario en Windows), y su carpeta tiene que ser solo tuya: SQLite escribe a su lado un journal que toma los permisos de la carpeta, así que se rechaza una carpeta que otras cuentas puedan leer o escribir (la que crea el almacén se crea privada). Solo las órdenes que añaden algo (una clave, un proyecto) crean un almacén; las demás dicen que aún no hay ninguno.
- Las claves hechas antes se importan tal cual: `envelock.py store import-key owner.enc.json recipient.json cliente-001.pub.json` (owner, recipient, clave pública o descriptor de desarrollador; los ficheros cifrados piden su contraseña). Un paquete cifrado antes se convierte en un proyecto con su UUID y las opciones que registra su `envelock-package.json`: `envelock.py project import release/cliente-001/proyecto-a`. Las claves se exportan de vuelta a los mismos ficheros (`store export-key`; una clave privada, siempre cifrada).
- Proyectos: `project new NAME --source DIR --output DIR --owner-key LABEL --recipient-key LABEL` (`--recommend` parte de lo que sugiere `recommend`, exclusiones de ficheros incluidas, salvo `--bytecode`, que necesita un php de la compilación exacta del servidor, un loader de empaquetado con el emisor y `--deploy-root`: una nota indica cómo activarlo con `project set`), `project set NAME` con cualquier opción de `pack` (`--strip-comments`, `--exclude 'vendor/*'`…; `--clear OPTION`, por el nombre de la opción de pack, como `strip-comments` o `no-manifest`, la desactiva de nuevo), `project show`, `project pack NAME` (empaqueta exactamente lo mismo que `pack` con las mismas opciones, muestra las mismas notas y avisos, y registra la versión; `--output` envía una versión a otra carpeta nueva). Las carpetas se guardan como rutas absolutas. Un nombre o una etiqueta no pueden ser solo cifras (se leerían como un id). La versión paso a paso está en [QUICKSTART.md](QUICKSTART.md) («El mismo flujo con proyectos») y, para el asistente, en [ASSISTANT.md](ASSISTANT.md).

```bash
python encoder/envelock.py store add-owner --label me --with-recovery
python encoder/envelock.py store add-recipient --label cliente-001
python encoder/envelock.py project new "Proyecto A" --source examples/project-a \
  --output release/cliente-001/proyecto-a --owner-key me --recipient-key cliente-001
python encoder/envelock.py project pack "Proyecto A"
```

**Nada secreto se guarda en claro.** Sin contraseña maestra, cada clave privada del almacén conserva su propio sobre, el mismo scrypt + AES-256-GCM que un fichero de clave, y se pide al usarla; las opciones de un proyecto no son secretas (rutas y opciones) y se guardan tal cual. Con contraseña maestra (`store set-master-password`, o *Activar contraseña maestra* en el asistente), una clave de datos aleatoria cifra **todas** las filas — nombres, opciones, claves — con AES-256-GCM, cada fila ligada al almacén y a su propio sitio (una fila movida o pegada desde otro almacén no se abre), un HMAC con esa clave cubre todo el conjunto de filas, y el asistente la pide al iniciarse. Cambiar la contraseña o el código de recuperación, o recuperar, sustituye la clave de datos y vuelve a cifrar todas las filas: una copia antigua del almacén, abierta con una contraseña filtrada, no revela nada escrito después. Cada cambio es una transacción de SQLite, así que dos ventanas del asistente u órdenes sobre un mismo almacén se turnan, y una operación preparada mientras otra cambiaba el almacén se rechaza en lugar de sobrescribirlo.

**Si se olvida la contraseña maestra.** Al activarla se muestra una sola vez un **código de recuperación** (25 caracteres, 125 bits aleatorios; el asistente te pide que lo vuelvas a escribir). El código abre el almacén y fija una contraseña nueva (`store recover`); `store new-recovery-code` lo sustituye. Es tan fuerte como una contraseña aleatoria muy larga, así que guardarlo en papel o en un gestor de contraseñas, lejos del ordenador, no debilita el almacén. **Si pierdes la contraseña y el código, nada del almacén se puede recuperar, ni por ti ni por nadie**: no hay puerta trasera. Haz copias de seguridad.

**Copias de seguridad.** `store backup --out FILE` escribe el almacén entero cifrado otra vez con una contraseña de copia (scrypt + AES-256-GCM, así que ni los nombres de los proyectos salen del equipo en claro); `store restore --in FILE` la comprueba (contraseña, integridad, que sea un almacén de Envelock) y la copia dentro del almacén con el propio bloqueo de SQLite (un asistente que lo tenga abierto ve el cambio), conservando una copia del almacén que sustituye a su lado como `store.sqlite.before-restore-<fecha>-<aleatorio>`. Un almacén restaurado conserva la contraseña maestra y el código de recuperación que tenía al hacer la copia. Sin terminal, las contraseñas se leen de ficheros, como `ENVELOCK_PASSWORD_FILE`: `ENVELOCK_MASTER_PASSWORD_FILE`, `ENVELOCK_NEW_MASTER_PASSWORD_FILE`, `ENVELOCK_BACKUP_PASSWORD_FILE` y `ENVELOCK_RECOVERY_CODE_FILE`.

Límites: sin contraseña maestra, las opciones y las claves públicas del almacén no están autenticadas, igual que hoy los ficheros `.pub.json` sueltos, así que quien pueda escribir en tu carpeta de usuario podría cambiar las claves de servidor de un proyecto; con ella, se detecta una fila cambiada, añadida, borrada, movida o devuelta desde una copia anterior. Lo que ningún fichero puede demostrar sobre sí mismo es que no se ha sustituido **entero** por una copia anterior o por otro almacén: mantén el almacén en su carpeta privada (se comprueba) y haz copias de seguridad. Borrar el fichero pierde su contenido: para eso están las copias de seguridad.

## 8. Compilar loaders

Consulta [PLATAFORMAS.md](PLATAFORMAS.md) y, para todo lo demás que se puede compilar (OpenSSL, cryptography, los ejecutables del asistente), [BUILDING.md](BUILDING.md). En resumen, estas son las reglas:

1. El módulo es **genérico**: no incorpora claves. El mismo binario sirve para cualquier identidad; las claves van en el fichero de identidad del servidor.
2. Compila por separado cada versión menor de PHP, sistema operativo, CPU y TS/NTS.
3. No mezcles `php`, `phpize` y `php-config` de versiones distintas.
4. No copies objetos de compilación al paquete final.
5. Prueba la carga en el runtime exacto y en una máquina limpia.

El script de compilación de Unix permite seleccionar las herramientas mediante `PHP`, `PHPIZE` y `PHP_CONFIG`; conserva el Python del entorno virtual:

```bash
PHP=/path/php-8.5/bin/php \
PHPIZE=/path/php-8.5/bin/phpize \
PHP_CONFIG=/path/php-8.5/bin/php-config \
bash scripts/build-unix.sh release/linux-php85/envelock.so
```

El módulo resultante no lleva claves. En cada servidor, crea su fichero de identidad con `export-identity` (sección 6) y apunta a él con `envelock.identity`.

La extensión tiene una protección que rechaza versiones anteriores a 8.2 o posteriores a 8.6. Quitarla sin más no basta para dar soporte a otra versión: tienes que revisar Zend y ejecutar los tests.
### 8.1 Distribución estática en un solo binario (objetivo O10)

En un appliance no hay ningún directorio de módulos en el que instalar: todo se distribuye como un
único ejecutable. Un PHP enlazado estáticamente **no tiene ningún cargador dinámico** — `phpinfo()` en
una compilación estática de FrankenPHP no muestra la fila «Dynamic Library Support» — así que
`envelock.so` no se puede cargar en él. El loader tiene que estar **compilado dentro del motor**.

```bash
bash scripts/build-static-php.sh php-8.4.27.tar.gz release/php-static
ENVELOCK_STATIC_PHP=release/php-static pytest -k o10
```

El script compila un PHP con la extensión enlazada y comprueba el resultado preguntándole, sin
`-d extension=` en ninguna parte, si `envelock` está cargado. Generar encima el binario final de
FrankenPHP necesita además Go y la propia cadena de herramientas estática de FrankenPHP, que recompila
PHP con tus extensiones mediante `static-php-cli`; el paso anterior es la mitad que corresponde a Envelock.

Como el script copia todo el árbol `extension/` en `ext/envelock`, la compilación estática incorpora
automáticamente la capa de bytecode de cada versión: `config.m4` selecciona `opcache/php<MM>/` para el PHP
que se compila, así que un appliance compilado sobre 8.2, 8.3, 8.4, 8.5 u 8.6 incluye la capa de bytecode
correspondiente sin ningún paso adicional (una versión sin capa compila un loader solo de código fuente). Un
checkout de git, en lugar de un tarball de una versión, también necesita `bison` y `re2c` para `./buildconf`.

Tres defectos solo aparecen con esta forma de compilación, y los tres se encontraron compilándola, no
leyendo el código:

- **`php_envelock.h` no existía.** Cuando una extensión se compila integrada, PHP genera una tabla de
  extensiones integradas que hace referencia a `phpext_envelock_ptr`, y emite el `#include`
  correspondiente solo para las extensiones que incluyen un `php_<name>.h`. Sin la cabecera, la
  compilación muere con `'phpext_envelock_ptr' undeclared`. Un módulo nunca lo nota: su punto de
  entrada es `get_module()` dentro de una sola unidad de traducción y nada más nombra la entrada del módulo.
- **`config.m4` solo pedía `libcrypto` a pkg-config.** `envelock_trusted_time.c` habla TLS, que está
  en `libssl`. Un módulo se libra porque un objeto compartido puede dejar símbolos sin definir y el
  enlazador dinámico los resuelve desde el proceso anfitrión al cargarlo — una dependencia real pero
  invisible que se rompe en cuanto la SAPI no tiene casualmente `libssl` cargada. El módulo compartido
  ahora declara ambas.
- **`config.m4` leía la versión de PHP de `php-config`,** que todavía no existe dentro de un árbol de
  fuentes de PHP, así que la versión salía vacía y la comprobación de la capa de bytecode fallaba con
  `no bytecode layer for PHP .` Ahora recurre a la versión que calculó el propio `configure`. También
  localiza sus propios fuentes probando los candidatos, porque dentro de un árbol de PHP `$srcdir` es la raíz
  de PHP, no el directorio de la extensión, y `$ext_srcdir` no se asigna hasta después de la comprobación.

Nada de esto cambia cómo funciona un despliegue normal: `build-unix.sh` sigue generando el módulo, y
el módulo sigue siendo lo que quieres salvo que distribuyas un appliance.

## 9. Usar los binarios genéricos

El módulo loader es **genérico**: el mismo `envelock.so`/`.dll` (por ABI/sistema operativo/arquitectura/TS) sirve para cualquier identidad. Las claves no están en el binario, sino en el fichero de identidad del servidor.

La distribución completa incluye 21 loaders precompilados en `prebuilt/loader/` — Linux x86-64 PHP 8.2–8.6 NTS y 8.4 ZTS, Windows x64 PHP 8.2–8.6 en NTS y TS, y macOS en Apple silicon PHP 8.2–8.6 NTS (macOS 13+) —, todos compilados y probados por el workflow de publicación (`.github/workflows/release.yml`); consulta [`prebuilt/README.md`](PREBUILT.md). La distribución solo de código fuente no incluye ninguno. Los loaders thread-safe de la 1.2.0 (Windows TS, Linux 8.4 ZTS) solo ejecutan paquetes de código fuente (sin bytecode); desde la versión siguiente a la 1.2.0 los loaders thread-safe también ejecutan paquetes de bytecode. Comprueba los hashes registrados con `cd prebuilt && sha256sum -c SHA256SUMS` (`shasum -a 256 -c SHA256SUMS` en macOS). Linux ARM64, musl, macOS en Intel y FreeBSD requieren loaders compilados y probados por separado. Los loaders de macOS solo los ha probado la CI y no están notarizados: consulta la sección 12 y [PLATAFORMAS.md](PLATAFORMAS.md), incluida la firma y la excepción de Gatekeeper.

Una vez publicada una versión, el loader también se puede instalar con PIE, que elige el fichero adecuado para el PHP del servidor y lo activa: `pie install miguelenred/envelock` ([HOSTING.md](HOSTING.md) §4.1; publicación: [BUILDING.md](BUILDING.md) §8). El fichero de identidad y su línea de `php.ini` siguen siendo manuales.

**Docker.** El proyecto también publica una imagen ya preparada, `ghcr.io/miguelenred/envelock:<version>-php8.2` … `-php8.6` (una etiqueta por versión de PHP): la imagen oficial de PHP CLI con el loader instalado y activado, y sin claves. Monta el fichero de identidad del servidor en `/run/secrets/envelock-identity` y no hay nada más que configurar: [DOCKER.md](DOCKER.md).

Para desplegar:

1. Mantén tus identidades privadas (`owner`, `recipient`) y la contraseña fuera del repositorio y del servidor.
2. Crea el fichero de identidad del servidor con `export-identity` y cópialo al servidor con permisos `0600` (sección 6).
3. Elige el `envelock.so` de la versión de PHP y el thread safety correctos (`php -i | grep "PHP Extension Build"`, p. ej. `prebuilt/loader/linux-x86_64/php-8.4-nts/envelock.so`); el mismo binario funciona para todos tus clientes con esa versión.
4. Configura `extension` y `envelock.identity` en el `php.ini` de la SAPI real.
5. Instala y prueba el paquete siguiendo la sección siguiente.

Si cambias el destinatario o el firmante, actualiza el fichero de identidad (`recipient add/remove`, `developer set/remove`) y **reinicia PHP**: el loader solo lo lee al arrancar. No hace falta recompilar el módulo.

Los artefactos del workflow de comprobaciones (`.github/workflows/checks.yml`) llevan la etiqueta `DEMO_ONLY`, con claves conocidas reproducibles desde el código. Sirven para validar la compilación, **no para distribuir software protegido**. Los loaders de arriba proceden en cambio de `release.yml`: genéricos, probados con una identidad desechable, atestados y adjuntados a la GitHub Release por el mantenedor (sección 18).

## 10. Instalar en Linux

Inspecciona tu runtime y la configuración efectiva:

```bash
php -v
php --ini
php -i | grep -E 'PHP API|Thread Safety|extension_dir'
```

Para la CLI, prueba antes de modificar `php.ini`:

```bash
php -n -d opcache.enable=0 -d opcache.enable_cli=0 \
  -d extension=/path/private/envelock.so \
  -d envelock.identity=/path/private/identity.bin /path/proyecto-a/index.php
```

`-n` omite la configuración habitual: tu aplicación real puede necesitar otras extensiones. Para producción, usa su configuración y configura explícitamente:

```ini
extension=/path/private/envelock.so
envelock.identity=/path/private/identity.bin
opcache.enable=0
opcache.enable_cli=0
opcache.file_cache_only=0
; opcache.preload debe estar vacío/sin definir
```

`envelock.identity` es `PHP_INI_SYSTEM` (solo se define en `php.ini`/la línea de comandos, no desde el script; una ruta hecha de enlaces simbólicos, como un secreto de Kubernetes, se rechaza salvo con `envelock.identity_follow_symlinks = 1`, y entonces el fichero al que lleva debe ser de root: [DOCKER.md](DOCKER.md) §5), como `envelock.allow_opcache` y `envelock.allow_bytecode` (por defecto vacío, es decir automático: un paquete `--bytecode` se permite en un host cuyo fichero de identidad confía en un único desarrollador y se rechaza en uno que confía en varios; `auto` significa lo mismo; `0` o `1` lo cambian; sección 14) y `envelock.allow_debuggers` (por defecto `0`) y `envelock.harden_memory` (por defecto `1`) y `envelock.secret_memory` (por defecto `0`; ambos en la sección 14) y `envelock.manifest_fastpath` (por defecto `1`). Para los paquetes `--enforce-manifest` está **activado por defecto, pero solo cuando el fichero de identidad confía en un único desarrollador**: el manifiesto firmado de ese paquete ya se comprueba en cada petición para hacerlo cumplir (su firma se verifica una vez por worker para los mismos bytes), y dejar que esa única firma sustituya a la firma propia de cada fichero en la primera carga reduce unas 5× la latencia de la primera petición (medido: ~127 → ~24 µs/fichero). Con dos o más desarrolladores de confianza siempre está desactivado: un manifiesto solo demuestra que su firmante *calculó el hash* de los bytes listados, no que los firmara, así que, de lo contrario, un desarrollador de confianza podría listar el fichero de otro desarrollador (o uno firmado por una clave que no es de confianza) y hacer que se ejecutara como propio (auditoría del 2026-11-10, pasada 32 en [AUDITORIA.md](AUDITORIA.md)). Los resúmenes solo se precargan después de que se haya validado todo el manifiesto. Falla en cerrado (fail-closed): los bytes alterados tienen un SHA-256 distinto, no están en el conjunto precargado y pasan por la verificación completa por fichero, que entonces falla. Pon `envelock.manifest_fastpath=0` para forzar la verificación por fichero incluso con `--enforce-manifest`; no tiene efecto en paquetes sin manifiesto. Consulta [RENDIMIENTO.md](RENDIMIENTO.md). Como es `PHP_INI_SYSTEM` y se lee una sola vez al arrancar, un `php_admin_value[envelock.identity]` por pool en un pool de PHP-FPM se **ignora** (el proceso maestro lee la directiva antes de aplicar la configuración de los pools). Para servir proyectos con ficheros de identidad distintos, usa un único fichero de identidad con varias entradas (sección 13) en el `php.ini` compartido, o ejecuta procesos maestros de FPM separados, cada uno con su propio `php.ini`. El propietario del fichero debe ser el usuario que **arranca** PHP, con modo `0600`: root para PHP-FPM (el proceso maestro lo lee al arrancar) y Apache, o el usuario que ejecuta un script CLI. No el usuario del pool/worker: el loader lo rechazaría, y con root como propietario los workers no pueden leer las claves privadas en absoluto. En POSIX el loader lo rechaza si tiene algún bit de permiso de grupo/otros o un propietario distinto. El loader lo lee una vez, cuando arranca PHP: **después de cualquier cambio, reinicia PHP** (php-fpm, Apache) para que surta efecto.

La CLI, FPM y Apache pueden leer ficheros `.ini` distintos. Localiza el que corresponde a la SAPI real. Reinicia su servicio después de instalar o cambiar el binario. El nombre del servicio depende de tu distribución y versión, por ejemplo `php8.4-fpm`; no reinicies a ciegas servicios no relacionados.

Instala el loader fuera de la raíz de documentos, con el administrador como propietario y legible solo por los usuarios/grupos necesarios. El PHP del servicio necesita leerlo. Un ejemplo orientativo: `root:service-group`, fichero `0640`, directorios atravesables por ese grupo. No uses `chmod 777`. Los ficheros PHP protegidos también deben tener permisos mínimos adecuados.

El servidor web debe enviar `.php` a PHP y no servir fuentes, copias de seguridad ni repositorios como ficheros estáticos. Es preferible un `public/` mínimo a publicar la aplicación entera.

## 11. Instalar en Windows

Usa la DLL de la versión y el thread safety de tu PHP: `prebuilt\loader\windows-x64\php-<version>-<nts|ts>\php_envelock.dll` (x64; compilada, probada con `tests/test_native.py` y atestada por `.github/workflows/release.yml` en los runners `windows-2022` / `windows-2025` de GitHub contra las compilaciones oficiales de PHP para Windows, consulta [`prebuilt/README.md`](PREBUILT.md); confírmalo en tu máquina con los comandos de abajo), o una que compiles tú mismo ([BUILDING.md](BUILDING.md) §2, [PLATAFORMAS.md](PLATAFORMAS.md)). Un `.so` renombrado no funcionará. `php -i` muestra la versión y `Thread Safety` (enabled = TS).

Comprueba:

```powershell
php -v
php --ini
php -i | Select-String 'PHP API|Thread Safety|extension_dir'
```

Copia `php_envelock.dll` a una carpeta privada en la que no puedan escribir usuarios que no son de confianza. Solo necesita lo que ya incluye la compilación oficial de PHP — `php8.dll`/`php8ts.dll`, `libcrypto-3-x64.dll` (`libcrypto-4-x64.dll` con PHP 8.6; en la carpeta de PHP) y el runtime de Visual C++ que usa el propio PHP —, así que si PHP arranca, las dependencias de la DLL están ahí; con Apache y PHP como módulo, la carpeta de PHP debe estar en la ruta de búsqueda de DLL, igual que para la propia extensión `openssl` de PHP ([HOSTING.md](HOSTING.md) §2.1, con el enlace de descarga del runtime de Visual C++).

```ini
extension=C:\private\php_envelock.dll
envelock.identity=C:\private\identity.bin
opcache.enable=0
opcache.enable_cli=0
opcache.file_cache_only=0
```

Prueba:

```powershell
php -n -d opcache.enable=0 -d opcache.enable_cli=0 -d extension=C:\private\php_envelock.dll -d envelock.identity=C:\private\identity.bin C:\apps\proyecto-a\index.php
```

En Windows el loader comprueba el fichero de identidad con una **lista de permitidos**: su propietario, y cada entrada de acceso, deben ser la cuenta con la que se ejecuta PHP, SYSTEM, Administrators u OWNER RIGHTS. Cualquier otra entrada (Users, Everyone, Authenticated Users, otro pool de IIS, otro usuario…) hace que rechace el fichero. Un fichero creado en una carpeta normal como `C:\private` hereda acceso para Users y se rechazará hasta que lo restrinjas: el aviso de arranque y el error de compilación dicen `identity file rejected: accessible by other accounts or groups`. Haz que Administrators sea el propietario, elimina los permisos heredados y concede acceso de lectura solo a la cuenta con la que se ejecuta PHP, además de SYSTEM y Administrators (se usan SID para que los comandos funcionen en Windows en cualquier idioma):

```powershell
icacls C:\private\identity.bin /setowner "*S-1-5-32-544"
icacls C:\private\identity.bin /inheritance:r /grant:r "<php-service-account>:R" "*S-1-5-18:R" "*S-1-5-32-544:F"
icacls C:\private\identity.bin   # verify: only the service account, SYSTEM and Administrators
```

Los comandos del encoder que trabajan con el fichero de identidad (`recipient add/remove`, `developer set/remove`, `minimum set`) crean el fichero nuevo ya con las entradas de ACL explícitas del que sustituyen (por ejemplo, la entrada de lectura de la cuenta de servicio de PHP) y el mismo propietario, antes de escribir ninguna clave; **no** añaden ninguna entrada por ti. Mantener un propietario que no seas tú (la cuenta de servicio o SYSTEM) requiere una consola elevada (Ejecutar como administrador): el encoder activa entonces `SeRestorePrivilege`. Con Administrators como propietario, como en los comandos anteriores, basta con una consola elevada. Si no se puede hacer, no se cambia nada. Un fichero de identidad creado **de nuevo** (o cualquier otro secreto que escriba el encoder) recibe una ACL protegida al crearse — SYSTEM, Administrators y la cuenta que ejecutó el comando, nada heredado —: concede acceso de lectura a la cuenta de servicio de PHP y elimina tu propia entrada si PHP se ejecuta con otra cuenta. `<php-service-account>` es, por ejemplo, la identidad del grupo de aplicaciones de IIS (`IIS AppPool\<pool-name>`) o la cuenta con la que se ejecuta el servicio de Apache/PHP-FPM.

### Apache en Windows (WampServer, XAMPP, Apache Lounge)

Apache suele cargar PHP como módulo (`php8apache2_4.dll`), que es el PHP **thread-safe (TS)**. Paso a paso:

1. **Averigua cuál es tu PHP.** Pon una página con `<?php phpinfo();` en la raíz web y ábrela: anota *PHP Version*, *Thread Safety* (enabled = TS, disabled = NTS), *Architecture* (x64) y *Loaded Configuration File* (el `php.ini` que Apache usa realmente; WampServer mantiene uno aparte para Apache). Borra la página después.
2. **Copia el loader** de esa versión y ese thread safety, p. ej. `prebuilt\loader\windows-x64\php-8.3-ts\php_envelock.dll`, a una carpeta privada fuera de la raíz web, p. ej. `C:\envelock\`.
3. **Crea la identidad del servidor** para ese servidor (asistente: pestaña *Identidad del servidor*; o `envelock recipient add --identity C:\envelock\identity-servidor1.bin --recipient servidor1.enc.json --owner owner.enc.json`) y restríngela (PowerShell elevado; el servicio de Apache de WampServer y XAMPP se ejecuta como *Local System* salvo que lo hayas cambiado):

   ```powershell
   icacls C:\envelock\identity-servidor1.bin /setowner "*S-1-5-32-544"
   icacls C:\envelock\identity-servidor1.bin /inheritance:r /grant:r "*S-1-5-18:R" "*S-1-5-32-544:F"
   icacls C:\envelock\identity-servidor1.bin
   ```

   Si Apache se ejecuta con otra cuenta, concede también `:R` a esa cuenta.
4. **Edita el `php.ini` del paso 1** y añade:

   ```ini
   extension=C:\envelock\php_envelock.dll
   envelock.identity=C:\envelock\identity-servidor1.bin
   ```

   Si OPcache está activado en ese fichero (`opcache.enable=1`, frecuente en WampServer), o bien desactívalo con `opcache.enable=0`, o bien mantenlo y añade `envelock.allow_opcache=1` más `opcache.blacklist_filename=C:\envelock\opcache-blacklist.txt`, un fichero de texto que contiene la carpeta protegida seguida de `*` (p. ej. `C:\wamp64\www\myapp-encrypted\*`).
5. **Reinicia Apache** (menú de WampServer → *Restart All Services*, panel de XAMPP → *Stop/Start*, o `httpd -k restart`). `phpinfo()` debe mostrar ahora una sección **envelock** con el almacén de confianza cargado; si se rechazó el fichero de identidad, el `error.log` de Apache dice por qué.
6. **Despliega** la carpeta de salida cifrada (la carpeta entera, con sus subcarpetas tal como las generó `pack`) bajo la raíz web y ábrela en el navegador.

La comprobación `php -d extension=… --ri envelock` desde una consola usa el `php.ini` de la CLI, no el de Apache: úsala para probar la DLL, y `phpinfo()` para probar Apache.

Reinicia IIS/FastCGI o Apache según tu despliegue. Aplica ACL que permitan acceso de lectura al usuario del servicio, no a los usuarios en general, y que impidan modificar binarios/configuración. La sintaxis exacta de las ACL depende de las cuentas y del dominio: revisa el resultado con `icacls` antes de servir tráfico.

## 12. Instalar en macOS

**Apple silicon, macOS 13 o posterior:** usa el loader precompilado para la versión menor de tu PHP (solo NTS, PHP 8.2–8.6): `pie install miguelenred/envelock` lo elige y lo descarga sin la marca de cuarentena (sección 9), o copia `prebuilt/loader/macos-arm64/php-8.x-nts/envelock.so` de la distribución completa. OpenSSL va enlazado dentro, así que no necesita nada más (tampoco el `openssl@3` de Homebrew); funciona con un PHP NTS de esa versión, como el `php` de Homebrew. Una copia descargada con un navegador lleva la marca de cuarentena y Gatekeeper la rechaza: comprueba su hash y quita la marca como se indica en [PLATAFORMAS.md](PLATAFORMAS.md#firma-cuarentena-y-la-excepción-de-gatekeeper). Estos loaders solo los compila y los prueba la CI (en los runners macOS 15 de GitHub); los autores no los han ejecutado en un Mac real, así que prueba el tuyo antes de servir tráfico.

**Mac Intel, un PHP ZTS o tu propia compilación:** compila en macOS según el PHP de destino ([PLATAFORMAS.md](PLATAFORMAS.md), macOS). La extensión de PHP normalmente se llama `envelock.so`. Verifícala con `file` y `php -v`, y las dependencias con `otool -L`.

No supongas que una biblioteca OpenSSL enlazada a una ruta de Homebrew en la máquina de compilación existe en el cliente. Revisa las rutas de carga, la distribución de dependencias y la firma de código. No fuerces la desactivación global de las protecciones del sistema para cargarla.

Prueba y configura igual que en Unix, con rutas propias de macOS y OPcache/preload desactivados. Si hay un servicio FPM gestionado por Homebrew u otro gestor, reinicia solo ese servicio. Las licencias vinculadas a la máquina necesitan en macOS un loader de la versión siguiente a la 1.2.0 (sección 14.1).

## 13. Varios proyectos y clientes

Un servidor admite:

```text
apps/
├── proyecto-a/   UUID A, content key A
└── proyecto-b/   UUID B, content key B
```

Pueden ejecutarse en el mismo proceso, siempre que las aplicaciones no colisionen en sus propios nombres globales. Tener claves distintas no separa los espacios de nombres ni crea un sandbox. Un proyecto puede incluir ficheros de otro si PHP tiene acceso y el loader los autoriza criptográficamente.

Como el módulo es **genérico**, el mismo host puede servir varios proyectos desde carpetas distintas, cifrados con claves **distintas**: basta con incluir en el fichero de identidad del servidor (hasta 64 entradas) la clave privada de cada destinatario y su firmante de confianza. El loader prueba cada identidad hasta encontrar la que corresponde a cada paquete. Sigue siendo recomendable separar a los clientes en procesos/servicios/contenedores distintos para aislar permisos y limitar el alcance si un servidor se ve comprometido, pero ya no hace falta un módulo compilado aparte por cliente.

El modelo es un fichero de identidad por host: `envelock.identity` se lee una sola vez al arrancar (`PHP_INI_SYSTEM`), así que no puedes dar a cada pool de PHP-FPM una identidad distinta con `php_admin_value[envelock.identity]` — esa directiva por pool se ignora. Pon las claves de todos los proyectos en ese único fichero de identidad, o ejecuta un proceso maestro de FPM aparte (con su propio `php.ini`) por identidad.

## 14. Frameworks, Composer y recursos

El encoder conserva las carpetas y no transpila ni enlaza dependencias. Primero prepara el proyecto normal, instala las dependencias autorizadas, genera el autoload y ejecuta los tests en claro. Después empaqueta una copia limpia.

**Primero, ejecuta la comprobación de compatibilidad.** `envelock preflight --source <dir>` analiza estáticamente el árbol (solo lectura — no cambia nada y nunca ejecuta el código) y señala el código que lee su propio fuente en tiempo de ejecución, los patrones que se rompen tras el cifrado: tokenizadores de código fuente y mapas de clases (`token_get_all`), lectores de cabeceras (`get_file_data`), autolectura (`file_get_contents(__FILE__)`, `highlight_file`) y anotaciones de Doctrine/Symfony en docblocks. Cada hallazgo viene con una corrección — excluir el fichero, distribuir el artefacto generado a partir de una compilación en claro, o usar atributos de PHP 8 (`#[...]`) en lugar de anotaciones. Añade `--strict` para fallar en CI ante cualquier hallazgo, y `--json` para herramientas. Las correcciones en contexto están en [DEPLOYING-APPS.md](DEPLOYING-APPS.md).

**Deja que la herramienta elija las opciones por ti.** `envelock recommend --source <dir>` analiza el árbol e imprime la **protección más fuerte que es segura para él**: activa las opciones de endurecimiento (hardening) que las mediciones (la matriz de los cuatro CMS) muestran como compatibles y **desactiva** solo lo que rompería *este* proyecto, con el motivo de cada una; lista los ficheros que hay que dejar en claro (`--exclude`, del mismo análisis que `preflight`) e imprime un comando `pack` listo para completar. Es de solo lectura y deliberadamente conservador — nunca recomienda una opción de la que se sabe que rompe un proyecto: `--obfuscate-properties` (rompe el autoloader de Composer y la serialización de objetos en todos los CMS medidos) y `--vault-strings` (impracticable sobre todo el árbol) nunca se activan automáticamente, `--strip-comments`/`--compact` se descartan cuando el árbol lee sus propios docblocks, y `--sealed` se descarta cuando el árbol usa `eval()`/`create_function()`/`assert('…')`. Deja el `vendor/` de Composer y las cachés de ejecución fuera del cifrado (consulta *Proyectos grandes* más abajo), y sus notas dan el tamaño de lo que cifraría con la memoria adicional por petición en el peor caso (de 3 a 9 veces ese tamaño de código fuente, medido). `--json` da una salida legible por máquina (la estimación está en `memory`). También es la pestaña **Recomendar** del asistente ([ASSISTANT.md](ASSISTANT.md) §4). Prueba siempre la aplicación empaquetada como una versión real antes de desplegarla.

Revisa:

- Autoload: rutas conservadas; el `vendor` de PHP seleccionado debe estar presente y ser compatible.
- Ficheros no PHP que leen Composer/los frameworks: autorízalos uno a uno como recursos.
- Cachés generadas: las que contienen PHP sensible deben cifrarse antes de la distribución; las cachés creadas en tiempo de ejecución son otra cuestión y pueden quedar legibles.
- Plantillas: si contienen lógica que quieres ocultar, copiar Twig/Blade como recurso no la protege. Necesitas una estrategia específica y tests.
- Código que usa `file_get_contents(__FILE__)`, PHAR u offsets de `__halt_compiler()`: no tiene compatibilidad garantizada, porque el fichero físico está cifrado.
- Herramientas de lint/análisis de código fuente: ejecútalas sobre el original antes de empaquetar. No esperes que analicen el contenido cifrado.
- Licencias de terceros: no ocultes ni distribuyas código de terceros en contra de sus términos.

**Proyectos grandes: cifra solo tu propio código.** OPcache no puede cachear los ficheros protegidos, así que cada petición los descifra y los compila, y su código compilado ocupa la memoria de esa petición en lugar de la memoria compartida de OPcache (medido en [VERIFICACION.md](VERIFICACION.md#memoria-medida): 100 MB por petición para 2000 clases protegidas, frente a 6 MB para el mismo código servido por OPcache). Deja el framework y `vendor/` sin cifrar para que OPcache siga cacheándolos, y protege solo la lógica de negocio que necesitas ocultar: `pack --exclude 'vendor/*'` deja `vendor/` fuera de la salida protegida (ni se cifra ni se copia), así que despliégalo tú junto al árbol protegido, por ejemplo con `composer install --no-dev --optimize-autoloader` en el servidor o copiándolo de tu compilación limpia. `recommend` (y la pestaña Recomendar del asistente) ya lo hace, y `pack` avisa cuando el `vendor/` de Composer entra cifrado en un paquete. Después de cada empaquetado también indica el techo de memoria de lo que ha cifrado: la memoria adicional que necesitaría sin OPcache una petición que cargara todos los ficheros protegidos (de 3 a 9 veces el tamaño del código fuente, medido), y menciona el `memory_limit` por defecto de PHP (128 MB) cuando el techo lo supera. Es un techo, no una previsión — una petición real solo carga los ficheros que usa —, así que mide una petición real antes de dimensionar el servidor. Medido en una aplicación Laravel 13 real con PHP-FPM y OPcache: aproximadamente 1 MB por petición con solo el código de la aplicación protegido — lo mismo que sin proteger — y 22 MB con `vendor/` también cifrado. Después:

- Sube `memory_limit` para la aplicación protegida si hace falta (el valor por defecto de PHP es 128 MB); mide su pico real con `memory_get_peak_usage(true)`.
- Dimensiona PHP-FPM por RAM: cada worker conserva la memoria de su petición más grande, así que `pm.max_children` ≈ RAM disponible / memoria por worker.
- Usa el autoloader optimizado de Composer para que cada petición cargue solo las clases que usa.
- Plantéate `pack --strip-comments`. PHP mantiene en memoria cada docblock (`/** ... */`) como parte del código compilado; esta opción elimina comentarios y docblocks antes de cifrar, conservando los números de línea (los errores y las trazas de pila apuntan a las mismas líneas) y comprobando que cada fichero se sigue pudiendo analizar. Medido: −25 % de memoria de PHP en un proyecto con muchos docblocks y un pico de RSS de 50.8 → 28.9 MB para un fichero grande ([VERIFICACION.md](VERIFICACION.md#memoria-medida)). **No la uses** si el código protegido lee docblocks en tiempo de ejecución (`ReflectionMethod::getDocComment()`, anotaciones de Doctrine/Symfony en docblocks); los atributos de PHP 8 `#[...]` no son comentarios y se conservan.

### Protecciones adicionales (opcionales)

> Para una guía de decisión — las ventajas, los costes y *cuándo usar / cuándo evitar* cada opción, con
> tres perfiles ya preparados (máximo / equilibrado / mínimo) basados en las mediciones de los cuatro
> CMS —, consulta **«Elegir opciones: compromisos y cuándo usar cada una»** en [DEPLOYING-APPS.md](DEPLOYING-APPS.md).
> Las descripciones de abajo son la referencia de cada opción.

- **`--include-protection`**: sin ella, cualquiera que pueda colocar un fichero `.php` en el servidor puede hacer `require` de un fichero protegido y usar sus clases y funciones (o inspeccionarlas con Reflection) sin ver el código fuente. Con ella, un fichero protegido solo se ejecuta cuando es el script que se está ejecutando (el punto de entrada) o cuando hay un fichero protegido del mismo proyecto en la pila de llamadas; un autoloader plano llamado desde tu código protegido (el de Composer, por ejemplo) sigue funcionando. El punto de entrada se reconoce de la misma forma en todas las SAPI — la línea de comandos, PHP-FPM/CGI y el módulo de Apache (`mod_php`) —, así que un `index.php` protegido servido directamente por el servidor web se ejecuta con normalidad. Úsala cuando tus puntos de entrada (`index.php`, comandos de consola) estén protegidos. **No encaja** en un despliegue en el que el punto de entrada y el framework se quedan sin cifrar y llaman al código protegido (la pila de llamadas no contiene entonces ningún fichero protegido): esos ficheros se rechazarían. Los ficheros planos que incluye tu código protegido (configuración, `vendor/`) se ejecutan dentro de esa pila de llamadas, así que otros no deben poder escribir en ellos. **Con `vendor/` fuera del paquete** (la disposición habitual de Composer) rompe la ruta de errores: el código de bibliotecas al que PHP vuelve a llamar sin ningún fichero protegido en la pila — un manejador de excepciones o de errores, una función de cierre (shutdown), un manejador de sesión o de salida registrado desde `vendor/` — se rechaza cuando carga automáticamente una de tus clases protegidas, y la petición muere con «include protection: it can only be loaded by its own application» (medido por la auditoría externa del 2026-11-12, H-03). Úsala ahí solo si `vendor/` también se empaqueta, y prueba las páginas de error; `recommend` la deja desactivada cuando excluye `vendor/`.
- **`--no-prepend`**: se niega a ejecutarse cuando `auto_prepend_file` o `auto_append_file` están definidos. Un usuario del sitio puede definir esas directivas mediante `.user.ini` (PHP-FPM/CGI) o `.htaccess` (módulo de Apache) y ejecutar código antes o después del tuyo en la misma petición, que podría entonces inspeccionar tu código; combínala con `--include-protection`. No la uses si el servidor depende de un fichero antepuesto (algunos cortafuegos de aplicaciones web, como el de Wordfence, lo hacen).
- **`--no-ffi`**: se niega a ejecutarse mientras FFI o `dl()` sean accesibles. Ambos permiten que el código PHP que se ejecuta en el mismo proceso lea el código fuente descifrado directamente de la memoria (FFI mapea y lee direcciones arbitrarias; `dl()` puede cargar la extensión FFI en tiempo de ejecución). FFI se considera accesible cuando su extensión está cargada y `ffi.enable` está On, o con `ffi.enable=preload` en la CLI (que siempre habilita FFI); en una SAPI web, `preload` solo arma FFI durante la precarga, que Envelock ya prohíbe para los árboles protegidos. La comprobación es por paquete y **opcional (opt-in)**, así que nunca afecta a un paquete generado sin ella. Úsala solo cuando tu aplicación no necesite ni FFI ni `dl()`; para ejecutar un paquete así, pon `ffi.enable=0` y `enable_dl=0` (o elimina la extensión `ffi`).
- **`--sealed`**: sella el árbol del paquete. Una vez que un fichero protegido del paquete se ha cargado en una petición, el loader (a) se niega a compilar cualquier **`.php` plano, sin cifrar,** cuya ruta esté bajo la carpeta del paquete, para que un atacante no pueda dejar o colar un script legible que se ejecutaría dentro de la pila de llamadas protegida y leería el código descifrado (reflexión, `debug_backtrace`), y (b) rechaza **`eval()`** (y cualquier compilación de cadenas en tiempo de ejecución) durante el resto de la petición, cerrando la misma vía a través del código compilado al vuelo. Si esa barrera de `eval()` — el hook `zend_compile_string` del loader — se sustituye después del arranque, el paquete sellado se niega a ejecutarse (falla en cerrado), para que un hook tardío no pueda reabrir la vía sin que se note. Es por paquete y **opcional (opt-in)**: un paquete generado sin ella no se ve afectado. Mientras un paquete sellado está activo en una petición, el PHP plano se rechaza **esté donde esté**, no solo bajo su carpeta (si no, un `/tmp/evil.php` subido o un include `phar://` podría ejecutarse junto al código protegido; ENV-2026-28); en una petición en la que no se ha cargado ningún paquete sellado, el PHP plano fuera de toda carpeta sellada sigue funcionando. Las rutas de `envelock.sealed_cleartext` (más abajo) son la excepción. La detección depende del orden (el árbol se marca como sellado cuando se compila el primer fichero protegido del paquete), así que combínala con `--include-protection` y mantén protegido el punto de entrada. Es **defensa en profundidad, no una frontera completa**: rechaza `eval()` y el `.php` plano *bajo la carpeta del paquete*, pero un `include`/`require` de PHP plano desde una ruta *fuera* del árbol (un fichero subido, `data://`/`php://input` cuando `allow_url_include` está activado) no se distingue de un include legítimo de `vendor/` y se sigue ejecutando. Combínala con **`--no-ffi`** (para que ni siquiera el PHP plano que se ejecuta dentro del proceso pueda leer de la memoria el código fuente descifrado), mantén `allow_url_include` desactivado (el valor por defecto) y trata `--sealed` como una capa, no como la única. **No la uses** si tu despliegue mantiene `.php` planos dentro de la carpeta del paquete o si el código protegido depende de `eval()` (algunos motores de plantillas y cachés de configuración lo hacen); todo `.php` del árbol debe estar protegido. `vendor/` y el framework que quedan fuera de la carpeta del paquete (ver más abajo) no se ven afectados.
  - **Lo que el sellado no alcanza** (medido por la auditoría externa del 2026-11-12, H-02). El rechazo solo empieza una vez que un fichero protegido del paquete se ha cargado **en ese proceso PHP**, y el loader solo ve un fichero que PHP compila realmente. Así que un `.php` plano colocado en el árbol se sigue ejecutando (1) en un **proceso nuevo** — cada ejecución en la línea de comandos, y la primera petición que sirve un worker de FPM o un proceso hijo de Apache nuevos, antes de haber cargado el paquete — y (2) cuando **OPcache ya lo tiene en memoria compartida**: OPcache sirve un script cacheado sin compilarlo, así que el loader nunca lo ve, ni siquiera en un worker que ha cargado el paquete. Para cerrar (2), pon **toda la carpeta del paquete** en `opcache.blacklist_filename` (una lista negra que solo enumera los ficheros protegidos deja cacheables los ficheros planos colocados), o desactiva OPcache; con la carpeta en la lista negra, cada petición de un fichero colocado se compila y se rechaza. Mantén protegido el punto de entrada, y que el servidor web no pueda escribir en la carpeta: el acceso de escritura al árbol es la frontera real, y `--sealed` es defensa en profundidad detrás de ella. `pack --sealed` imprime este recordatorio.
  - **`envelock.sealed_cleartext` (directiva, para ejecutar un CMS con `--sealed`).** Un CMS escribe legítimamente `.php` planos bajo su propio árbol en tiempo de ejecución (una caché de plantillas Twig/Smarty, un contenedor de servicios compilado) y el sellado los rechazaría. Pon en `php.ini` `envelock.sealed_cleartext` con una lista de **prefijos de ruta absolutos** separados por `PATH_SEPARATOR` (`:` en Linux, `;` en Windows) — el directorio del fichero de configuración y las carpetas en las que la aplicación escribe el PHP generado — y el `.php` plano bajo esos prefijos **vuelve a permitirse**, mientras que todos los demás ficheros planos del árbol siguen rechazados. Es `PHP_INI_SYSTEM` (solo se define en `php.ini`/la línea de comandos). Deliberadamente **no** relaja el rechazo de `eval()`: `eval()` es el vector principal que el sellado existe para bloquear. Consecuencia (medida en los cuatro CMS): Drupal y Joomla funcionan sellados con esta directiva (solo *escriben* PHP de caché en claro; Drupal `sites/default`, Joomla `cache`/`tmp`/`administrator` más el fichero de configuración); PrestaShop y WordPress **no** (sus autoloaders hacen `eval()` en tiempo de ejecución, que la lista de permitidos no puede ni debe cubrir). Enumera solo directorios que escribe la propia aplicación, y haz que las subidas que no son de confianza no sean ejecutables en el servidor web — un `.php` que se deje en un prefijo permitido se ejecutaría. Consulta `docs/DEPLOYING-APPS.md`.
- **`--enforce-manifest`**: escribe un manifiesto binario firmado (`envelock-manifest.bin`) que enumera todos los ficheros del paquete, y el loader lo comprueba en tiempo de ejecución. Con el primer fichero protegido que se carga del paquete en una petición, el loader verifica la firma del manifiesto contra los desarrolladores de confianza del fichero de identidad del servidor y confirma que **todos los ficheros listados siguen existiendo** bajo la carpeta del paquete; si falta alguno (eliminado o renombrado), la petición falla en cerrado. Esto cierra el hueco de que un despliegue pudiera perder un fichero — por ejemplo, una comprobación de autorización protegida — y su código dejara de ejecutarse sin que nadie lo note; la manipulación del contenido de los ficheros protegidos ya la detecta su etiqueta de autenticación por fichero. **Demuestra presencia, no contenido:** un fichero listado *sustituido* por PHP plano sigue siendo un fichero normal en esa ruta, así que el manifiesto pasa y el fichero plano se ejecuta (medido por la auditoría externa del 2026-11-12, H-04). Detecta la sustitución con `verify --package` después de cada despliegue (y periódicamente: compara el hash de cada fichero con el manifiesto JSON firmado, `--manifest`), con `--sealed` para un fichero plano que intente ejecutarse dentro del código protegido y, sobre todo, haciendo que el servidor web no pueda escribir en el árbol. Está **activado por defecto** (se desactiva con `--no-manifest`), se comprueba una vez por paquete y petición, y también es lo que permite la optimización de arranque en frío `envelock.manifest_fastpath` (sección de directivas). Junto a él, pack escribe `envelock-manifest-blake3.bin`, la huella BLAKE3 de cada fichero empaquetado, que el manifiesto lista como un fichero más: un loader cuyo resumen de caché es BLAKE3 (`envelock.cache_digest=auto` en una CPU sin instrucciones SHA) lo usa, solo si sus bytes coinciden con esa entrada firmada, para que un worker no calcule otra vez cada fichero con SHA-256 la primera vez que lo carga. No hace falta para ejecutar el paquete (sin él, o con otros bytes, el loader usa las entradas SHA-256 del manifiesto), pero como fichero listado, borrarlo hace fallar la comprobación igual que cualquier otro. Despliega el paquete como una unidad; no hace falta reiniciar nada especial. Esto complementa el comando `verify` del operador (sección 17), que comprueba el mismo inventario en el momento del despliegue con el `--manifest` JSON.
- **`--obfuscate`**: dentro de cada función y método con nombre, las variables locales reciben nombres cortos (`$invoiceTotal` pasa a ser `$a`). Los parámetros conservan sus nombres (los argumentos con nombre dependen de ellos), igual que las propiedades, `$this`, las superglobales, las funciones, las clases y las constantes. Las variables locales también se renombran dentro de **closures y funciones flecha** (una variable capturada se renombra igual dentro y fuera, y todos los parámetros conservan su nombre). Una función que usa nombres en tiempo de ejecución (`compact`, `extract`, `get_defined_vars` — también cuando se nombran en una cadena, como en `call_user_func('compact', ...)` —, `$$name`, `eval`, `include`, `global`) o que contiene una clase anónima no se toca. Un nombre construido en tiempo de ejecución (`$f = 'comp' . 'act'`) no se puede detectar: prueba el paquete ofuscado como cualquier versión. Se conservan los números de línea y cada fichero debe seguir siendo analizable. Avisos como «Undefined variable $b» mostrarán los nombres cortos. Los docblocks como `@var Type $name` siguen revelando nombres: combínala con `--strip-comments`.
- **`--compact`**: colapsa cada secuencia de espacios en blanco, y cada comentario, en un solo espacio antes de cifrar, eliminando la sangría, las líneas en blanco y la estructura de líneas que facilitan la lectura. Nunca une dos tokens (siempre queda un espacio donde había espacio en blanco), así que el comportamiento no cambia, pero **no se conservan los números de línea** (los errores indican la línea colapsada), así que úsala cuando no necesites los números de línea en producción. Los cuerpos heredoc/nowdoc y los literales de cadena conservan su contenido. Combínala con `--obfuscate` y `--strip-comments` para obtener la salida menos legible. **Advertencia — código que lee sus propios docblocks en tiempo de ejecución.** Tanto `--compact` como `--strip-comments` eliminan físicamente los docblocks, así que un framework que lee una anotación con `getDocComment()` en tiempo de ejecución (por ejemplo, el `@arrayAccess` de PrestaShop en sus presentadores `AbstractLazyArray`) se comporta mal sin avisar después del empaquetado — ningún error, simplemente falta salida. Ejecuta antes `envelock preflight`: lo señala (categoría `reads-own-docblock`), y `pack` muestra un aviso cuando estos flags se encuentran con un árbol así. Drupal, WordPress y Joomla no se ven afectados; en PrestaShop, quita estos dos flags (el resto del conjunto seguro sigue aplicándose) o excluye con `--exclude` los ficheros de los presentadores. Consulta `docs/DEPLOYING-APPS.md`.
- **`--obfuscate-methods`**: renombra los métodos **privados** con nombres cortos. Es deliberadamente conservadora: un método privado solo se puede llamar desde dentro de su propia clase (PHP lo impone), y un nombre solo se renombra cuando **todos** sus usos en el fichero son la declaración o una llamada mediante `$this->name(`, `self::name(` o `static::name(`. Si el nombre se usa alguna vez sobre otro objeto (`$other->name(`), a través de otra clase, como identificador suelto, como propiedad o constante de clase (sin `(`), o aparece en un literal de cadena (un posible callable `[$this,'name']` o una búsqueda con Reflection), ese método no se toca. Una clase con cualquier acceso dinámico a miembros (`$this->$m()`, `$obj->{...}`, `::$x`) o con `__call`/`__callStatic` se omite entera. El comportamiento y los números de línea no cambian, pero como una llamada dinámica que el análisis no puede ver se rompería, **prueba el paquete ofuscado como cualquier versión**. Los métodos públicos, protegidos y mágicos (`__*`) nunca se renombran.
- **`--obfuscate-properties`** (**ALTO RIESGO**): renombra las propiedades **privadas de instancia** que solo se usan como `$this->name`. La ventaja es que los nombres de las propiedades dejan de revelar la intención; el peligro es que el nombre de una propiedad privada también aparece en la forma **serializada** de un objeto (`serialize()`, sesiones de PHP, cachés, trabajos en cola), que el tokenizer no puede ver, así que **los datos serializados antes de la ofuscación no se podrán deserializar después** (y viceversa) — actívala solo donde eso no ocurra, o vuelve a generar esos datos. Es conservadora: se omite la clase si serializa (`serialize`/`__sleep`/`__wakeup`/`__serialize`/`__unserialize`/`Serializable`), usa `get_object_vars`/`get_class_vars`/`compact`/`extract`, cualquier `Reflection*`, un método mágico `__get`/`__set`/`__isset`/`__unset`, o acceso dinámico a miembros; y una propiedad solo se renombra cuando su nombre se usa en todo el paquete exclusivamente como `$this->name` (nunca sobre otro objeto, nunca como cadena, nunca como propiedad estática o promocionada, nunca en una declaración múltiple). Las propiedades públicas y protegidas nunca se renombran. **Prueba el paquete a fondo.**
- **`--obfuscate-flow`**: inserta una **rama con un predicado opaco** al principio de cada función y método con nombre — una condición cuyo resultado nunca cambia, así que su sentencia muerta (un `throw`) nunca se ejecuta, pero un lector (o una herramienta automática) tiene que demostrarlo. Desde la versión siguiente a la 1.2.0 cada predicado es una identidad de bits sobre `func_num_args()` con constantes aleatorias (`x|C` siempre contiene todos los bits de `C`, `x<<k` tiene a cero sus `k` bits bajos, `x|1` es impar), elegida por función entre varias plantillas en las dos polaridades y con sentencias muertas distintas, de modo que ningún patrón único las encuentra todas; y como `func_num_args()` es un valor de ejecución, el compilador no puede plegar la rama, así que queda tanto en el código compilado como en el fuente (las formas anteriores, como `strlen(__FILE__) < 0`, eran constantes que el compilador eliminaba). La salida es reproducible: el mismo fichero da los mismos predicados. Coste, medido en código con muchas llamadas (900 000 llamadas, mínimos): unos 15 ns más por llamada a función que las formas anteriores. Aumenta el esfuerzo necesario para seguir el código y derrota a un limpiador que no evalúe las identidades. Es honesta sobre su límite: es **inserción de código muerto, no aplanamiento del flujo de control** (para un aplanamiento real, consulta `--obfuscate-flatten` más abajo; los closures y los generadores siguen sin aplanarse, consulta ROADMAP O6). El comportamiento nunca cambia (la rama no puede ejecutarse) y **se conservan los números de línea** (la rama se emite en la línea de la llave de apertura). Se omiten las funciones que usan `goto`. El fuzzer diferencial ha validado que no altera el comportamiento (`scripts/fuzz_obfuscator.py`, miles de programas generados con combinaciones aleatorias de flags). Aun así, **prueba el paquete**.
- **`--obfuscate-flatten`** (O6): reescribe cada función y método con nombre cuyo cuerpo sea código simple como un bucle de despacho `while(true){switch($__envlk_st){ … }}` cuyas etiquetas de estado son **aleatorias** en lugar de secuenciales, de modo que el orden de las ramas `case` ya no reproduce el flujo original. Desde la versión siguiente a la 1.2.0 las transiciones se **calculan**: las etiquetas son valores sucesivos de una congruencia propia de cada función (`$state = ($state * A + B) & (2^31 - 1)`, un generador de periodo completo, con `A`, `B` y valor inicial aleatorios) y todas las ramas avanzan con esa misma sentencia, así que ninguna rama nombra a su sucesora y el orden no se encuentra buscando en el texto: hay que evaluar la congruencia desde el valor de entrada. Medido en código con muchas llamadas, el bucle de despacho cuesta un 20 % más que con transiciones constantes. La salida es reproducible por fichero. Cada sentencia conserva su texto y su línea, así que el comportamiento, los números de línea y los mensajes de excepción no cambian (tests en `tests/test_transform.py` y `tests/test_native.py`). Ahora está entre las opciones que `envelock recommend` activa por defecto. Un cuerpo que observa su propio marco o usa construcciones que la reescritura no puede mantener en orden se deja tal como está escrito y se cuenta en el informe de empaquetado: generadores (`yield`), `goto`, declaraciones anidadas, `include`/`eval`, variables dinámicas, `compact`, `extract`, `get_defined_vars`, `parse_str`, `declare`. El bucle de despacho es legible: aumenta el coste de seguir el flujo, no es opaco. No se puede combinar con `--virtualize`. Validado por el fuzzer diferencial (`--flatten`) y por los smoke tests de Laravel y Symfony (`scripts/framework-smoke.py --flatten`), que son comprobaciones de integración, no el cierre de O11.
- **`--vault-strings` y la bóveda cifrada** (objetivo O7): los literales en una posición de ejecución se sacan del código a una tabla por fichero que el loader resuelve mediante `\__envelock_lit(idx)`. Desde O7, esa tabla está **cifrada en reposo dentro del contenedor**: AES-256-GCM con una clave de datos por fichero, a su vez envuelta con la clave de contenido del paquete, y cada literal se descifra solo cuando el programa lo lee (después se cachea durante el resto de la petición y se borra al final de esta, como lo demás).
  - Lo que aporta: el contenedor se descifra una vez, al cargarse, y a partir de ahí su texto en claro está en memoria durante toda la petición. Antes de O7 la tabla de la bóveda formaba parte de ese texto en claro, así que todas las cadenas secretas del fichero estaban en un único bloque contiguo ya descifrado. Ahora contiene texto cifrado, y un literal solo existe en claro entre la llamada que lo pide y el final de la petición.
  - **Límite honesto:** la clave de datos está envuelta con la clave de contenido, así que quien pueda descifrar el contenedor puede desenvolverla. Esto no derrota a quien pueda ejecutar el código o volcar el proceso en el momento adecuado; elimina el ataque que no costaba nada, que era leer un bloque y obtenerlo todo.
  - Una entrada manipulada no se entrega: su etiqueta falla y el loader devuelve la cadena vacía, igual que con cualquier otro fallo de búsqueda en la bóveda, así que una búsqueda falsificada o corrupta no puede provocar un error fatal en una petición.
  - Coste: un descifrado AES-GCM por literal distinto y petición (las lecturas repetidas del mismo literal se sirven de la caché), más 28 bytes de nonce y etiqueta por literal y 60 para la clave envuelta.
  - Sigue siendo incompatible con `--bytecode`, que no incluye código fuente en el que puedan estar las llamadas a `\__envelock_lit()`.

- **`--encode-strings`**: reescribe cada literal de cadena completo como una secuencia entre comillas dobles de escapes de bytes `\xNN` (`"SELECT ..."` pasa a ser `"\x53\x45\x4c..."`). El valor es idéntico, así que el comportamiento y los números de línea no cambian y no hay coste en tiempo de ejecución más allá de analizar los escapes; oculta el texto legible (SQL, mensajes, rutas) que sobrevive a la ofuscación. Las cadenas interpoladas (`"id $x"`) y heredoc/nowdoc no se tocan. Contrapartida: agranda el código fuente de los ficheros con muchas cadenas (unas 4× los bytes de las cadenas), y como OPcache no cachea los ficheros protegidos, ese coste de compilación se paga en cada petición — mide una aplicación con muchísimas cadenas antes de activarla en ella. Ten en cuenta que `--encode-strings` mantiene el valor (decodificado) como constante en el op_array compilado; `--vault-strings` va más allá y lo elimina por completo del código compilado.
- **`--vault-strings`**: saca del código los literales de cadena que están en una **posición de ejecución** y los lleva a una bóveda por fichero. Cada uno de esos literales se sustituye por una llamada interna a `\__envelock_lit(idx)`; el loader mantiene los literales del fichero en una tabla con ámbito de petición (que viaja dentro de la carga útil ya cifrada del fichero, así que no hay criptografía nueva) y los devuelve bajo demanda, borrándolos de la memoria cuando termina la petición. La ventaja sobre `--encode-strings`: el texto legible **no es una constante en el op_array compilado** y **no está en el código fuente descifrado** que compila el motor, así que no aparece en un volcado del código cargado ni en una captura del código fuente compilado. Un literal en una **expresión constante** — un `const`, el valor por defecto de una constante de clase o de una propiedad, el valor por defecto de un parámetro de función/método, un inicializador `static $v = …`, un argumento de atributo, el valor asociado a un caso de `enum`, un `declare()` — no puede convertirse en una llamada a función y se **deja en línea**; el encoder modela los casos comunes y, como red de seguridad estricta, compila (`php -l`) cada fichero transformado y deja en línea cualquier literal cuya línea no compilaría, así que nunca se genera un fichero roto. Los literales idénticos comparten una ranura; los literales de 0/1 caracteres se quedan en línea. **Se conservan los números de línea.** Coste: aproximadamente una llamada a función interna por cada acceso a un literal de la bóveda — en un microbenchmark A/B (PHP 8.3, un bucle cerrado que casi solo lee un literal), unos 15 ns por acceso; despreciable fuera de esos bucles, pero como OPcache no cachea los ficheros protegidos se paga en cada petición, así que mide una ruta crítica con muchos accesos a literales antes de activarla ahí. Es por paquete y **opcional (opt-in)**; los paquetes generados sin ella no cambian ni un byte. **Límite honesto:** como todas las capas de Envelock, **no** derrota al administrador del servidor/root, que puede leer la memoria del proceso (incluida la bóveda); derrota la recuperación de las cadenas a partir del código compilado y del texto fuente. **Prueba el paquete.**
- **`--bytecode`**: distribuye cada fichero como un **`zend_op_array` precompilado** en lugar de código fuente cifrado. En el servidor, el loader deserializa la imagen y la ejecuta, así que nunca se invoca al compilador para ese fichero: no hay código fuente PHP descifrado en el proceso que pueda recuperar un hook de compilación, un motor modificado o un lector de memoria. Es la mayor mejora individual respecto al modo de código fuente, y es lo que hace irrelevante el ataque a `zend_compile_file`. Tres cosas que debes saber antes de usarla:
  - **Necesita la versión y la compilación de PHP del servidor de destino.** La imagen lleva una identidad de bytecode de esa compilación (versión de PHP, build id de la extensión Zend — thread safety, depuración, compilador —, disposición de los datos y tipo de VM) y el loader rechaza el fichero si difiere, así que un paquete es específico de cada versión y compilación de PHP. No depende de la SAPI ni de qué extensiones están cargadas: una imagen empaquetada con la CLI se ejecuta con `php-cgi` o PHP-FPM de la misma compilación, y una llamada a una función de una extensión que el servidor no tiene falla con el error normal de PHP «Call to undefined function» en lugar de hacer caer el proceso. Las constantes persistentes (`PHP_OS_FAMILY`, `PHP_BINDIR`, las constantes de versión de las bibliotecas del host…) se leen en el servidor cuando se ejecuta el código, no se congelan al empaquetar (las imágenes empaquetadas antes del 2026-11-17 las incorporaban). **Una excepción:** la identidad también cuenta las ranuras de extensión de op_array que ha registrado el motor, que desplazan todas las ranuras de la caché de ejecución, y el **JIT** de OPcache y las **extensiones basadas en observadores** (agentes APM como New Relic, Datadog u OpenTelemetry) registran una cada uno al arrancar. Un servidor que ejecute cualquiera de ellos rechaza las imágenes empaquetadas por una CLI que no lo haga («does not match this PHP build»); empaqueta con una CLI cuyo propio `php.ini` cargue una compilación del loader con emisor y active el mismo JIT (`opcache.enable_cli=1` con los `opcache.jit` y `opcache.jit_buffer_size` del servidor) y las mismas extensiones de observadores que el servidor — indícala con `--bytecode-php` y sin `--bytecode-loader`, que ejecuta la CLI con `-n` y, por tanto, sin su `php.ini` —, o distribuye ahí paquetes de código fuente. `--bytecode-php` selecciona la CLI que compila (por defecto `--php`); `--bytecode-loader` apunta a la compilación con emisor cuando esa CLI no carga ya una. Vuelve a empaquetar cuando cambie el PHP del servidor — o, desde la versión siguiente a la 1.2.0, empaqueta con `--bytecode-compat minor` para que las imágenes sigan cargando tras las actualizaciones de parche de la misma versión menor de PHP: la identidad se calcula entonces con la versión recortada a `MAJOR.MINOR` y todo lo demás igual, y el byte 44 de la cabecera lo indica. Entre versiones de parche de una misma versión menor no cambian los opcodes ni las estructuras que guarda una imagen (comprobado de 8.3.6 a 8.3.36: `zend_vm_opcodes.h`, `zend_compile.h` y `zend_ast.h` idénticos), y el loader valida cada imagen mientras la lee sea cual sea el modo; el valor por defecto sigue siendo `exact`, el vínculo más estricto.
  - **Necesita `--deploy-root`, y después el paquete solo funciona desde ahí.** `__DIR__`, `__FILE__` y la ruta de un `include`/`require` resuelto estáticamente son valores de tiempo de compilación, grabados en la imagen como la ruta absoluta que tenía el fichero mientras se compilaba. Así que `pack` compila cada fuente en su ruta de despliegue y lo vuelve a eliminar (no se toca nada más de esa carpeta, y una ruta que ya existe se rechaza en lugar de sobrescribirse). Ejecutar el paquete desde cualquier otro sitio falla con un error claro que indica la ruta que espera. Esto es inherente al bytecode precompilado — la propia caché de ficheros de OPcache está ligada a una ruta absoluta de la misma forma.
  - **Empaquetar para un servidor con otro sistema.** Los dos requisitos viven en la máquina que empaqueta: el php CLI debe ser la compilación exacta del servidor, y la ruta de despliegue debe ser una ruta absoluta del tipo del servidor (`/var/www/app` no se puede compilar en Windows). Así que el paquete de un servidor Linux se empaqueta en Linux. Desde Windows usa WSL; desde macOS o Windows, un contenedor de la propia imagen PHP del servidor (la misma etiqueta, idealmente el mismo digest): monta el proyecto, compila allí el loader de empaquetado (`cd extension && phpize && ./configure --enable-envelock --enable-envelock-bcemit && make`, [BUILDING.md](BUILDING.md)), instala los requisitos del cifrador y ejecuta dentro `pack --bytecode --deploy-root /var/www/app --bytecode-php php --bytecode-loader extension/modules/envelock.so …`. La ruta de despliegue solo se crea dentro del contenedor mientras compila, y el cifrador rechaza una raíz de despliegue en la que pueda escribir otra cuenta.
  - **Las imágenes son reproducibles byte a byte** (desde el 2026-11-17): el mismo código fuente, empaquetado con el mismo loader y la misma compilación de PHP, da la misma imagen, se haya empaquetado antes lo que se haya empaquetado. Los empaquetadores anteriores dejaban en ellas bytes sin inicializar del heap y de la pila (H-09, auditoría externa del 2026-11-12). El *paquete* sigue siendo distinto entre empaquetados — cada fichero se cifra con aleatoriedad nueva y se firma —, así que comprueba un paquete con `verify` y su manifiesto firmado, no comparando hashes.
  - **No se puede combinar con `--vault-strings`**, que reescribe los literales como llamadas a `\__envelock_lit()` *en el código fuente*; una imagen de bytecode no incluye código fuente en el que resolverlas. Las demás transformaciones del código fuente (`--obfuscate`, `--strip-comments`, `--compact`, `--encode-strings`, `--obfuscate-methods`, `--obfuscate-properties`, `--obfuscate-flow`) sí se combinan, y se ejecutan **antes** de la compilación, así que acaban dentro de la imagen.
  Coste: la imagen ocupa unas diez veces el tamaño de su código fuente (unas 7.7× tras `zlib -9` en un fichero de 5.7 KiB), y cada petición la descifra y la deserializa de nuevo — el programa descifrado vive exactamente lo que dura la petición, y nada de él se cachea entre peticiones. Velocidad: con el loader publicado de la 1.2.0 (peticiones `php-cgi` en caliente, PHP 8.4.27, 300 ficheros de unos 19 KB, una CPU sin instrucciones SHA, mejor de 9 rondas), el modo bytecode tardó 234.1 µs/fichero frente a 282.7 con un paquete cifrado por defecto y 268.5 con el mismo código sin cifrar y sin OPcache; en una CPU así, la primera petición de cada worker es unos 130 µs por fichero más lenta en modo bytecode ([RENDIMIENTO.md](RENDIMIENTO.md)). La ganancia a nivel de motor por no compilar (94.5 µs para cargar una imagen frente a 534.4 µs para compilar un fuente de 5.7 KiB, dentro del proceso) necesitaría una caché por worker de imágenes descifradas (objetivo O9), que se descartó por motivos de seguridad: mantendría código descifrado entre peticiones. **Prueba el paquete.**
- **`envelock.allow_bytecode`** (por defecto `auto`; C-16): un paquete `--bytecode` se **permite** en un host cuyo fichero de identidad confía en un único desarrollador y se **rechaza** en un host que confía en varios, salvo que el operador ponga `envelock.allow_bytecode=1`. Una imagen de bytecode se ejecuta en el motor justo después de deserializarse, así que en un servidor compartido la imagen de un desarrollador no debe poder tumbar el sitio de otro desarrollador; los hosts con un único desarrollador no se ven afectados. `envelock.allow_bytecode=0` (u `Off`, o un valor vacío) rechaza siempre el bytecode, y `=1` lo permite en todas partes (ponlo solo donde confíes en todos los firmantes de paquetes del host); cualquier otro valor se lee como booleano. (Hasta la 1.2.0 el valor por defecto era vacío y significaba automático, así que `Off` — que `php.ini` convierte en un valor vacío — seguía permitiendo el bytecode en un host con un único desarrollador, y `auto` se leía como booleano, es decir como `0`, y rechazaba el bytecode en todos los hosts.) Los paquetes en modo de código fuente ignoran esta directiva.
- **`envelock.secret_memory`** (desactivada por defecto, `0`; objetivo O2): coloca las claves privadas de la identidad en una región de memoria *secreta* en lugar del heap ordinario del proceso. En Linux esa región es `memfd_secret(2)`, cuyas páginas se eliminan del mapa directo del kernel: no aparecen en ningún `/proc/PID/maps`, ningún `/proc/PID/pagemap` ni en `/proc/kcore`, porque el propio kernel no tiene una dirección lineal para ellas. Esto cierra lo que `envelock.harden_memory` deja abierto — esa directiva derrota un volcado de memoria (core dump) y un `ptrace` ordinario del mismo usuario, pero un lector que tenga `CAP_SYS_PTRACE` (root, o un contenedor al que se le haya concedido) todavía puede leer un mapeo normal a través de `/proc/PID/mem`.
  - **Está desactivada por defecto porque a menudo no está disponible.** `memfd_secret` necesita `CONFIG_SECRETMEM` *y* un kernel capaz de dividir su mapa directo en páginas pequeñas; donde no puede, la llamada al sistema ni siquiera está registrada y devuelve `ENOSYS`. Cuando eso ocurre, la zona de memoria se degrada a un mapeo anónimo con `mlock` y `MADV_DONTDUMP` — la protección más antigua y débil — y **lo indica**: llama a `envelock_secret_memory()` después de activar la directiva. Devuelve `"memfd_secret"`, `"mlock+MADV_DONTDUMP"` o `"none"` (directiva desactivada) en Linux; en macOS, que no tiene `MADV_DONTDUMP`, `"mlock"`; en Windows, `"VirtualLock"`. Compruébalo en el servidor real en lugar de suponerlo.
  - Solo Linux. En macOS y Windows la zona de memoria es un mapeo bloqueado, nunca memoria secreta.
  - Las claves se colocan ahí al arrancar, en el proceso maestro de PHP-FPM antes de que haga fork, así que cada worker hereda una región ya mapeada — que es lo que requiere `memfd_secret` (su manual pide que la región se cree después del fork, no a través de él). Reinicia PHP después de cambiar la directiva.
  - **Loaders compilados antes del 2026-11-12: no la actives con PHP-FPM ni con Apache.** Esa región la comparten todos los procesos creados por fork a partir del que la creó, y esos loaders la borraban cada vez que terminaba cualquiera de esos procesos (el fork de demonización de FPM, un worker que alcanza `pm.max_requests`, un proceso hijo de Apache): las claves del proceso maestro y de todos los workers vivos pasaban a ser ceros, y todos los ficheros protegidos fallaban con «invalid protected file or not addressed to this installation» hasta que se reiniciaba PHP (auditoría externa 2026-11-12, H-01). Los loaders actuales no tocan la región compartida al terminar — el propio kernel limpia las páginas de memoria secreta cuando el último proceso las suelta — y solo borran el mapeo privado de respaldo.
- **`--obfuscate-names`**: renombrado opcional de las clases, interfaces, traits, enums y funciones globales elegibles y de sus referencias estáticas en todo el paquete. Es independiente de `--obfuscate` (variables locales) y de `--obfuscate-methods`/`--obfuscate-properties` (miembros privados). Está desactivado por defecto.
  - **Solo para un paquete deliberadamente cerrado.** El código externo, la configuración, los classmaps, los autoloaders, los objetos serializados almacenados y los nombres ensamblados dinámicamente pueden depender de la grafía original. El renombrado puede romperlos aunque el lint de PHP sea correcto. **No** actives el renombrado de nombres públicos para Laravel, Symfony ni otro código de frameworks. Revisa la frontera y prueba toda la aplicación desplegada.
  - Por defecto, la pasada por tokens rechaza los paquetes con namespaces. También rechaza construcciones de riesgo conocidas, entre ellas los nombres cualificados, las declaraciones de constantes, los atributos, la interpolación, las llamadas dinámicas, las identidades de clase observables y la herencia externa. Se conservan los nombres mencionados en literales de cadena o docblocks, las funciones integradas y ciertas colisiones. Estas comprobaciones son conservadoras, pero **no demuestran que el paquete esté cerrado**.
  - `--obfuscate-names --obfuscate-names-ast` activa además la pasada AST **experimental** para el código con namespaces. Resuelve las importaciones de clases/funciones y las referencias estáticas entre los ficheros suministrados y parchea los offsets de bytes sin cambiar los saltos de línea. Conserva las clases en ficheros con nombres al estilo PSR-4 y las clases con ancestros o traits externos, también de forma transitiva; rechaza los casos conocidos de dinamismo, reflexión, serialización y atributos. También rechaza los observadores dinámicos de símbolos como `constant`, `defined`, `function_exists`, `method_exists`, `property_exists`, `is_callable` y la vinculación de closures/creación de callables, así como los métodos con nombre dinámico. Como los mensajes de excepción y las trazas pueden exponer los nombres originales, rechaza `try`/`catch`/`finally`, `throw` y los nombres de métodos conocidos que observan Throwable. Sin inferencia de tipos, también puede rechazar métodos no relacionados llamados `bind`, `bindTo`, `call`, `fromCallable`, `getTrace`, `getTraceAsString`, `getMessage`, `getPrevious` o `__toString`. Estas salvaguardas no pueden ver un classmap/autoloader externo ni a todos los consumidores externos: este modo **no es adecuado para aplicaciones PSR-4/classmap ni para frameworks**, y la GUI no lo activa.
  - Para una aplicación deliberadamente cerrada, añade una **lista de permitidos estricta** con los repetibles `--obfuscate-names-allow 'type:App\Engine'` y `--obfuscate-names-allow 'function:App\helper'`. `type` significa clase, interfaz, trait o enum; `function` significa una función global o con namespace. Indica el nombre completo **sin barra invertida inicial**. La comparación ignora las mayúsculas y minúsculas ASCII como PHP; no aplica plegado de mayúsculas Unicode a los nombres. Esta pasada de nombres solo puede renombrar las declaraciones listadas. Si alguna entrada es desconocida, está duplicada, está mal formada, la bloquea una comprobación de seguridad o no se puede reescribir y pasar el lint, se **aborta todo el empaquetado**; no se publica ningún destino. La política también fuerza la pasada AST para el código del namespace global. Las demás transformaciones activadas explícitamente (métodos/propiedades privados, variables locales, etc.) tienen su propio alcance. Sin la lista de permitidos sigue disponible el comportamiento experimental anterior; la lista es una frontera declarada por el operador, **no una prueba de que no existan consumidores externos**. Los símbolos indicados en la línea de comandos pueden aparecer en el historial del shell o en los listados de procesos.
  - El informe de `pack` expone `names_obfuscated` (los nombres generados, o `false` cuando la opción está desactivada), `names_skipped` (el motivo de un rechazo de todo el paquete cuando no se suministró lista estricta) y `names_allowlist_enforced` (booleano, sin los nombres originales). Un tramo erróneo o un fallo de lint revierte **todo** el renombrado, o aborta un empaquetado con lista estricta. El análisis de nombres se ejecuta antes de `--vault-strings` para que la bóveda no pueda ocultar un literal a sus comprobaciones; la compilación a bytecode se ejecuta después.
  - Esta funcionalidad no renombra las constantes de clase ni sus referencias. `--compact` sigue siendo una opción aparte que **no** conserva los números de línea.
- **`envelock.allow_debuggers`** (desactivada por defecto, `0`): cuando está cargado un depurador o un perfilador que puede volcar o trazar el código descifrado (Xdebug, VLD, uopz, runkit7, xhprof, Tideways, ddtrace, SPX, pcov, Blackfire, memprof), cuando hay instalado un hook `zend_ast_process`, o cuando PHP se ejecuta bajo phpdbg, los ficheros protegidos fallan en cerrado (pueden volcar o trazar el código descifrado). Pon `envelock.allow_debuggers=1` en `php.ini` para permitirlos, por ejemplo en una máquina de desarrollo. **`envelock.allow_debugger_modules`** (vacía por defecto) es la forma acotada: las extensiones que nombra, separadas por comas o espacios (p. ej. `ddtrace, blackfire`, un APM que ejecutas a propósito), se toleran y cualquier otra sigue rechazándose; cada una de la lista puede ver el programa descifrado. phpdbg y un hook de AST no se pueden listar.
- **`zend.multibyte`**: los ficheros protegidos fallan en cerrado cuando está activado. Hace pasar el código fuente por los filtros de codificación de mbstring (un INI por directorio / por usuario), una vía ambigua que no queremos para el código protegido. Déjalo desactivado (el valor por defecto).
- **`envelock.harden_memory`** (activada por defecto, `1`): una vez cargada una identidad del servidor, el proceso se marca como no volcable (sin volcados de memoria, sin lecturas con `ptrace`/`/proc/self/mem` por parte del mismo usuario) y las claves privadas se bloquean en la RAM y se excluyen de cualquier volcado. Se vuelve a aplicar después del arranque para que sobreviva a que un worker renuncie a sus privilegios. Pon `envelock.harden_memory=0` para desactivarla, por ejemplo para dejar que funcione un perfilador legítimo o un volcado de memoria en un pool compartido.
  - **Windows.** No existe un indicador de no volcable. A partir de la primera petición, el loader sustituye la lista de acceso del proceso PHP (y de cada hilo que sirve una petición) por una con la que solo SYSTEM puede leer su memoria, adjuntar un depurador, iniciar un hilo en él o duplicar un handle desde él; la cuenta con la que se ejecuta PHP, Administrators y el propietario solo conservan la capacidad de verlo, esperarlo y terminarlo (`tasklist`, `taskkill` y el Administrador de tareas siguen funcionando; `ReadProcessMemory`, `procdump`, «Create dump file» del Administrador de tareas y adjuntar un depurador se le deniegan a esa cuenta — medido por `test_windows_harden_memory_closes_the_process`). Antes del 2026-11-17, la directiva allí solo bloqueaba las claves en la RAM. Límites: un administrador elevado con SeDebugPrivilege pasa cualquier lista de acceso (como root en Linux); un handle abierto antes conserva su acceso, y el proceso padre que arrancó PHP (el `w3wp.exe` de IIS, el proceso padre de Apache) tiene uno y se ejecuta con la misma cuenta, así que el código que se ejecute con la cuenta del pool todavía puede pasar a través de él — aísla esa cuenta (un grupo de aplicaciones por sitio, ningún otro código ejecutándose con ella); los hilos que Windows inicia más tarde por su cuenta conservan la lista por defecto; el proceso padre de Apache carga las claves pero no sirve ninguna petición, así que su lista no se cambia; Windows Error Reporting con LocalDumps no se ha medido — no lo actives para `php-cgi.exe`/`php.exe`. La zona de memoria secreta (`envelock.secret_memory`) allí solo se bloquea en la RAM, y `envelock_secret_memory()` informa `VirtualLock`. Pon `envelock.harden_memory=0` para adjuntar un depurador o hacer un volcado.
- **`envelock.paranoid`** (desactivada por defecto, `0`; objetivo O3): rechaza un fichero protegido cuando el proceso está siendo instrumentado de una forma que se manifiesta en tiempo de ejecución y no como una extensión cargada — un trazador adjuntado con `ptrace` (en Windows, un depurador adjuntado al proceso: `IsDebuggerPresent` / `CheckRemoteDebuggerPresent`), una sustitución de `zend_execute_ex`, una `zend_interrupt_function` sustituida o un observador de ejecución registrado. Eso es lo que hace a propósito un agente APM o un perfilador, así que el modo es opcional (opt-in) y los rechazará.
  - Dos comprobaciones se ejecutan **siempre**, con o sin el flag, porque cuestan una comparación de punteros y prescindir de ellas dejaría el objetivo sin cumplir: que el hook de compilación propio de Envelock sigue siendo el que instaló al arrancar (una extensión cargada después puede instalar un hook por encima y recibir el handle que Envelock acaba de descifrar), y que no hay instalado ningún hook `zend_ast_process`. Los únicos hooks que se aceptan por encima del de Envelock son los propios de PHP, OPcache y Phar, reconocidos por el código en el que residen — que es lo que permite que funcione `envelock.allow_opcache`, ya que OPcache se reafirma como el hook más externo. Hasta el 2026-11-17, `allow_opcache=1` con OPcache cacheando se saltaba por completo esta comprobación y aceptaba cualquier hook (ionCube, SourceGuardian, uno instalado en tiempo de ejecución); ya no lo hace.
  - **Lo que la comprobación del trazador no puede ver, medido:** `PTRACE_ATTACH` detiene el proceso objetivo, y un proceso detenido no puede ejecutar la comprobación que lo detectaría — para cuando vuelve a ejecutarse, el trazador ya se ha desadjuntado y `TracerPid` vale 0. Un trazador que deja el proceso objetivo en marcha (`PTRACE_SEIZE`, o adjuntar y continuar para avanzar paso a paso o leer memoria) *sí* se detecta, y ese es el que merece la pena atrapar. `envelock.harden_memory` ya bloquea directamente un attach ordinario del mismo usuario; esto cubre al trazador que consigue pasar de todos modos (uno con `CAP_SYS_PTRACE`, o uno adjuntado antes de que se activara el flag).
  - Todas estas comprobaciones son orientativas por naturaleza: un atacante que controla el proceso controla las comprobaciones. Lo que aporta es que un paquete protegido falla en cerrado en un proceso que está siendo trazado o instrumentado, en lugar de entregar su código fuente sin decir nada.
  - La comprobación del trazador funciona en Linux (`TracerPid`) y, desde el 2026-11-17, en Windows (un depurador adjuntado al proceso; antes, Windows respondía «could not determine»). En otros sistemas (macOS) informa «could not determine» y no rechaza.
- **`envelock.licence`** (vacía por defecto; objetivo O8): ruta de la licencia de despliegue firmada que emite el proveedor — o, desde la versión siguiente a la 1.2.0, varias rutas separadas como en `include_path` (`:` en Linux y macOS, `;` en Windows — allí entre comillas dobles, `envelock.licence = "C:\envelock\a.bin;C:\envelock\b.bin"`, porque un `;` sin comillas empieza un comentario en `php.ini`; 16 como máximo), para licencias de proyectos distintos. Vacía significa que el despliegue no tiene licencia ni restricciones. En cuanto nombra un fichero, esa licencia es obligatoria: un fichero ausente o inutilizable falla en cerrado, así que borrar el *fichero* no levanta sus restricciones. Quitar la *directiva* sí: `php.ini` pertenece a quien administra el servidor (consulta «Qué es una licencia y qué no» en 14.1).
- **Se leen una vez, cuando arranca PHP.** `envelock.identity`, `envelock.licence`, `envelock.clock_state`, `envelock.trusted_time`, `envelock.trusted_time_timeout` y `envelock.trusted_time_required`, `envelock.secret_memory`, `envelock.harden_memory` y `envelock.cache_digest` (el resumen de la caché de verificación, `auto` por defecto: SHA-256 en una CPU con instrucciones SHA, BLAKE3 en las demás; `sha256`, `blake3` o `blake2b` fuerzan uno; [RENDIMIENTO.md](RENDIMIENTO.md)) se leen al arrancar el módulo — con PHP-FPM, en el proceso maestro, antes de que cree sus workers con fork — y nunca más. Por eso un `php_admin_value` por pool para cualquiera de ellas se **ignora**, y un cambio (o un fichero de licencia nuevo en la misma ruta) solo surte efecto después de reiniciar PHP. Las demás directivas (`envelock.paranoid`, `allow_opcache`, `allow_debuggers`, `allow_bytecode`, `manifest_fastpath`, `sealed_cleartext`, `clock_tolerance`) se leen cada vez que se compila un fichero protegido.

### 14.1 Licencias de despliegue (objetivo O8)

Una licencia es un fichero pequeño de tamaño fijo, firmado con la clave Ed25519 del owner — la misma clave que firma los paquetes, así que el servidor ya confía en ella y no interviene material de claves nuevo. Solo puede **restringir** lo que ejecuta el loader; no existe ninguna licencia que lo amplíe, y por eso una licencia autoemitida no le sirve de nada a un atacante y el loader exige una firma de una clave que ya esté en el fichero de identidad.

Emite una por servidor:

```bash
envelock.py licence machine-id                       # the customer runs this and sends the value
envelock.py licence issue --owner owner.json --out licence.bin --days 365 \
    --machine 2f0c…                                  # or --machine this on your own host
envelock.py licence inspect licence.bin              # read the constraints back
```

Después, en el servidor, `envelock.licence = /etc/envelock/licence.bin` en el `php.ini` compartido (el proceso maestro lo lee al arrancar, como `envelock.identity`).

El fichero **no es secreto** — su integridad procede de la firma — y `licence issue` lo escribe con `0644` a propósito (en Windows conserva los permisos heredados de la carpeta): el worker de PHP suele ejecutarse como el usuario del pool, y un fichero `0600` propiedad de root le resultaría ilegible y fallaría en cerrado de una forma que parece una licencia errónea. Es por servidor, así que emite una por host en lugar de compartir un fichero.

**Qué es una licencia y qué no.** Todos los controles de la licencia residen en el `php.ini` del servidor (`envelock.licence`, `envelock.clock_state`, `envelock.clock_tolerance`, `envelock.trusted_time`), y el loader es de código abierto. Por tanto, quien administra el servidor puede quitar la directiva, ampliar la tolerancia o ejecutar un loader compilado sin la comprobación, y ningún formato de paquete o de licencia puede impedirlo en una máquina que controla. Una licencia mantiene dentro de sus términos un despliegue que se opera según lo acordado — impide que un despliegue copiado, caducado o trasladado a otro host simplemente funcione — y es una herramienta contractual frente a un licenciatario que la manipule. No es un DRM frente al propio administrador del servidor.

Restricciones admitidas hoy:

| Restricción | Flag | Significado | Solidez |
|---|---|---|---|
| Caducidad | `--days N` o `--expires YYYY-MM-DD` | Rechaza todo fichero protegido que se compile a partir de ese momento. Se comprueba cada vez que se compila un fichero protegido — en cada petición con PHP-FPM, Apache o CGI, donde los ficheros protegidos se recompilan en cada petición porque OPcache se rechaza para ellos. El código ya compilado en un proceso de larga duración (un demonio, un worker de colas, el modo worker de Swoole/RoadRunner/FrankenPHP) sigue ejecutándose después de la caducidad hasta que ese proceso se reinicia. | Condición comercial, no una frontera: consulta la nota sobre el reloj más abajo |
| Máquina | `--machine this` o una huella de 64 dígitos hexadecimales | Vincula la licencia a un host, para que no se pueda copiar a un segundo servidor por accidente. | Media — `/etc/machine-id` y las MAC de las tarjetas de red físicas, ambas configurables por el administrador del servidor; dentro de un contenedor (solo interfaces virtuales) es únicamente el `/etc/machine-id` de la imagen, que viaja con la imagen |
| Dominio | `--domain app.example.com` o `this` | Rechaza las peticiones servidas con un nombre de host distinto. Se compara exactamente como lo ve el loader: en minúsculas ASCII, sin el puerto, conservando un punto final; un nombre internacional se vincula en su forma punycode. `this` toma el nombre de host de la máquina que empaqueta, mientras que un servidor web compara su `SERVER_NAME`. | **Débil** — el `SERVER_NAME` del servidor web, que configura su administrador |
| IP | `--ip this` o una huella de 64 dígitos hexadecimales | Vincula la licencia a las direcciones IPv4 propias del servidor, todas ellas. | Media — no se puede falsificar desde fuera, pero se rompe cuando cambian las direcciones |
| Varios dominios | `--domain` repetido (hasta 16) | El nombre del servidor debe ser uno de ellos. | Como el vínculo de dominio |
| Direcciones IP listadas | `--ip 203.0.113.5 --ip 2001:db8::5` (hasta 16; `licence host-id` lista las del servidor) | Una de las direcciones del servidor, IPv4 o IPv6, debe estar en la lista; las demás pueden cambiar. Nombra cada una: aquí `this` se rechaza, porque listaría también direcciones virtuales que comparten muchas máquinas (las direcciones por defecto del puente de Docker y del NAT de VirtualBox). Se rechazan loopback, IPv6 de enlace local y las formas IPv4 mapeadas, y una dirección privada avisa (otra red puede usarla también: combínala con `--machine`). | Media — no se puede falsificar desde fuera; sobrevive a que se añada una segunda dirección |
| Proyecto | `--project <UUID>` | La licencia solo se aplica a los ficheros de ese proyecto (su `project_id`, en `envelock-package.json`); los demás proyectos del servidor no quedan vinculados por ella. | Como las restricciones que lleve |

Las restricciones se combinan: todas las presentes deben cumplirse.

**Formatos.** Una licencia que no usa ninguna de las tres últimas filas se escribe en formato 1, byte a byte como antes, y la lee cualquier loader. Varios dominios, direcciones listadas o un proyecto dan una licencia de **formato 2** (desde la versión siguiente a la 1.2.0): los loaders anteriores la rechazan (formato desconocido, falla en cerrado), así que actualiza antes los loaders de los servidores. `licence inspect` muestra el formato, y `licence host-id` imprime cada dirección del host con el valor que una licencia lista para ella.

**Varias licencias en un servidor.** `envelock.licence` admite varios ficheros, separados como en `include_path`. Una licencia vinculada a un proyecto se aplica a los ficheros de ese proyecto; una sin proyecto, a todo fichero protegido. Una licencia de proyecto que no se cumple al arrancar PHP (caducada, o vinculada a otro host) rechaza solo los ficheros de su proyecto; una para todos los proyectos lo rechaza todo, como hacía siempre una licencia única; un fichero inutilizable (ilegible, dañado, sin la firma de un desarrollador de confianza) lo rechaza todo. Las comprobaciones del reloj (`envelock.clock_state`, `envelock.trusted_time`) se aplican a todo fichero protegido en cuanto hay alguna licencia configurada.

**Windows y macOS.** Desde la versión siguiente a la 1.2.0 el loader comprueba allí también todos los vínculos: en Windows la huella de la máquina es el `MachineGuid` del registro más las MAC de las interfaces de red de hardware, el nombre de host para la línea de comandos es el nombre DNS del equipo y las direcciones salen de la tabla de direcciones del sistema; en macOS la huella de la máquina es el UUID de hardware (`IOPlatformUUID`). Los loaders anteriores rechazan en Windows una licencia vinculada a máquina, dominio o IP, y en macOS una vinculada a la máquina.

**El vínculo de dominio es el débil, y conviene decirlo sin rodeos.** Para una petición web, el loader toma el nombre de `SERVER_NAME` — el nombre que el servidor web está configurado para servir — y no de la cabecera `Host` del cliente, que cualquier cliente podría poner con el nombre licenciado. Sin embargo, con el valor por defecto de Apache `UseCanonicalName Off`, el propio Apache rellena `SERVER_NAME` a partir de la cabecera `Host` del cliente: pon `UseCanonicalName On` (con un `ServerName`) para que el vínculo signifique algo ahí. En cualquier caso, quien decide el nombre es el administrador del servidor. Lo que aporta la comprobación es que copiar un despliegue a otro servidor no siga funcionando por accidente o por costumbre; no es control de acceso, y no se debe confiar en ella como tal. Dos consecuencias que conviene conocer:

- El puerto se ignora, así que `app.example.com` y `app.example.com:8443` son el mismo sitio.
- En las SAPI de línea de comandos (`cli`, `phpdbg`, `embed`) no hay servidor web: su `$_SERVER` se construye a partir del entorno, así que el loader lo ignora y usa el nombre de host propio de la máquina (si no, `SERVER_NAME=licensed.example php app.php` pasaría en cualquier sitio). `licence host-id` imprime ese valor. `php-cgi` es la excepción que el loader no puede distinguir: ejecutado a mano sigue siendo la SAPI CGI y toma `SERVER_NAME` del entorno, igual que CGI lo hace desde un servidor web — así que, como la propia configuración del servidor web, está en manos de quien administra el servidor, al que un vínculo de dominio no detiene (no es un control de acceso; ver más abajo). Además, un worker no tiene ninguna petición antes de la primera, y por eso el dominio **no** se comprueba al arrancar — solo por fichero protegido, cuando hay una petición que examinar.

**La huella de la máquina** es el SHA-256 del `/etc/machine-id` del host (o su equivalente de D-Bus) más las direcciones MAC de sus interfaces que no son de loopback, con las direcciones ordenadas para que ni el orden de enumeración ni el renombrado de interfaces puedan cambiarla. Se deriva solo de lo que la máquina ya informa: un valor que guardara el propio Envelock solo demostraría que el fichero se copió junto con él, que es justo lo que el vínculo existe para detectar. Consúltala en cualquier momento con `envelock.py licence machine-id`, o desde PHP con `envelock_machine_fingerprint()`.

Dos límites que conviene dejar claros:

- La huella la calculan de forma independiente el encoder (al emitir) y el loader (al comprobar). Si alguna vez discreparan, se rechazarían **todas** las licencias vinculadas a una máquina, y parecería una licencia errónea en lugar de una discrepancia — por eso la batería de tests compara directamente las dos en la máquina que ejecuta los tests.
- La caducidad se compara con el **reloj local**, así que por sí sola es una condición comercial y no una frontera de seguridad. `envelock.clock_state` cierra la forma barata de saltársela — ver más abajo —, pero tampoco convierte la caducidad en una frontera.
- En Windows la huella cambia al sustituir o desactivar un adaptador, o al reinstalar Windows (un `MachineGuid` nuevo); en macOS sobrevive a una reinstalación (el UUID pertenece a la placa base). Los loaders hasta la 1.2.0 no informan de ninguna identidad de máquina en Windows ni en macOS.
- Un host con más de 256 direcciones MAC (o direcciones, para `--ip`) no se puede vincular: tanto el encoder como el loader toman todas las entradas, ordenadas, y se niegan en lugar de usar en silencio un subconjunto.
- Un reloj en 1970 o antes (un contenedor sin sincronizar, o un shim que congela `time()` en 0) rechaza una licencia con caducidad en lugar de darla por buena.

### 14.2 Anti-retroceso del reloj (objetivo O8)

Una caducidad comprobada contra el reloj local no vale nada si `date -s` puede atrasar el reloj y la licencia revive. `envelock.clock_state` apunta a un fichero pequeño en el que el loader registra **la hora más alta a la que se ha visto funcionar esta instalación**. En cada fichero protegido compara el reloj con ese registro y rechaza cuando el reloj va por detrás:

```ini
envelock.clock_state = /var/lib/envelock/clock     ; the worker must be able to WRITE it
envelock.clock_tolerance = 3600                    ; how much lag is normal drift, not a rollback
```

La tolerancia existe para que un salto de NTP o una zona horaria corregida a mano no detengan un servidor; el valor por defecto de una hora los absorbe y aun así detecta un retroceso medido en días. Las escrituras se limitan a una por intervalo de tolerancia (medido respecto al valor que ya está en disco), porque esto se ejecuta dentro del tratamiento de las peticiones. El rango válido va de `0` a un año en segundos; un valor negativo o absurdo se acota (uno negativo vuelve al valor por defecto de 3600) para que no pueda desactivar por accidente la comprobación de retroceso.

Dos decisiones de diseño que conviene conocer, porque ambas parecen errores y no lo son:

- **Un fichero de estado ausente, truncado o con basura no rechaza nada.** Cuesta una detección de retroceso. Negarse a ejecutar porque un fichero de registro está roto permitiría a cualquiera tumbar el sitio tocando un fichero, y castigaría al operador por el mantenimiento de registros del proveedor.
- **La comprobación solo se ejecuta cuando hay una licencia en vigor**, y solo después de que se haya aceptado la propia licencia. Un despliegue sin licencia no tiene nada a lo que retroceder, y una petición rechazada no puede hacer avanzar el registro.

**Límite honesto, y es real:** el estado es un fichero en el servidor, y quien administra el servidor puede borrarlo o editarlo. Tampoco está firmado con ninguna clave, a propósito, porque todas las claves que tiene el loader están en ese mismo servidor, así que una firma solo detendría a un atacante que no puede leer el disco — y ese atacante tampoco puede borrar el fichero. Lo que esto derrota es atrasar el reloj, que es la forma habitual de saltarse la caducidad. No derrota a un administrador decidido, y nada guardado solo en la máquina del cliente lo hará nunca. Una fuente de hora *de confianza* (14.3, Linux y macOS) cierra la variante de «borrar el registro y reajustar el reloj»; aun así, trata la caducidad como una condición comercial.

El fichero no puede estar donde está el fichero de identidad: `server-install` deja ese como `root:root` con modo `0400` precisamente para que los workers no puedan leerlo, y este necesita lo contrario. Con PHP-FPM, el proceso maestro (root) nunca lo crea: lo crea el primer worker que registra una hora, como el usuario del worker, así que haz que el usuario del pool pueda escribir en su directorio. El loader se niega a leerlo o escribirlo a través de cualquier cosa que no sea un único fichero ordinario — ni un enlace simbólico, ni un enlace duro, ni una junction, ni un FIFO ni un dispositivo —, así que un enlace colocado en esa ruta no puede redirigir la escritura.

### 14.3 Una fuente de hora de confianza (objetivo O8)

El máximo registrado es un fichero, así que un administrador puede borrarlo y atrasar el reloj. Lo que cierra eso es un mínimo de la hora real que la máquina no puede inventarse:

```ini
envelock.trusted_time = www.cloudflare.com     ; any HTTPS host; empty (default) = off
envelock.trusted_time_timeout = 5              ; seconds, for the whole exchange
```

Una vez por **arranque del proceso** — al arrancar el módulo, nunca por petición; con PHP-FPM es el proceso maestro, antes de que cree sus workers con fork — y solo cuando hay una licencia en vigor, el loader abre una conexión TLS con ese host, envía `HEAD /` y lee la cabecera `Date`. Se verifican la cadena de certificados y el nombre de host; las fechas de validez del certificado deliberadamente **no** se comprueban contra el reloj local, porque ese reloj es precisamente lo que está bajo sospecha (si no, un reloj atrasado a antes de la fecha de inicio de un certificado haría que la comprobación fallara en silencio). La respuesta se usa de dos formas: como un mínimo adicional con el que comparar el reloj en cada fichero protegido, y para adelantar el máximo registrado, que es lo que hace que borrar el fichero de estado no baste — el siguiente arranque restablece el mínimo desde la red.

Cuando la hora de la red va más de un día **por delante** del reloj local — se atrasó el reloj, o `envelock.trusted_time` apunta a una fuente rota —, los ficheros protegidos se rechazan (con un aviso al arrancar) hasta que ambos coincidan. Ese mínimo se guarda solo en memoria y no se escribe en el fichero de estado, así que una fuente rota no puede bloquear el despliegue más allá de su siguiente reinicio.

**Un host inalcanzable nunca hace que se rechace un sitio.** Nombre que no se resuelve, salida bloqueada, par lento, fallo de TLS: el loader no registra ninguna observación y recurre al reloj local y al máximo registrado. Una dependencia saliente añadida a un servidor web no debe convertirse en una caída del servicio. Sin embargo, no es silencioso: cada consulta fallida escribe una línea en el registro de errores («the trusted-time source … could not be read …» — `error_log`, o el registro propio del servidor: el registro de FPM, el registro de errores de Apache, la salida de error estándar en la línea de comandos), nunca en una página, para que un administrador pueda ver que el mínimo no está en vigor (auditoría externa 2026-11-12, H-06; los loaders anteriores no registraban nada). Los loaders anteriores al 2026-11-12 también fallaban en todas las consultas a un host que aceptaba la conexión al instante (un `connect()` no bloqueante que termina inmediatamente, como con algunos pares de loopback y locales) y aceptaban valores de `Date` mal formados; ambas cosas están corregidas — solo se lee la forma exacta de RFC 9110 `Sun, 06 Nov 1994 08:49:37 GMT`. Comprueba que es alcanzable antes de activarlo, p. ej. con `curl -sI https://www.cloudflare.com | grep -i '^date'` desde el servidor. El tiempo de espera acota la conexión TCP y la lectura, pero **no** la resolución DNS (`getaddrinfo` de POSIX no tiene tiempo de espera, y acotarlo pondría en riesgo el arranque del worker por un mínimo que falla en abierto); apunta `trusted_time` a un host cuyo DNS sea fiable, o fíjalo en `/etc/hosts`.

**O fallar en cerrado: `envelock.trusted_time_required = 1`** (desactivada por defecto). Para un despliegue en el que funcionar con un reloj sin verificar es peor que no funcionar: con una licencia en vigor, los ficheros protegidos se rechazan («the trusted time could not be read when PHP started…») cuando la fuente no se pudo leer al arrancar, o cuando no hay `envelock.trusted_time`, hasta que se reinicie PHP con la fuente alcanzable. La lectura ocurre una vez, al arrancar PHP (en el maestro de FPM), así que un fallo de red en ese momento detiene el sitio hasta el siguiente reinicio; una caída posterior no. Sin licencia no cambia nada (no hay caducidad que acotar). En Windows el loader no tiene TLS saliente, así que allí siempre rechaza.

Aquí no hay, deliberadamente, **ningún servidor de licencias de Envelock**. Sirve cualquier endpoint HTTPS, y por eso el host es una directiva y no una constante, y por eso activar esto no crea un nuevo tercero del que dependa tu despliegue.

Límites honestos:

- Es un mínimo, no un máximo: demuestra que la hora real es *como mínimo* la respuesta, que es lo que necesita una caducidad. No puede demostrar que el reloj no esté adelantado.
- Un administrador que controle el DNS de la máquina y sus CA de confianza puede responder con la hora que elija. Es un listón mucho más alto que `date -s`, pero no imposible.
- No está implementado en Windows: allí el loader no registra ninguna observación y el despliegue funciona con el reloj local y el máximo registrado.

### 14.3.1 Aplicaciones reales: Laravel y Symfony (objetivo O11)

Una comprobación de integración para el formato de contenedor v2; repítela como comprobación final de
cierre de O11 cuando estén completos todos los demás objetivos. Usa aplicaciones **desechables**
dedicadas, no aplicaciones de producción. La compatibilidad de otras aplicaciones (WordPress, Drupal,
Joomla, PrestaShop, CodeIgniter 4, Magento 2.4) se midió una vez y está registrada en [DEPLOYING-APPS.md](DEPLOYING-APPS.md).
El generador requiere Composer, PHP 8.4+ con las extensiones de los frameworks, acceso a la red y un
destino vacío; se niega a sobrescribir un directorio existente. El código fuente de los fixtures está en
`tests/fixtures/frameworks/`.

```bash
python3 scripts/create-framework-fixtures.py --root /tmp/envelock-framework-fixtures
ENVELOCK_FW_LARAVEL=/tmp/envelock-framework-fixtures/laravel \
ENVELOCK_FW_SYMFONY=/tmp/envelock-framework-fixtures/symfony \
  python3 -m pytest tests/test_frameworks.py -q
```

El loader que sirve la aplicación protegida es, por defecto, el precompilado de `prebuilt/loader/`
(distribución completa) que corresponde al PHP en ejecución (versión, thread safety, sistema operativo,
arquitectura); `--loader` / `ENVELOCK_FW_LOADER` elige otro, y `--php` / `ENVELOCK_FW_PHP`, el PHP. La pasada
de bytecode necesita un loader **de empaquetado** con `envelock_bc_emit` (`--emitter` / `ENVELOCK_FW_EMITTER`,
por defecto: el loader que sirve). Ningún loader de producción lleva emisor (tampoco los precompilados de
Linux, Windows y macOS), así que indica una compilación con emisor (`--enable-envelock-bcemit`) del mismo PHP;
las imágenes que emite las acepta el loader de producción de ese PHP.
`create-framework-fixtures.py` encuentra Composer en `PATH` o como `composer.phar` (`--composer`, `--php`).

En Laravel 13.40/13.41 y Symfony 8.1.11 con bytecode y las pasadas de ofuscación indicadas — en Linux, y en Windows 11
nativo con la DLL de producción 8.4 NTS sirviendo y una compilación con emisor empaquetando —, **coincidieron 10/10 y 7/7
respuestas** en estado, cuerpo completo y cabeceras de respuesta, tras normalizar las rutas de las copias y los puertos
locales. No se siguen las redirecciones, así que se comparan su estado original y su `Location`. Se excluye la cabecera
volátil `Date`. En las dos cookies conocidas del fixture de Laravel se enmascaran los valores aleatorios, y `Expires` se
enmascara solo cuando `Max-Age` sigue disponible; los nombres, los flags, los demás atributos y las demás cookies se
siguen comparando. Almacenes de cookies separados ejercitan en ambas aplicaciones un ciclo completo de escritura/lectura
de sesión en fichero de Laravel. El smoke test también copia solo los ficheros de sesión entre las copias desechables y
verifica que una cookie anterior al despliegue funciona después del despliegue y que una cookie de sesión protegida
funciona después de la vuelta atrás. No se comparan los valores aleatorios en bruto de las cookies, otros almacenes de
sesión ni los flujos CSRF. El script también comprueba los estados y contenidos esperados: rutas correctas, inyección de
servicios, atributos instanciados, la tabla `widgets` de Eloquent, un ciclo de creación/lectura, la validación 422 y el
404. Se ejecuta en modo de producción. No es una garantía general para otras aplicaciones ni para páginas de depuración:
`--compact` cambia los números de línea y los fragmentos de código fuente protegido difieren del texto en claro.

Cinco detalles deciden si esto funciona, y cuatro de ellos producen un síntoma que apunta a un sitio
completamente distinto:

- **Empaqueta solo el código propio de la aplicación.** `vendor/` y las cachés de ejecución se quedan
  fuera del árbol empaquetado: no son lo que hay que proteger y, de todos modos, se regeneran.
- **Borra solo los ficheros que el empaquetador va a sustituir.** Eliminar un directorio entero se
  lleva con él los ficheros que no son PHP — `config/*.yaml`, `.env`, plantillas —, que el empaquetador
  ni toca ni copia. En Symfony eso es `config/routes.yaml`, y el síntoma es un `debug:router` vacío:
  parece exactamente que la reflexión de atributos falla con bytecode, y no es así. La reflexión
  funciona bien; `ReflectionClass::getAttributes()` devuelve todos los `#[Route]` de un fichero protegido.
- **`artisan` y `bin/console` no tienen extensión de fichero**, así que `extensions` debe incluir el
  sufijo vacío. Si se omite, el empaquetador los salta en silencio y la aplicación no llega a arrancar.
  (La línea de comandos de `pack` solo cifra ficheros con extensión: ahí se quedan como puntos de
  entrada en claro, lo cual está bien salvo que el paquete use `--include-protection` — entonces sus
  comandos se rechazan, así que `envelock recommend` deja esa opción desactivada en esos proyectos.)
- **Las cachés de ejecución tienen que seguir existiendo.** Laravel se niega a arrancar sin un
  `bootstrap/cache` presente y escribible; vaciarlo sin volver a crearlo da `PackageManifest.php line 179`,
  que no dice nada del protector.
- **OPcache tiene que estar desactivado** (o permitido explícitamente): el loader se niega a ejecutarse con él activado.

**El renombrado de nombres públicos (O6) está explícitamente desactivado.** El script pasa
`obfuscate_names=False` y exige que el campo real del informe `names_obfuscated` sea el booleano `false`; si
falta el campo o la pasada está activada, la comprobación falla. Ambas ejecuciones usan copias desechables. Se
obliga a Laravel a usar la base de datos SQLite propia de cada copia, independientemente de un `DB_DATABASE`
absoluto en `.env`; `LARAVEL_STORAGE_PATH` también se fuerza dentro de cada copia desechable para las sesiones en
fichero. El script de smoke test rechaza las aplicaciones sin la marca de fixture. El smoke test comprueba que su
propio servidor PHP ocupó el puerto, no solo que haya un servicio HTTP escuchando en él; usa valores distintos de
`--baseline-port` y `--protected-port` para ejecuciones concurrentes. `variables_order=EGPCS` expone esas
sustituciones de entorno a PHP/Symfony. No apuntes la comprobación a una aplicación o un servicio de producción.

### 14.4 Mini-VM (O4): en cuarentena, solo para laboratorio

**No despliegues paquetes virtualizados.** Los tests diferenciales encontraron diferencias observables entre
PHP y la VM, entre ellas las clases de excepción, los mensajes y la prioridad de evaluación. Que una
sintaxis esté soportada no garantiza la equivalencia semántica. El compilador comprueba las rutas de
instrucciones alcanzables y rechaza las expresiones anidadas que pueden superar la pila de 4096 ranuras de
la VM; el loader sigue comprobando los límites de la pila en tiempo de ejecución para los programas que no
son de confianza. O4 sigue abierto. Un empaquetado sin `--virtualize` no se ve afectado por esta cuarentena.

Solo para investigación aislada, anula explícitamente la cuarentena y prueba un loader recompilado compatible:

```bash
envelock pack --source app --output dist --virtualize calcularPrecio \
  --virtualize-loader /absolute/path/to/rebuilt/envelock.so --unsafe-vm-laboratory
```

Usa `--virtualize-loader builtin` solo cuando el PHP que ejecuta la prueba ya contenga el loader V2.
Los equivalentes en la API de Python son `virtualize=[...]`, `virtualize_loader=...` y
`unsafe_vm_laboratory=True`. La anulación y la versión V3 del programa se registran en la información del paquete.

Comportamiento que conviene conocer (auditoría de noviembre de 2026):

- La entrada de la VM (`__envelock_vm_v2`) solo se ejecuta cuando se la llama **directamente por su nombre**, como hace el
  cuerpo reescrito. Una llamada a función variable (`$f(...)`), `call_user_func($name, ...)` con un nombre de tiempo de ejecución
  o un callback a través de `array_map` y similares se rechaza, así que un punto de llamada dinámica de un argumento de una
  aplicación no puede convertirse en «llamar a cualquier función con cualquier argumento» mediante un programa manipulado.
- `max_execution_time` termina un bucle virtualizado como cualquier otro (la VM antes se tragaba el tiempo
  límite y dejaba el resto de la petición imposible de matar); las funciones de cierre se siguen ejecutando.
- Los argumentos se copian por valor: un elemento por referencia en la lista de argumentos ya no es un
  alias de la variable del llamante dentro del programa ni en su resultado.
- El compilador rechaza las llamadas a un nombre que el fichero vuelve a vincular con `use function` (cualquier forma,
  incluido el use agrupado) y rechaza `true`/`false`/`null` revinculados con `use const`; rechaza las llamadas a una
  función del mismo empaquetado que recibe un parámetro por referencia. Las constantes de coma flotante se conservan
  exactas bit a bit, y una conversión de float a cadena (`.` con un float, una comparación laxa de un float con una
  cadena) ya no se pliega al empaquetar con la `precision` del empaquetador: se ejecuta en el servidor, como hace PHP.
- Una llamada desde código virtualizado a una función de usuario muestra un marco interno adicional,
  `__envelock_vm_v2`, en `debug_backtrace()` y en las trazas de excepciones, y un `TypeError` lanzado
  ahí pierde su sufijo «called in <file> on line <n>»; el código que inspecciona a su llamante a través
  del backtrace ve la diferencia.
El `envelock-package.json` informativo también registra `vm_compiler_sha256` para los paquetes de VM
nuevos; este campo sin firmar no es una procedencia autenticada ni una prueba de corrección. Compáralo
solo con un hash del compilador en el que confíes de forma independiente. Los paquetes creados antes de
que existiera este campo no lo tienen, y el loader no lo usa. El empaquetador rechaza la VM junto con `--obfuscate-names`; combinar la VM con otras transformaciones,
incluidas la bóveda de literales o el bytecode, no ha demostrado una compatibilidad general. Selecciona solo funciones
globales de nivel superior. Las construcciones no soportadas se rechazan (las asignaciones anidadas se aceptan desde V3), pero los programas aceptados
pueden seguir difiriendo de PHP; las firmas, las llamadas y los valores por defecto no son una garantía de equivalencia.

**Ruptura de compatibilidad:** los loaders recompilados rechazan los programas de VM heredados V1 y V2. El formato actual es
V3 (`ENVVM3`): los operandos locales simples se leen cuando se ejecuta su operación, como hace PHP, así que
`$a + ($a = 5)` da 10. Todo programa de investigación V2 debe volver a empaquetarse a partir del código fuente original; el
loader V2 aceptaba programas con lecturas anticipadas, se saltaba ramas `else`, desordenaba algunos operandos e
informaba tarde de los avisos de variable no definida. El loader rechaza V2 explícitamente. Por ahora, volver a empaquetar
solo sirve para uso de laboratorio. La cabecera sigue siendo `ENVVM3`, pero el conjunto de opcodes creció: un programa que usa una cadena de dimensiones con una
clave local simple (`FETCH_DIM_MIXED`, opcode 0x15) lo rechaza, como opcode desconocido, cualquier loader V3 compilado antes de ese
opcode. Es la dirección segura ante fallos; recompila el loader a partir del mismo código fuente. Las llamadas a una función usan `INIT_CALL` (opcode 0x16, que recibe el nombre, el número de argumentos y el ancho de pila) antes de los argumentos, y `CALL` (0x08) después; un loader sin 0x16 rechaza esos programas de la misma forma segura ante fallos. Solo se compilan las funciones integradas que, según las mediciones, se comportan igual cuando se llaman directamente. Se rechazan: las 33 funciones integradas que Zend compila de forma especial (por ejemplo `strlen`, `count`, `gettype`, `is_*`, `intval`, `in_array`, `sprintf`), `min`, `max` e `implode` (su llamada directa difiere de una llamada a través de un valor, medido en PHP 8.4.27), las funciones sensibles al marco (`compact`, `extract`, `func_get_args`, `get_defined_vars`, `call_user_func`, `assert` y otras), los parámetros por referencia y cualquier llamada en un fichero con `strict_types` o un `namespace`. El resultado de una llamada es un temporal de rango VAR, así que el orden de los operandos en los operadores conmutativos sigue a PHP. La concatenación con un array constante convierte el array donde lo hace PHP: `[1, 2] . $undef` avisa primero del array, y `$a . [1, 2]` conserva su orden. En PHP, un local simple en la rama `else` de un ternario lo copia una operación propia, así que un aviso que lanza una excepción se detiene ahí; el compilador emite `DUP` y `POP` para él. El plegado de constantes
y el orden de los operandos siguen las reglas de PHP (comprobado con la matriz determinista finita de `scripts/vm_order_matrix.py`: operadores, lecturas de dimensiones y ramas, 36 376 casos sin ninguna divergencia; no es una demostración) (no se pliega cuando PHP avisaría o lanzaría una excepción; `&`, `|`, `^`, `*` intercambian sus
operandos como hace PHP). Medido frente al loader V3 anterior en la misma máquina: 1.004 en un bucle de enteros y
0.974 en una lectura de dimensión con clave constante; no existe medición para el nuevo opcode, que no tiene una referencia anterior.
Los loaders precompilados de 1.2.0 se compilan a partir de este mismo código fuente: ejecutan programas V3
(incluidos los opcodes 0x15 y 0x16) y rechazan V1 y V2. Los paquetes de VM siguen siendo solo de laboratorio;
prueba el loader exacto que despliegues. No se ha establecido la compatibilidad con otros destinos de PHP.

La VM codifica la lógica en lugar de cifrarla; la ejecución la expone necesariamente en memoria. Un único microbenchmark
acotado de enteros encontró que V2 era unas 23 veces más lento que PHP nativo; el rendimiento varía y de ello no se
sigue ninguna afirmación universal de rendimiento ni de corrección. Consulta la hoja de ruta para ver las mediciones.

## 15. Actualizar y rotar claves

Para una versión nueva, conserva el UUID del proyecto y ejecuta `pack` hacia un destino nuevo. La versión y la clave de contenido se renuevan. Haz un despliegue coherente del paquete completo, con una vuelta atrás operativa controlada.

**Rechazar versiones antiguas.** Cada paquete tiene un número de serie (por defecto, la hora de `pack` en nanosegundos desde la época Unix, así que los empaquetados posteriores tienen un valor mayor; `--serial` lo fija). Un número de serie que escribas tú mismo debe usar la misma unidad: `date +%s` da *segundos*, aproximadamente mil millones de veces menos que un número de serie por defecto, así que un mínimo fijado así nunca rechazaría nada. Después de desplegar una versión, fíjala como mínimo de su proyecto en el fichero de identidad del servidor y reinicia PHP; a partir de entonces el loader rechaza las versiones anteriores de ese proyecto, aunque estén bien firmadas (por ejemplo, una antigua con un error ya corregido):

```bash
python encoder/envelock.py minimum set --identity /private/folder/identity.bin --package release/client-001/application
# o bien: --project <UUID del proyecto> --serial <número>
```

Con `--package`, el proyecto y el número de serie se leen de la **cabecera firmada** del paquete, verificada contra los desarrolladores de confianza que ya están en ese fichero de identidad — no del `envelock-package.json` sin firmar —, así que un fichero de metadatos manipulado o intercambiado no puede dirigir el mínimo, y se rechaza un paquete firmado por un desarrollador en el que el fichero no confía. El mínimo queda entonces **vinculado a ese desarrollador**: en un host que confía en varios desarrolladores, solo afecta a los paquetes firmados por ese mismo desarrollador, así que un desarrollador no puede poner una barrera de retroceso en el proyecto de otro (un mínimo fijado manualmente con `--project/--serial` queda sin vincular y se aplica a cualquier desarrollador). `inspect` sobre el fichero de identidad muestra cada mínimo con su desarrollador vinculado, y los demás comandos del fichero de identidad los conservan. **Se rechaza bajar un mínimo existente** (volvería a abrir la puerta a las versiones antiguas que querías bloquear); pasa `--allow-downgrade` cuando de verdad quieras bajar la barrera.

Si la clave privada de un destinatario se ve comprometida (su fichero de identidad):

1. Crea un destinatario nuevo (`init-recipient`) y su clave pública (`export-public`).
2. Vuelve a cifrar los proyectos para la nueva clave pública (`pack`).
3. Añade el destinatario nuevo al fichero de identidad (`recipient add`), despliega los paquetes nuevos, después elimina el expuesto (`recipient remove --recipient <its public or private descriptor>`; el último destinatario no se puede eliminar) y **reinicia PHP**. **No hace falta recompilar** el módulo genérico.
4. Considera ya expuesto lo que el atacante haya podido capturar: rotar no borra sus copias.

Si el firmante **principal** se ve comprometido (el owner debe tener clave de recuperación: lo normal, salvo que se creara con `--no-recovery`):

```bash
# 1. La clave de recuperación pasa a ser la principal; se genera una clave de recuperación nueva.
python encoder/envelock.py owner promote-recovery --owner private/owner.enc.json --out private/owner-2.enc.json
# 2. Firma las versiones nuevas con owner-2: ya funcionan en todos los servidores (la antigua clave
#    de recuperación era de confianza), así que los paquetes se pueden distribuir antes de actualizar ningún servidor.
# 3. En el fichero de identidad de cada servidor: promueve la clave de recuperación. `developer set` ve
#    que la nueva clave principal es la de recuperación de un desarrollador de confianza y sustituye sus
#    claves en el mismo registro: la clave robada deja de ser de confianza y se conservan los mínimos de cada proyecto.
python encoder/envelock.py export-developer --owner private/owner-2.enc.json --out release/developer-2.json
python encoder/envelock.py developer set --identity /private/folder/identity.bin --developer release/developer-2.json
```

Después del paso 3 **y de reiniciar PHP**, se rechazan los paquetes firmados con la clave robada. El fichero del owner antiguo todavía contiene la clave principal robada y la nueva principal (como su clave de recuperación): en cuanto `owner-2` funcione, destrúyelo o guárdalo sin conexión con el mismo cuidado que `owner-2`. Una clave de firma pertenece a un solo desarrollador: el fichero de identidad nunca confía en una clave para dos desarrolladores (el loader rechaza un fichero así, escrito por una versión anterior de Envelock), de modo que `recipient add` con `owner-2` en un servidor aún sin actualizar te pide ejecutar antes `developer set`. `developer remove` (por el `developer_id` que lista `inspect`) quita un desarrollador en el que ya no confías en absoluto; se niega a quitar el último.

Para **sustituir solo la clave de recuperación** (perdida, o de la que se sospecha que está expuesta), conservando la principal:

```bash
python encoder/envelock.py owner new-recovery --owner private/owner.enc.json   # in place; same password (an unencrypted file gets encrypted unless --no-encrypt)
python encoder/envelock.py export-developer --owner private/owner.enc.json --out release/developer.json
python encoder/envelock.py developer set --identity /private/folder/identity.bin --developer release/developer.json
```

`developer set` añade el desarrollador, o sustituye su clave de recuperación; quitar una clave de recuperación de confianza que el descriptor no tiene requiere `--remove-recovery`. Todos los comandos del fichero de identidad imprimen los desarrolladores de confianza antes y después (con sus claves públicas de recuperación, que también muestra `inspect`) y te recuerdan **reiniciar PHP**: el cambio solo surte efecto entonces. `recipient add` rechaza un owner cuya clave de recuperación difiere de la de confianza, o que no tiene ninguna mientras el fichero de identidad confía en una (usa `developer set`). El descriptor del desarrollador es público (sin claves privadas) y se puede enviar a quien gestione los servidores. Todo esto funciona sin recompilar el loader. No hay revocación en línea, ni un reloj de confianza para hacer cumplir una caducidad sin conexión frente a un administrador hostil.

### Integridad del despliegue: manifiesto firmado y `verify`

`pack --manifest` escribe un `envelock-manifest` en la raíz del paquete: una lista de todos los ficheros con su SHA-256, firmada con la clave del owner. Más tarde, en el servidor desplegado, comprueba el árbol contra él:

```bash
envelock verify --package /var/www/myapp-encrypted --developer developer.json \
    --project <project UUID> --min-serial <serial of the release you deployed>
```

`verify` informa `ok: true` solo cuando la firma es válida y todos los ficheros están presentes y sin cambios, sin nada añadido; si no, lista los ficheros `missing`, `added` y `changed` y termina con un código distinto de cero. Detecta un fichero eliminado, añadido o modificado. Una carpeta de paquete entera sustituida por OTRO paquete del mismo desarrollador (una versión más antigua y vulnerable, u otro proyecto) es coherente con su propio manifiesto, así que solo se detecta con `--project` y `--min-serial`, que hacen que `verify` falle salvo que el paquete sea de ese proyecto y de al menos esa versión. En un servidor usa el descriptor **público** del desarrollador (`export-developer`): `--owner` también funciona, pero descifra la clave privada del owner para leer su mitad pública, así que su sitio es la máquina de empaquetado, no un servidor. Puedes ejecutarlo desde un script de despliegue o una comprobación programada. Es una comprobación que ejecutas tú; el loader no la impone en tiempo de ejecución (un administrador que puede escribir ficheros también puede eliminar el manifiesto). El manifiesto no contiene secretos.

`verify` lee el `envelock-manifest` JSON que escribe `pack --manifest`; no lee el manifiesto **binario** independiente `envelock-manifest.bin` que `--enforce-manifest` escribe para el loader (sección 14). Los dos son independientes: para tener un `verify` sin conexión Y la imposición en tiempo de ejecución, empaqueta con `--manifest` y `--enforce-manifest` a la vez. La manipulación del contenido de un fichero protegido siempre la detecta en tiempo de ejecución su propia etiqueta de autenticación, con o sin cualquiera de los dos manifiestos.

## 16. Diagnóstico y errores

**Cada rechazo es un error fatal, a propósito.** Cuando el loader rechaza un fichero protegido (una firma
mala, una licencia, un depurador, una entrada del manifiesto que falta…) lanza un error fatal de
compilación (`E_COMPILE_ERROR`), que `try`/`catch` y `set_error_handler()` no pueden interceptar: un rechazo
que la aplicación pudiera capturar para seguir adelante sería una forma de saltárselo. Para informar de él,
léelo después: el mensaje va al registro de errores, y una función de `register_shutdown_function()` puede
verlo con `error_get_last()` (tipo `E_COMPILE_ERROR`, mensaje que empieza por `Envelock:`) y mostrar tu
propia página de error.

| Síntoma | Causa probable / comprobación |
|---|---|
| `Envelock loader required` | Extensión no cargada o fichero no interceptado. Comprueba `php --ini` y `php --ri envelock`. |
| `no identity configured; set envelock.identity ...` | `envelock.identity` no está definido en el `php.ini` de la SAPI que se usa realmente. En PHP-FPM, un `php_admin_value[envelock.identity]` por pool no cuenta: se lee una sola vez al arrancar, antes de que se aplique la configuración de los pools (sección 13). Defínelo en el `php.ini` compartido. |
| `identity file rejected: cannot be opened` | Un enlace simbólico (se rechaza salvo con `envelock.identity_follow_symlinks = 1`: [DOCKER.md](DOCKER.md) §5), una ruta errónea, o el usuario que arranca PHP no puede leerlo (para un script CLI ejecutado por un usuario sin privilegios, ese usuario necesita su propio fichero de identidad). En Windows la ruta puede contener caracteres no ASCII, desde un `php.ini` en UTF-8 o desde `php -d` (que entrega el valor en la página de códigos ANSI del sistema, así que el nombre debe poder representarse en ella); los ficheros de identidad, de licencia y de estado del reloj se abren mediante la API ancha (wide). Se rechaza una ruta UNC o de dispositivo (`\\server\share`, `\\?\…`) — usa una ruta local. |
| `identity file rejected: must be a regular file owned by the PHP user ...` | POSIX: propietario = el usuario que arranca PHP (root para PHP-FPM/Apache), modo `0600`. No el usuario del pool. |
| `identity file rejected: accessible by other accounts or groups ...` / `must be owned by ...` | Windows: establece el propietario y restringe la ACL con `icacls` (sección 11). |
| `identity file rejected: malformed (...)` | No es un fichero de identidad de Envelock, está truncado o tiene un par de claves de destinatario que no coincide. Vuelve a exportarlo con `export-identity`/`recipient add`. |
| `Asset contains private key material` | `pack` se ha negado a copiar como recurso una clave, un fichero de identidad o un descriptor privado (detectado por su contenido). Exclúyelo. |
| `invalid protected file or not addressed to this installation` | Fichero alterado/truncado, firma de un owner que no es de confianza, o paquete dirigido a un destinatario cuya clave no está en el fichero de identidad. No lo resuelvas publicando claves. |
| `invalid protected file size or header` | Contenedor fuera de límites, incompleto o de otra versión del formato. Repite la compilación/transferencia y compara los hashes. |
| `refused: the file is not at the path it was packaged with` | El fichero se renombró o se movió dentro del paquete, o se intercambió con otro. Despliega el paquete tal como lo generó `pack`. |
| `refused: files of different releases, projects or developers are mixed in one folder` | Se combinaron en una carpeta de paquete ficheros de dos ejecuciones de `pack` (o de dos desarrolladores). Despliega una versión entera. |
| `refused: this release is older than the minimum ...` | El fichero de identidad fija un número de serie mínimo mayor para este proyecto (`minimum set`). Despliega una versión más reciente. |
| `refused: include protection ...` | Paquete generado con `--include-protection` cargado desde un script de fuera de él, o desde un punto de entrada sin cifrar. |
| `refused: auto_prepend_file/auto_append_file are set ...` | Paquete generado con `--no-prepend`; elimina esas directivas (también en `.user.ini`/`.htaccess`). |
| `refuses to load while FFI or dl() is reachable ...` | Paquete generado con `--no-ffi`; pon `ffi.enable=0` y `enable_dl=0`, o elimina la extensión `ffi`. |
| `sealed package active: unprotected PHP is refused` | Un `.php` plano cargado mientras un paquete `--sealed` está activo (desde cualquier sitio), o bajo la carpeta de un paquete sellado. Protege todos los `.php` que carga la aplicación, permite las rutas planas legítimas con `envelock.sealed_cleartext`, o no uses `--sealed`. |
| `a sealed package is active; eval() is refused` | El código protegido (o algo que cargó) llamó a `eval()` mientras había un paquete `--sealed` activo. Elimina el `eval()`, o no uses `--sealed`. |
| `manifest enforcement: ... is missing` / `... malformed` / `not signed by a trusted developer` | Un paquete `--enforce-manifest` está incompleto (se eliminó un fichero listado), o `envelock-manifest.bin` ha desaparecido, se ha alterado o está firmado por una clave que no es de confianza. Vuelve a desplegar el paquete entero como una unidad. |
| `... is loaded and can dump or trace the decrypted code` | Xdebug, VLD, uopz, runkit7 o phpdbg en uso. Quítalo, lista esa extensión en `envelock.allow_debugger_modules`, o pon `envelock.allow_debuggers=1`. |
| `OPcache is enabled; ...` | Caché SHM de OPcache activada sin haberlo permitido explícitamente. Desactívala en `php.ini`, o pon `envelock.allow_opcache=1` + `opcache.blacklist_filename` sobre el árbol protegido. |
| `another extension installed a compile hook above Envelock's ...` | Una extensión cargada después de Envelock engancha el compilador de PHP: normalmente ionCube Loader o SourceGuardian (quítalos de ese PHP). Los loaders compilados antes del 2026-11-11 también daban este error con OPcache desactivado por directorio, vhost o pool, y con el módulo Phar de Debian/Ubuntu (HOST-1, HOST-6): instala el loader actual. [HOSTING.md](HOSTING.md) §3.3–3.4. |
| `OPcache is about to cache this protected file ...` | `allow_opcache=1`, pero el árbol protegido no está en `opcache.blacklist_filename` (o el patrón es incorrecto). Añade su ruta real a la lista negra, o desactiva OPcache. |
| `zend.multibyte must be off ...` | `zend.multibyte` está activado (quizá mediante `.user.ini`/`.htaccess`). Desactívalo para la aplicación protegida. |
| `disable opcache.file_cache ...` | `opcache.file_cache`/`file_cache_only`/`preload` activos; siempre se rechaza. Elimínalos en la SAPI efectiva. |
| `Unable to load dynamic library` | ABI/TS/CPU/cadena de herramientas incorrectos, dependencia ausente, o permisos/ruta. En Linux, ``version `GLIBC_2.25' not found`` significa que el sistema es anterior a glibc 2.28, demasiado antiguo para el loader precompilado (compílalo en el servidor), y `libssl.so.3: cannot open shared object file` solo afecta a un loader que hayas compilado tú (usa el OpenSSL 3 del sistema; los precompilados lo llevan enlazado): [HOSTING.md](HOSTING.md) §2.2. |
| Contraseña incorrecta/configuración alterada | Contraseña distinta o JSON cifrado modificado. Restaura una copia verificada. |
| `Asset contains readable PHP` | Un recurso con código no seleccionado como PHP. Elige la `--php-ext` adecuada o exclúyelo. |
| Ruta no portable/colisión | Nombre reservado, diferencias solo de mayúsculas/minúsculas, o Unicode. Renombra en el origen. |
| El destino ya existe | Usa un destino nuevo; no borres una instalación en producción para saltarte la comprobación. |

Sin loader, el stub ahora devuelve HTTP 500 y termina con un código de proceso distinto de cero (desde 1.1; el stub anterior a 1.1 terminaba con 0, que una ejecución de cron/CLI o una comprobación de salud web interpretaban erróneamente como éxito). El loader acepta tanto el stub antiguo como el nuevo, así que los paquetes ya desplegados siguen funcionando. Para confirmar que el loader está activo, usa `php --ri envelock` y una prueba funcional del proyecto.

No actives en producción volcados de código fuente, depuradores ni extensiones de instrumentación si tu objetivo es aumentar la dificultad de la extracción (las conocidas hacen que los ficheros protegidos fallen en cerrado salvo con `envelock.allow_debuggers=1`). FFI, `dl()` y otras capacidades deben ajustarse a las necesidades reales y al modelo de amenazas; un paquete generado con `--no-ffi` falla en cerrado mientras cualquiera de los dos sea accesible, y uno generado con `--sealed` rechaza el PHP plano bajo su árbol y `eval()` mientras está activo. Un administrador puede volver a activarlos; no es una defensa absoluta.

## 17. Tests y auditoría

```bash
python -m pytest -q tests
ENVELOCK_REQUIRE_NATIVE=1 python -m pytest -q tests
python -m ruff check .
python scripts/check_release.py
python -m bandit -r encoder
python -m pip_audit -r requirements.txt
bash scripts/audit-native.sh /absolute/path/new-audit
```

Las herramientas de revisión adicionales están fijadas en `requirements-dev.txt`. El análisis nativo requiere clang con libFuzzer/ASan/UBSan y las cabeceras de PHP. La campaña incluida es acotada; no es una demostración formal ni un fuzzing ilimitado.

Para probar un módulo ya compilado se admiten `ENVELOCK_TEST_EXTENSION`, `ENVELOCK_TEST_OWNER` y `ENVELOCK_TEST_RECIPIENT`. La batería de tests crea el fichero de identidad a partir de ese owner y ese destinatario. Configúralas en un entorno privado. Los tests generan código de ejemplo y nunca necesitan tu código fuente comercial.

`scripts/check_release.py` comprueba cada fichero de `third_party/` contra `third_party/SHA256SUMS`, así que un fichero de terceros incluido que se haya intercambiado, editado o recodificado hace fallar la comprobación de la versión en lugar de distribuirse. `third_party/README.md` registra qué es cada paquete de terceros incluido, su versión (para php-parser, la serie v5), qué lo usa, su licencia, el SHA-256 de cada archivo original (la etiqueta y el commit en el caso de CPython), cómo comprobar una carpeta contra su original y los cambios hechos para Envelock.

El parser incluido (`third_party/php-parser`, `nikic/php-parser` 5.9.0, BSD-3-Clause) solo lo usa la pasada AST experimental de nombres, en la máquina del owner y al empaquetar; no forma parte de un despliegue protegido. Necesita el tokenizer de PHP. En las compilaciones de PHP en las que tokenizer es una extensión compartida, `php -n` puede omitirla y el parser puede fallar con `Undefined constant "T_THROW"`; usa un PHP CLI con tokenizer activado.

Los fuzzers diferenciales comparan la salida de la ejecución, no solo que el análisis sintáctico tenga éxito. El fuzzer general activa la pasada experimental para los casos con namespaces e informa de cuántos se renombraron realmente; `fuzz_ast_names.py` ejercita importaciones entre varios ficheros, alias, mayúsculas/minúsculas, constantes y rechazos relacionados con la identidad, y con `--allowlist` prueba subconjuntos estrictos aleatorios. `fuzz_name_observers.py` ejercita nombres ensamblados que se pasan a observadores dinámicos conocidos, tanto en código global como con namespaces. Son tests acotados, no una prueba de que una aplicación arbitraria esté cerrada.

```bash
python3 scripts/fuzz_obfuscator.py --count 500 --seed 3
python3 scripts/fuzz_ast_names.py --count 200 --seed 73 --allowlist
python3 scripts/fuzz_name_observers.py --count 300 --seed 113
python3 scripts/bench_ast_names.py --samples 30 --iterations 400000 --allowlist
```

El benchmark de la lista de permitidos compara dos variantes que renombran ambas la misma clase; sin `--allowlist`, la referencia rechaza el empaquetado con namespaces y, por tanto, no es una comparación con el mismo trabajo. Es un microbenchmark, no una prueba del rendimiento de toda la aplicación.

Para los resultados exactos y el alcance, consulta `AUDITORIA.md` y `VERIFICACION.md`. No interpretes «una herramienta no ha encontrado nada» como «no hay errores».

## 18. Publicar el repositorio y generar artefactos

Publica desde git (`git push`, o `git archive` para un ZIP), nunca comprimiendo tu carpeta de trabajo: contiene `private/`, `release/` y otro material local que git ignora. Ejecuta antes `python scripts/check_release.py`. En un checkout de git activo se salta las carpetas de trabajo que excluye `.gitignore` (y `.git`, los entornos virtuales y las cachés); en cualquier otro árbol — un archivo desempaquetado, una versión preparada — las analiza e informa de ellas, para que una carpeta `private/` o de caché olvidada no se distribuya sin que nadie lo note. Antes del primer commit:

```bash
git init
git status --short --ignored
# Revisa el contenido y los secretos antes de añadir ficheros.
git add envelock envelock.cmd README.md README.es.md LICENSE NOTICE AUTHORS CHANGELOG.md CONTRIBUTING.md SECURITY.md TEST-STATUS.md ROADMAP-PROTECCION.md ARCHIVE-NOTES.md .gitignore .gitattributes .github docs encoder extension gui scripts tests third_party prebuilt requirements.txt requirements-dev.txt requirements.lock requirements-dev.lock pyproject.toml composer.json CMakeLists.txt Dockerfile docker examples
python scripts/check_release.py   # also checks third_party/ and prebuilt/ against their SHA256SUMS
git diff --cached --stat
# Revisa también el contenido del diff, no solo sus nombres.
git commit -m "Initial Envelock release"
```

Después añade la URL de TU repositorio como remoto y publica según tu política.

Hay tres workflows, todos con referencias de actions fijadas. `checks.yml` compila con **claves de demostración públicas** y genera artefactos `DEMO_ONLY` por sistema operativo/PHP/TS. `release.yml` compila los loaders genéricos de la versión con cada etiqueta de versión, prueba cada uno con una identidad desechable y lo atesta; no publica nada: el mantenedor revisa el artefacto y lo adjunta a la GitHub Release. `docker.yml` compila las imágenes de contenedor cuando se publica una Release y las sube a GHCR. Lánzalos desde Actions o mediante un push; descarga cada artefacto y examina los logs/tests antes de anunciar soporte. No te fíes de una marca verde si hay combinaciones omitidas o tests saltados.

No inyectes claves de producción en trabajos de pull requests públicos ni en código sin revisar. Para producción, usa runners privados o un entorno de compilación controlado y restringe el acceso a sus artefactos. No subas PDB/cabeceras privadas/logs de forma indiscriminada. Ningún workflow sube secretos, y los loaders y las imágenes que compilan no llevan claves.

Revisa con regularidad las dependencias, las actions y las licencias. Edita el contacto de copyright/seguridad con tus datos reales antes de publicar. Un proyecto de protección requiere un mantenimiento continuo.

## 19. Lista de comprobación para producción

- [ ] Soporte demostrado para cada sistema operativo, versión menor de PHP, CPU, TS/NTS y SAPI anunciados.
- [ ] Aplicación original compatible con el PHP mínimo.
- [ ] Tests sobre la aplicación real, errores, concurrencia, estrés y recuperación.
- [ ] Auditoría independiente del C/Zend, la criptografía, el empaquetado y la distribución.
- [ ] Identidades nuevas, nunca las `DEMO_ONLY`.
- [ ] Claves/contraseña fuera del repositorio, de la raíz web y del paquete del cliente.
- [ ] Dependencias de ejecución verificadas y redistribución legal.
- [ ] OPcache desactivado para el árbol protegido, o permitido explícitamente + lista negra verificada con `opcache_get_status()`; preload/file_cache desactivados.
- [ ] Número de serie mínimo fijado para cada proyecto desplegado (`minimum set`); PHP reiniciado después del último cambio del fichero de identidad.
- [ ] `--include-protection` y `--no-prepend` usados donde los puntos de entrada están protegidos; `--no-ffi` donde la aplicación no necesita ni FFI ni `dl()`; `--sealed` donde todos los `.php` del árbol están protegidos y la aplicación no usa `eval()`; `--enforce-manifest` para detectar en tiempo de ejecución un fichero que falte; ninguna extensión de depuración cargada.
- [ ] Solo tu propio código cifrado (framework/`vendor` en manos de OPcache); `memory_limit` y `pm.max_children` dimensionados con la memoria medida por petición.
- [ ] Permisos/ACL y separación de clientes verificados.
- [ ] Ningún PDB, copia de seguridad, repositorio ni recurso con lógica privada expuesto.
- [ ] Hashes y procedencia de los binarios verificados; firma de código donde proceda.
- [ ] Política definida para actualizaciones, rotación de claves e incidentes.
- [ ] Clientes informados de que no existe protección absoluta frente a quien controla el servidor.

## 20. Preguntas frecuentes

**¿Puede funcionar completamente sin conexión?** Sí. Instalar las herramientas puede requerir descargas, pero el loader no contacta con servicios externos.

**¿Un fichero cifrado funciona en los tres sistemas?** Su formato sí. Necesita el loader de la misma instalación compilado para ese sistema y una aplicación compatible con ese PHP.

**¿Puedo cambiar la clave sin recompilar?** Sí. El loader es genérico: cambiar el destinatario o el firmante de confianza solo requiere actualizar el fichero de identidad del servidor (`recipient add/remove`, `developer set/remove`) y reiniciar PHP; no hace falta recompilar. También puedes renovar la clave de contenido con cada `pack`.

**¿Funciona con OPcache?** Por defecto, los ficheros protegidos se rechazan cuando la caché SHM de OPcache está activada (falla en cerrado), porque OPcache cachearía los opcodes descifrados. Puedes permitirlo explícitamente con `envelock.allow_opcache=1` **y** excluir el árbol protegido mediante `opcache.blacklist_filename`: entonces los ficheros protegidos se ejecutan con OPcache activado y no se cachean (verifícalo con `opcache_get_status()`), mientras que el resto de la aplicación se beneficia de OPcache. `opcache.file_cache` y la precarga se rechazan siempre (persisten opcodes descifrados). Si pones `allow_opcache=1` pero la lista negra falta o es incorrecta, el loader falla en cerrado en la primera petición (detecta que OPcache está a punto de cachear el fichero) en lugar de cachear opcodes descifrados sin avisar; la lista negra sigue siendo lo que permite que el árbol protegido se ejecute con OPcache activado. Los ficheros protegidos que están en la lista negra se vuelven a descifrar en cada petición; por worker solo se cachean los resultados de verificación y las claves de contenido — una caché por worker de código descifrado (objetivo O9) se descartó por motivos de seguridad.

**¿Cuánto cuesta el cifrado?** Medido: unos 220–240 µs adicionales por fichero en comparación con PHP sin cifrado la primera vez que un worker lo carga (ficheros de ~2 KB, PHP 8.2–8.5; `scripts/bench.py` lo reproduce; detalle y condiciones en [VERIFICACION.md](VERIFICACION.md#rendimiento-medido)). Las peticiones siguientes del mismo worker pagan mucho menos, porque la comprobación de la firma y el acuerdo de claves se cachean por worker (~10 µs/fichero en caliente en la medición de [RENDIMIENTO.md](RENDIMIENTO.md)). Mide con tu aplicación real; menos ficheros y más grandes reducen el coste.

**¿Usa más memoria?** El propio Envelock, casi nada (la misma memoria de PHP que el código plano sin OPcache, sin fugas). Pero OPcache no cachea los ficheros protegidos, así que su código compilado se reconstruye en la memoria de cada petición: en un proyecto grande eso puede suponer decenas de MB más por petición que con OPcache. Cifra solo tu propio código — `recommend` lo hace, y `pack` avisa si el `vendor/` de Composer entra cifrado — y dimensiona `memory_limit` y PHP-FPM en consecuencia: en una aplicación Laravel 13 son aproximadamente 1 MB por petición con solo el código de la aplicación protegido, frente a 22 MB con `vendor/` también cifrado (sección 14, y [VERIFICACION.md](VERIFICACION.md#memoria-medida)).

**¿Un cliente compromete a todos?** Cada destinatario tiene su propia clave. Comprometer el fichero de identidad de un servidor expone los proyectos cuyas claves contiene, no los de otros. Pero recuperar el código fuente común distribuido a un cliente revela esa misma lógica común; la independencia de las claves no cambia ese hecho.

**¿Publicar el encoder/loader revela automáticamente el código fuente de mi aplicación?** No. El loader es público y genérico: no contiene claves. Por sí solo no descifra nada; hace falta la clave privada del destinatario, que tú guardas fuera. No se promete ninguna resistencia avanzada a la ingeniería inversa del código fuente ya descifrado en memoria.

**¿Puedo garantizar que nadie vea el código fuente?** No frente al administrador que controla su ejecución. Si ese requisito es absoluto, esta arquitectura de descifrado de PHP sin conexión no lo satisface.
