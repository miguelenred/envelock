# Asistente de Envelock: guía gráfica y equivalentes en línea de comandos

[English](../ASSISTANT.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

El asistente es una ventana (en español o en inglés) que ejecuta todo el flujo de Envelock sin la
consola. Llama al mismo código del encoder que la línea de comandos, así que **todo lo que hace también se
puede hacer con comandos**; esta guía da, para cada botón, el comando equivalente exacto.

Todos los nombres de ficheros y carpetas de abajo son solo ejemplos (los sugiere el asistente); usa los tuyos.

## 1. Arrancar el asistente

| Cómo | Comando |
|---|---|
| Ejecutable independiente | Incluido en la distribución completa bajo `prebuilt/assistant/` (Linux x86-64, Windows x64); la app de macOS (Apple silicon) es un asset de la Release de GitHub, `envelock-assistant-<version>-macos-arm64.zip`, atestado como los loaders; la distribución solo de código fuente no lo trae, compílalo primero. Ejecuta `envelock-assistant` (Linux) o `envelock-assistant.exe` (Windows), o abre `Envelock Assistant.app` (macOS 13+) |
| Desde el código fuente | `python gui/envelock_gui.py` (tras instalar el encoder, consulta [MANUAL](MANUAL.md) §4; en Linux también `python3-tk`) |
| Compilar el ejecutable | `bash scripts/build-gui.sh` (uno por sistema operativo; en macOS compila `dist/Envelock Assistant.app`; Windows se puede compilar bajo Wine, consulta [BUILDING](BUILDING.md) §5) |

**macOS:** la app no está firmada con una identidad de desarrollador ni notarizada, así que la primera
vez ábrela con clic derecho → *Abrir* (o quita la marca de cuarentena con
`xattr -dr com.apple.quarantine "Envelock Assistant.app"`). La compila y la arranca una vez con
`--selftest` la CI (en los runners macOS 15 de GitHub); los autores no la han ejecutado en un Mac real.

El selector de idioma (*Language* / *Idioma*) está en la parte superior de la ventana. El ejecutable también acepta `--selftest`
(construye la ventana y sale) y `--e2e <folder>` (crea claves de prueba y cifra un proyecto pequeño
en esa carpeta, sin ventana); en macOS, pásalos a
`"Envelock Assistant.app/Contents/MacOS/envelock-assistant"` desde un terminal.

Los equivalentes en línea de comandos de abajo usan `python encoder/envelock.py …` desde la raíz del
repositorio, tras instalar los requisitos. Los lanzadores opcionales usan el Python portable de
`prebuilt/python/`, incluido en la distribución completa (no en la de solo código fuente).

### Contraseñas

Las claves privadas (owner, recipient) se guardan **cifradas con una contraseña de al menos 16 caracteres**
salvo que desmarques *Cifrar el fichero con contraseña* (línea de comandos: `--no-encrypt`, no
recomendado). El asistente pide cada contraseña en un diálogo. La línea de comandos la pide en el
terminal, o la lee del fichero indicado en `ENVELOCK_PASSWORD_FILE` (permisos `0600` en Linux/macOS;
entonces se usa la misma contraseña para todas las claves, así que cuando tus claves tengan contraseñas
distintas, ejecuta los comandos de forma interactiva).

### Qué fichero va dónde

Cuando eliges un fichero con *Examinar*, el asistente comprueba qué es y te avisa si es el equivocado (por
ejemplo un owner donde se espera la clave pública de un servidor). Cada etiqueta muestra la extensión
esperada.

| Fichero (nombre de ejemplo) | Qué es | Dónde va |
|---|---|---|
| `owner.enc.json` | Tu clave de firma (owner), privada | Solo en tu máquina, con una copia de seguridad |
| `servidor1.enc.json` | La clave de un servidor (recipient), privada | Tu máquina; solo se usa para crear el fichero de identidad de ese servidor |
| `servidor1.pub.json` | La clave pública de ese servidor | Se usa al cifrar; se puede compartir |
| `developer.json` | Tu descriptor público de desarrollador | Se usa para confiar en tu firmante en los ficheros de identidad |
| `identity-servidor1.bin` | El fichero de identidad del servidor, **secreto** | Solo en ese servidor (consulta [MANUAL](MANUAL.md) §10–12) |

### Pestañas Proyectos y Almacén

Las dos primeras pestañas guardan tus claves y proyectos en el almacén por usuario
([MANUAL](MANUAL.md) §7.1), así que un proyecto se elige en lugar de volver a escribirlo: su UUID, sus
carpetas, la clave de firma, las claves de los servidores y todas sus opciones se guardan con él. Si el
almacén tiene contraseña maestra, el asistente la pide al iniciarse (*Usar el código de recuperación* si se
olvidó); *Ahora no* abre el resto del asistente sin el almacén.

| Botón | Comando |
|---|---|
| Proyectos → *Nuevo proyecto* | `envelock.py project new NAME` |
| Proyectos → *Importar desde un paquete…* | `envelock.py project import <package folder>` (conserva su UUID y las opciones registradas) |
| Proyectos → *Guardar* | `envelock.py project set NAME --source … --output … --owner-key … --recipient-key … <options>` |
| Proyectos → *Opciones recomendadas* | `envelock.py recommend --source <folder>` (se aplican a las casillas; el modo bytecode, solo si el proyecto ya indica su php, el loader con emisor y la ruta de despliegue; revisa y Guarda) |
| Proyectos → *Cifrar ahora* | `envelock.py project pack NAME` |
| Almacén → *Nueva clave de firma* / *Nueva clave de servidor* | `envelock.py store add-owner --label L` / `store add-recipient --label L` |
| Almacén → *Importar fichero de clave…* | `envelock.py store import-key FILE...` (owner, recipient, `.pub.json`, desarrollador; cifrados o no) |
| Almacén → *Exportar clave pública…* / *Exportar clave (cifrada)…* | `envelock.py store export-key LABEL --out FILE [--public]` |
| Almacén → *Activar / Cambiar / Quitar contraseña maestra* | `envelock.py store set-master-password` / `change-master-password` / `remove-master-password` |
| Almacén → *Nuevo código de recuperación* / *La olvidé: usar el código de recuperación* | `envelock.py store new-recovery-code` / `store recover` |
| Almacén → *Crear copia de seguridad…* / *Restaurar copia de seguridad…* | `envelock.py store backup --out FILE` / `store restore --in FILE` |

Al activar una contraseña maestra se muestra una sola vez el **código de recuperación** y se te pide que
lo vuelvas a escribir: guárdalo lejos del ordenador. Sin la contraseña y sin el código nadie puede abrir el
almacén. Una restauración conserva una copia del almacén sustituido a su lado como
`store.sqlite.before-restore-<fecha>-<aleatorio>`. Cambiar o quitar la contraseña maestra, y exportar una
clave privada, vuelven a pedir la contraseña maestra actual.

**Paso a paso con proyectos.** El mismo flujo que las pestañas *Claves* y *Cifrar un proyecto*, pero
guardado, para que cada versión siguiente sea un clic:

1. **Almacén → Nueva clave de firma** (etiqueta `me`) y **Nueva clave de servidor** (etiqueta
   `servidor1`), o **Importar fichero de clave…** para los `owner.enc.json` y `servidor1.enc.json` que ya
   tengas (puedes elegir varios; el asistente indica cuáles entraron y cuáles no, y pide otra etiqueta
   cuando una ya existe). Sin contraseña maestra, cada clave privada conserva su propia contraseña. Una
   clave creada aquí solo existe en el almacén: el asistente te recuerda que hagas una copia de
   seguridad (paso 6).
2. **Proyectos → Nuevo proyecto** y dale un nombre. Elige su *Carpeta del proyecto* y su *Carpeta de
   salida*, su *Clave de firma* y una o varias *Claves de servidor*.
3. **Opciones recomendadas**: las casillas y las exclusiones toman lo que `recommend` considera seguro
   para esa carpeta (las opciones que el editor no tiene como casilla, como la ofuscación de nombres o el
   aplanado, se muestran bajo las casillas, con *Quitar estas*). Revísalas y pulsa **Guardar**. El modo
   bytecode solo se activa aquí cuando `recommend` lo sugiere Y el proyecto ya indica las tres cosas que
   solo puedes preparar tú: un php de la compilación exacta del servidor, un loader de empaquetado con el
   emisor y la ruta de despliegue (línea de comandos, `project set`); el mensaje tras aplicar dice qué
   caso fue.
4. **Cifrar ahora**: el asistente comprueba PHP cuando una opción lo necesita (y en Windows ofrece
   descargarlo), pide la contraseña de la clave de firma si tiene, cifra y anota la versión en el proyecto
   (*Última versión*, bajo el editor). La carpeta de salida tiene que ser nueva o estar vacía: para la
   versión siguiente elige otra (por ejemplo `…-1.1`) y vuelve a pulsar *Cifrar ahora*.
5. **Identidad del servidor**: en la pestaña *Almacén*, **Exportar clave (cifrada)…** la clave del
   servidor y tu clave de firma; después crea con las dos el fichero de identidad en la pestaña
   *Identidad del servidor*, como en el apartado 5. (**Exportar clave pública…** de la clave de firma da
   `me.developer.json`, para *Añadir/actualizar desarrollador de confianza* y la pestaña *Verificar*.)
6. **Protege y haz copias**: **Activar contraseña maestra** (el código de recuperación se muestra una vez,
   después de comprobar las contraseñas de las claves) y **Crear copia de seguridad…** en otro disco u
   otro equipo. **Restaurar copia de seguridad…** recupera una copia.

Mientras se ejecuta una operación, la lista de proyectos, el selector de idioma y los demás botones
esperan; si cierras la ventana entretanto, se oculta y la operación termina antes de que el asistente se
cierre.

## 2. Pestaña Claves

Crea tus claves una vez. El owner firma; cada servidor tiene su clave recipient.

| Recuadro | Qué rellenar | Equivalente en comandos |
|---|---|---|
| **Crear clave de firma (owner)** | *Guardar en* `owner.enc.json`; *Crear también clave de recuperación* (recomendado, marcado) | `python encoder/envelock.py init-owner --out owner.enc.json --with-recovery` |
| **Crear clave de servidor (recipient)** | *Guardar en* `servidor1.enc.json`; *Etiqueta* `servidor1` (el nombre del fichero sigue a la etiqueta) | `python encoder/envelock.py init-recipient --out servidor1.enc.json --label servidor1` |
| **Exportar clave pública (de un recipient)** | *Fichero recipient* `servidor1.enc.json`; *Guardar en* `servidor1.pub.json` | `python encoder/envelock.py export-public --recipient servidor1.enc.json --out servidor1.pub.json` |
| **Exportar descriptor de desarrollador (del owner)** | *Clave de firma* `owner.enc.json`; *Guardar en* `developer.json` | `python encoder/envelock.py export-developer --owner owner.enc.json --out developer.json` |

Repite *Crear clave de servidor* y *Exportar clave pública* para cada servidor (`servidor2`, …).

## 3. Pestaña Cifrar un proyecto

| Campo | Qué rellenar | Opción de comando |
|---|---|---|
| Clave de firma (owner) | `owner.enc.json` | `--owner owner.enc.json` |
| Claves públicas de los servidores | Con *Añadir*, el `.pub.json` de cada servidor de destino (no el `.enc.json` privado) | un `--recipient servidor1.pub.json` por servidor |
| ID del proyecto | *Nuevo* la primera vez; **reutiliza el mismo ID en las versiones posteriores** del proyecto | `--project <UUID>` (obtén uno con `python encoder/envelock.py new-project`) |
| Carpeta del proyecto | la carpeta de tu código fuente PHP | `--source ./miapp` |
| Carpeta de salida (nueva) | se sugiere como `"<project> cifrado"`; no debe existir, o debe estar vacía | `--output "./miapp cifrado"` |
| Quitar comentarios | opcional; menos memoria, rompe el código que lee docblocks (anotaciones) | `--strip-comments` |
| Ofuscar variables locales | opcional | `--obfuscate` |
| Compactar (quita formato; sin números de línea) | opcional; reduce los espacios en blanco y los comentarios a espacios simples, así que no se conservan los números de línea de los errores | `--compact` |
| Codificar cadenas (oculta SQL, mensajes, rutas) | opcional; reescribe los literales de cadena como `\xNN` (mismo valor); agranda los ficheros con muchas cadenas | `--encode-strings` |
| Renombrar métodos privados (prueba el paquete) | opcional; renombra los métodos privados a los que solo se llega mediante `$this->`/`self::`/`static::`; se salta todo lo dinámico o usado como cadena | `--obfuscate-methods` |
| Renombrar propiedades privadas (ALTO RIESGO) | opcional; renombra las propiedades privadas de instancia usadas solo como `$this->name`; **rompe los datos serializados antes de la ofuscación** (sesiones/cachés); se salta las clases que serializan o usan Reflection | `--obfuscate-properties` |
| Ofuscar el flujo | opcional; inserta por función/método una rama muerta con un predicado opaco siempre falso (modesto; comportamiento y números de línea sin cambios; se saltan las funciones que usan `goto`) | `--obfuscate-flow` |
| Guardar cadenas en bóveda | opcional; mueve los literales de cadena en posiciones de tiempo de ejecución a una bóveda por fichero que resuelve el loader, para que no se guarden como constantes en el código compilado; los literales en expresiones constantes se quedan en línea | `--vault-strings` |
| Protección de includes | opcional; los ficheros protegidos solo se ejecutan como punto de entrada o desde código protegido del mismo proyecto | `--include-protection` |
| Rechazar auto_prepend/append | opcional | `--no-prepend` |
| Rechazar FFI/dl() | opcional; se niega a ejecutar mientras FFI o `dl()` estén al alcance (pueden leer el código descifrado de la memoria); solo para apps que no necesitan ninguno de los dos | `--no-ffi` |
| Árbol sellado | opcional; mientras el paquete está activo, rechaza `eval()` y cualquier PHP en claro (esté donde esté; bajo la carpeta del paquete, incluso antes); solo cuando todos los `.php` del árbol están protegidos y la app no usa `eval()` | `--sealed` |
| Manifiesto firmado en runtime | **activado por defecto** (casilla marcada); escribe un manifiesto binario firmado que el loader comprueba al cargar, negándose a ejecutar si falta algún fichero listado (detección de borrados) y habilitando la ruta rápida del manifiesto, ~5× (en servidores que confían en un único desarrollador). Desmárcala para desactivarlo | por defecto; `--no-manifest` para desactivarlo (forma explícita: `--enforce-manifest`) |
| Manifiesto firmado para 'Verificar' | opcional; escribe el manifiesto JSON firmado (`envelock-manifest`) que leen la **pestaña Verificar** (§9) y el `verify` de la línea de comandos para comprobar fichero a fichero un paquete desplegado. Desactivado por defecto; es independiente del manifiesto de runtime de arriba | `--manifest` |
| Excluir | patrones separados por comas, p. ej. `vendor/*, tests/*` | un `--exclude 'vendor/*'` por patrón |
| Copiar tal cual | patrones separados por comas, p. ej. `*.css, *.png` | un `--asset '*.css'` por patrón |
| PHP 8 | solo es necesario para las opciones que transforman el código (consulta §10) | `--php C:\php\php.exe` |

Pulsa **Ejecutar**. El número de versión (serial) es la hora actual, como en la línea de comandos sin
`--serial`. Equivalente completo en comandos:

```bash
python encoder/envelock.py new-project            # once per project; keep the UUID
python encoder/envelock.py pack --owner owner.enc.json --recipient servidor1.pub.json --recipient servidor2.pub.json \
  --project <UUID> --source ./miapp --output "./miapp cifrado" \
  --exclude 'vendor/*' --exclude 'tests/*' --asset '*.css' --asset '*.png' \
  --strip-comments --obfuscate --compact --encode-strings --obfuscate-methods --php php --no-prepend
```

La línea de comandos también tiene `--php-ext .module` (extensiones de PHP adicionales), `--serial <n>`, y
las transformaciones avanzadas que el asistente omite a propósito (`--obfuscate-names`, `--virtualize`,
`--bytecode`); `recommend` nunca sugiere las dos primeras, y pone `--bytecode` en *Activar, pero
comprobar antes*. Despliega la carpeta de salida; deja `vendor/` fuera del cifrado y
despliégalo aparte ([MANUAL](MANUAL.md) §14). Con `vendor/` fuera, mantén **Protección de includes**
desactivada: un manejador de errores o de apagado registrado desde `vendor/` se rechazaría al cargar una de
tus clases protegidas ([MANUAL](MANUAL.md) §14, `--include-protection`). Si el `vendor/` de Composer sí
entra cifrado en el paquete, el resultado lo dice con su número de ficheros y su tamaño: OPcache no puede
guardar en caché los ficheros protegidos, así que cada petición recompilaría el código de biblioteca que usa,
en cada worker de PHP (en una app de Laravel 13, 22 MB por petición en vez de alrededor de 1 MB;
[VERIFICACION](VERIFICACION.md#memoria-medida)). Tras cada empaquetado el resultado también indica el techo
de memoria de lo cifrado — la memoria extra que necesitaría sin OPcache una petición que lo cargara todo — a
título informativo: una petición real carga solo los ficheros que usa, así que mide una antes de
dimensionar el servidor.

¿No sabes qué opciones activar? Usa primero la **pestaña Recomendar** (sección siguiente).

## 4. Pestaña Recomendar

Elige la carpeta del código fuente del proyecto y pulsa **Analizar y recomendar**. El asistente analiza el
árbol y muestra la **máxima protección segura para él**, con cada opción de protección de `pack` en uno de
tres grupos:

- **Activar** — seguras para este proyecto hasta donde alcanza a ver el análisis.
- **Activar, pero comprobar antes** — recomendadas, pero que funcionen depende de algo que el análisis no
  puede ver: el `php.ini` del servidor (`--no-ffi`, `--no-prepend`), su compilación de PHP y tu
  configuración en el momento de empaquetar (`--bytecode`), si toda la aplicación está en el paquete
  (`--include-protection`), código que despacha por nombres construidos en tiempo de ejecución
  (`--obfuscate-methods`), el aplanamiento del flujo de control cuyo único coste es algo de velocidad
  (`--obfuscate-flatten`), bibliotecas que leen docblocks (`--strip-comments`, `--compact`), o PHP que la
  app escribe en tiempo de ejecución (`--sealed`). Cada una dice por qué hay duda y cómo comprobarlo (a
  menudo: `scripts/envelock-preflight.php` en el servidor); descarta las que no puedas confirmar.
- **No activar** — con el motivo de cada una, incluidas las opciones que nunca recomienda por su cuenta
  (`--obfuscate-properties`, `--vault-strings`, `--obfuscate-names`, `--virtualize`), y cuando una opción
  *podría* funcionar lo dice y explica cómo probarla.

También lista los ficheros que hay que dejar en claro (`--exclude`) porque leen su propio código fuente, e
imprime un comando `pack` listo para rellenar. Es de solo lectura y no cambia nada. Nunca recomienda una
opción que se sepa que rompe un proyecto (por ejemplo `--obfuscate-properties`, que rompe el autoloader de
Composer, o `--sealed` cuando el código usa `eval()`). Para una aplicación con framework deja `vendor/`
(Composer) y las cachés de tiempo de ejecución fuera del cifrado, mantiene en claro las plantillas Blade,
desactiva `--include-protection` cuando un punto de entrada de consola (`artisan`, `bin/console`) se
quedaría sin cifrar o cuando deja `vendor/` fuera (un manejador de errores registrado desde ahí no podría
cargar tus clases protegidas; auditoría externa 2026-11-12, H-03), y lista lo que el `php.ini` del servidor debe permitir para `--no-ffi`, `--no-prepend` y `--bytecode`.
Sus notas también dicen cuánto PHP cifraría y aproximadamente cuánta memoria más necesitaría sin OPcache una
petición que lo cargara todo, para que puedas dimensionar `memory_limit` y el número de workers de PHP. Su
comando sugerido se ejecutó tal como se imprime en apps reales de Laravel y Symfony (Windows 11, PHP 8.4):
todas las rutas web y la consola coincidieron con la app sin proteger. Equivalente en comandos:
`python encoder/envelock.py recommend --source <folder>` (añade `--json` para una salida legible por máquina).
Prueba siempre la app empaquetada como una versión real antes de desplegarla.

## 5. Pestaña Identidad del servidor

Crea y mantiene el `.bin` secreto que va en cada servidor. El campo *Fichero de identidad* de la parte
superior (`identity-servidor1.bin`) se aplica a todos los recuadros. Tras cualquier cambio, copia el `.bin`
al servidor y reinicia PHP allí.

| Recuadro | Qué rellenar | Equivalente en comandos |
|---|---|---|
| **Crear la identidad del servidor** | *Fichero recipient* `servidor1.enc.json` (privado) y *Clave de firma* `owner.enc.json`; pide las dos contraseñas; crea el fichero o lo amplía | `python encoder/envelock.py recipient add --identity identity-servidor1.bin --recipient servidor1.enc.json --owner owner.enc.json` |
| **Añadir/actualizar desarrollador de confianza** | *Descriptor de desarrollador* `developer.json` (también actualiza su clave de recuperación tras una rotación) | `python encoder/envelock.py developer set --identity identity-servidor1.bin --developer developer.json` |
| **Quitar recipient** | *Clave pública del servidor* `servidor1.pub.json` (el último destinatario no se puede quitar) | `python encoder/envelock.py recipient remove --identity identity-servidor1.bin --recipient servidor1.pub.json` |
| **Quitar desarrollador (por id)** | el `developer_id` que muestra *Inspeccionar* sobre el `.bin` (el último desarrollador no se puede quitar) | `python encoder/envelock.py developer remove --identity identity-servidor1.bin --developer-id <id>` |
| **Rechazar releases anteriores a un paquete** | *Carpeta cifrada*: una carpeta de salida cifrada; el proyecto y el serial se leen de su cabecera firmada (verificada contra los desarrolladores de confianza de la identidad), y las versiones anteriores de ese proyecto dejan de ejecutarse en este servidor. *Permitir bajar un mínimo ya fijado*: solo cuando quieras bajar el listón | `python encoder/envelock.py minimum set --identity identity-servidor1.bin --package "./miapp cifrado"` (o `--project <UUID> --serial <n>`; añade `--allow-downgrade` para bajarlo) |

La línea de comandos también tiene `developer set --remove-recovery`, que el asistente no muestra.

## 6. Pestaña Rotación de claves

| Recuadro | Cuándo | Equivalente en comandos |
|---|---|---|
| **Reemplazar la clave de recuperación (en el sitio)** | la clave de recuperación se perdió o quedó expuesta; actualiza `owner.enc.json` | `python encoder/envelock.py owner new-recovery --owner owner.enc.json` |
| **Primaria robada: promover la recuperación** | la clave primaria fue robada; *Nuevo fichero owner* `owner-nuevo.enc.json` | `python encoder/envelock.py owner promote-recovery --owner owner.enc.json --out owner-nuevo.enc.json` |

Tras una rotación, exporta el nuevo descriptor de desarrollador (pestaña Claves) y actualiza todos los
ficheros de identidad (*Añadir/actualizar desarrollador de confianza*). El procedimiento completo está en
[MANUAL](MANUAL.md) §15.

## 7. Pestaña Licencia

Emite e inspecciona **licencias de despliegue** firmadas, y lee las huellas de este host. Una licencia **no
es secreta** — su integridad es la firma —, así que se escribe legible por todos; apunta `envelock.licence`
a ella en el `php.ini` del servidor y emite una por host.

| Recuadro | Qué rellenar | Equivalente en comandos |
|---|---|---|
| **Emitir una licencia** | *Clave de firma (owner)* `owner.enc.json`; *Guardar licencia en* `licence.bin`; opcionalmente una caducidad (*Caduca en N días* **o** *…o caduca AAAA-MM-DD*) y/o un vínculo (*Máquina*, *Dominio*, *IP* — cada uno admite `this` para ESTE host, o el valor hex/nombre que haya dado el servidor; *Dominio* e *IP* admiten varios valores separados por comas, e *IP* también direcciones) y un *UUID del proyecto* opcional (la licencia vincula entonces solo ese proyecto). Marca *Sobrescribir* para reemplazar un fichero existente | `python encoder/envelock.py licence issue --owner owner.enc.json --out licence.bin` y después `--days 365` **o** `--expires 2027-01-01`, y/o `--machine this`, `--domain app.example.com`, `--ip this`, `--ip 203.0.113.5`, `--project <UUID>` (`--force` para sobrescribir) |
| **Huellas de este equipo** | *Mostrar id de máquina* / *Mostrar id de dominio / IP* — ejecútalo **en el servidor** para obtener los valores con los que vincularle una licencia | `python encoder/envelock.py licence machine-id` · `python encoder/envelock.py licence host-id` |
| **Inspeccionar una licencia** | *Fichero de licencia* `licence.bin` — muestra sus restricciones (caducidad, máquina/dominio/IP) sin comprobar la firma | `python encoder/envelock.py licence inspect licence.bin` |

La caducidad y el vínculo son opcionales: déjalos vacíos para una licencia que no caduca y funciona en
cualquier host. Los loaders de Windows hasta la 1.2.0 **rechazan los vínculos** (no tenían huella de
máquina/dominio/IP), y varios dominios, direcciones listadas o un proyecto dan una licencia de formato 2
que los loaders hasta la 1.2.0 rechazan ([MANUAL.md](MANUAL.md) §14.1); `this` como dominio vincula el
nombre propio de ESTA máquina — normalmente *no* el `SERVER_NAME` de un servidor web. El asistente avisa
de cada cosa cuando emites una. Una huella toda a ceros (que significaría
en silencio "cualquiera") se rechaza. El loader comprueba la firma y la caducidad en tiempo de ejecución.

## 8. Pestaña Inspeccionar

Elige un fichero cifrado, un fichero de identidad (`.bin`) o una clave/descriptor (`.json`) y pulsa
**Inspeccionar**: muestra solo metadatos no secretos (proyecto, versión, destinatarios, desarrolladores,
versiones mínimas). Equivalente en comandos: `python encoder/envelock.py inspect <file>`.

## 9. Pestaña Verificar

Comprueba un paquete desplegado contra su **manifiesto firmado**: confirma que todos los ficheros están
presentes y sin cambios y que los firmó tu clave. Cifra con **Manifiesto firmado para 'Verificar'** marcado
(§3), o con `--manifest` en la línea de comandos, para crear el manifiesto que esto lee.

| Campo | Qué rellenar | Opción de comando |
|---|---|---|
| Carpeta cifrada | la carpeta de salida cifrada que se quiere comprobar | `--package "./miapp cifrado"` |
| Descriptor de desarrollador u owner | tu `developer.json` (público) o `owner.enc.json` (pide su contraseña si está cifrado) | `--developer developer.json` (o `--owner owner.enc.json`) |

Pulsa **Verificar el paquete**: informa `ok` más los ficheros `missing`, `added` o `changed` que haya.
Equivalente en comandos:
`python encoder/envelock.py verify --package "./miapp cifrado" --developer developer.json`
(código de salida 0 si está intacto, 1 en otro caso).

## 10. Cuando falta PHP 8

*Quitar comentarios*, *Ofuscar variables locales*, *Compactar*, *Codificar cadenas*, *Renombrar métodos privados*, *Renombrar propiedades privadas*, *Ofuscar el flujo* y *Guardar cadenas en bóveda* ejecutan un PHP 8 CLI con la extensión `tokenizer`.
Al arrancar, el asistente busca uno — un PHP que descargó antes y, después, las carpetas absolutas de `PATH`
(nunca la carpeta actual) — y rellena el campo *PHP 8*. Las instalaciones de PHP en las carpetas habituales
(WampServer, XAMPP, Laragon, `C:\php`, Homebrew, `/usr/bin`) se listan para que elijas con *Examinar*, nunca
se ejecutan por su cuenta: cualquier usuario local puede crear esas carpetas.
Cuando pulsas **Ejecutar** con una de esas opciones marcada y sin un PHP utilizable:

- **Windows**: ofrece descargar el PHP 8 oficial (NTS x64) desde php.net. Lee el índice oficial de
  versiones, descarga el ZIP (unos 35 MB) solo por HTTPS (se rechaza una redirección fuera de HTTPS),
  **comprueba su SHA-256 contra ese mismo índice** — lo que prueba que el fichero está completo y sin
  alterar, no que esté firmado —, lo extrae de forma segura y lo guarda **junto al asistente**, en
  `php\<version>\`. Si esa carpeta está protegida (por ejemplo bajo `Program Files`), pide usar
  `%LOCALAPPDATA%\Envelock\php\<version>\` en su lugar. Después rellena el campo y continúa. No se descarga
  nada sin tu respuesta.
- **Windows, PHP no arranca** porque falta el *Visual C++ Redistributable* de Microsoft: ofrece descargarlo
  de Microsoft, **lo ejecuta solo si su firma digital es válida y pertenece a Microsoft**, y Windows pide
  permiso de administrador.
- **Linux/macOS**: muestra el comando de instalación para tu sistema (por ejemplo
  `sudo apt install php-cli`, `sudo dnf install php-cli`, `sudo pacman -S php` o
  `brew install php`); instálalo y vuelve a pulsar Ejecutar.

Equivalente en línea de comandos: instala PHP 8 tú mismo y pásalo con `--php`:

- Windows: descarga el ZIP *VS17 x64 Non Thread Safe* de la página oficial de descargas de PHP para Windows,
  comprueba su SHA-256, extráelo (p. ej. en `C:\php`) y usa `--php C:\php\php.exe`. Si `php.exe` no
  arranca, instala el *Visual C++ Redistributable (x64)* de Microsoft.
- Linux/macOS: instala el paquete PHP CLI con tu gestor de paquetes y usa `--php php`.

Compruébalo con `php -r "echo PHP_VERSION, function_exists('token_get_all') ? ' ok' : ' no tokenizer';"`.

## 11. Errores que puedes ver

| Mensaje | Significado |
|---|---|
| *Ese fichero parece … Aquí tienes que elegir …* | fichero equivocado en ese campo (consulta la tabla de §1) |
| *… is encrypted: a password is required* | se dio una clave cifrada donde no se pide contraseña; usa el `.pub.json` en su lugar |
| *La carpeta de salida ya existe y no está vacía* | elige una carpeta nueva, o vacíala |
| *Refusing to remove the last recipient/developer* | un fichero de identidad conserva siempre al menos uno de cada |

Los demás errores del loader y del servidor se explican en [MANUAL](MANUAL.md) §16.
