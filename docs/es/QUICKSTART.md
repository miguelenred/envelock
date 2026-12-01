# Inicio rápido: cifra tu proyecto PHP paso a paso

[English](../QUICKSTART.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Este es el camino más corto desde un proyecto PHP normal hasta un **paquete cifrado** que
se ejecuta en tu servidor. Todos los comandos de aquí son reales; las opciones más avanzadas están en el
[manual completo](MANUAL.md).

Si prefieres no usar el terminal, el **asistente gráfico** hace todo este flujo
con botones: `python gui/envelock_gui.py` (consulta la [guía del asistente](ASSISTANT.md), que
muestra el comando equivalente de cada botón). Esta guía es la versión de línea de comandos.

---

## Lo que vas a hacer

Envelock tiene dos lados:

- **Tu máquina de empaquetado** (tu portátil): guarda tus **claves privadas** y ejecuta el
  encoder, que convierte los ficheros `.php` en paquetes cifrados y firmados.
- **El servidor**: ejecuta el **loader** (una extensión genérica de PHP *sin* claves dentro) más un
  pequeño **fichero de identidad secreto** que permite que *solo ese servidor* descifre los paquetes
  destinados a él.

Así que el plan es: crea tus claves una vez, cifra tu proyecto y luego pon tres cosas en el
servidor: el loader, el fichero de identidad y el paquete cifrado.

```
 packaging machine                              server
 ┌───────────────────────────┐                 ┌──────────────────────────────┐
 │ owner key   (you sign)     │   encrypt       │ loader  (generic extension)  │
 │ recipient key (the server) │  ───pack──▶     │ identity.bin (secret)        │
 │ your PHP source            │   copy over     │ encrypted package            │
 └───────────────────────────┘                 └──────────────────────────────┘
```

> **Lo que esto protege y lo que no.** Envelock mantiene tu código fuente ilegible en reposo y en
> tránsito hacia el servidor, e impide que las claves de otro desarrollador (o el motor PHP sin más)
> lo abran. **No** oculta el código a alguien con root/Administrador en el servidor, que puede leer
> la memoria del proceso. Consulta [SEGURIDAD.md](SEGURIDAD.md).

---

## Antes de empezar

En la **máquina de empaquetado** necesitas **Python 3.10 o posterior**. En el **servidor** necesitas
**PHP 8.2–8.6**. El encoder no cambia la sintaxis de tu PHP: si empaquetas para PHP 8.2, tu
aplicación ya debe funcionar en PHP 8.2.

Elige una estructura de trabajo como esta y haz `cd` a tu copia de Envelock:

```
private/   # SECRET: your keys never leave the packaging machine
release/   # what you hand out: public keys and encrypted packages
```

---

## Paso 1 — Instala el encoder (máquina de empaquetado)

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install --require-hashes -r requirements.lock
```

`--require-hashes` fija cada dependencia a la versión exacta de `requirements.lock`, así que
instalas siempre el mismo código auditado.

---

## Paso 2 — Crea tu identidad de firma (el «owner»)

Es la clave que **firma** tus paquetes para que el servidor pueda confiar en que vienen de ti.
Es privada: no la distribuyas nunca.

```bash
python encoder/envelock.py init-owner --out private/owner.enc.json --with-recovery
```

Se te pedirá una contraseña; con ella se cifra el fichero de la clave en el disco. (Para una
ejecución desatendida, pon la contraseña en un fichero y apunta `ENVELOCK_PASSWORD_FILE` a él.)
`--with-recovery` (el valor por defecto, escrito aquí) añade una clave de reserva para que puedas
rotar la clave de firma más adelante sin recompilar nada; el comando te dice cómo llevarla a un
fichero que guardes sin conexión.

---

## Paso 3 — Crea el destinatario y su clave pública (uno por servidor)

El **destinatario** (recipient) es la identidad que podrá *descifrar*: piensa en él como «este
servidor». Créalo y luego exporta su clave **pública**, que es la única parte que necesitas para cifrar.

```bash
python encoder/envelock.py init-recipient --out private/server-001.enc.json --label server-001
python encoder/envelock.py export-public  --recipient private/server-001.enc.json \
                                          --out release/server-001.pub.json
```

> **Modo personal:** si la misma máquina empaqueta y ejecuta el código, el destinatario eres simplemente
> *tú*; los pasos son idénticos.

---

## Paso 4 — Obtén un ID de proyecto

Un paquete está ligado a un **UUID de proyecto**. Genera uno y **consérvalo**: reutiliza el mismo
UUID en cada versión futura del mismo proyecto (es lo que hace funcionar el anti-rollback y la
«versión mínima»).

```bash
python encoder/envelock.py new-project
# → imprime un UUID como 752581f8-d239-44f6-a85e-49a892040ca8
```

---

## Paso 5 — Revisa antes tu proyecto (opcional, recomendado)

Dos comandos de solo lectura que no cambian nada:

```bash
# Señala el código que lee su PROPIO fuente en tiempo de ejecución (anotaciones, mapas de clases…) y que se rompería:
python encoder/envelock.py preflight --source path/to/your-app

# Sugiere la protección más fuerte que sigue siendo SEGURA para este proyecto concreto, y por qué:
python encoder/envelock.py recommend --source path/to/your-app
```

Corrige todo lo que señale `preflight` antes de cifrar.

---

## Paso 6 — Cifra tu proyecto

```bash
python encoder/envelock.py pack \
  --owner     private/owner.enc.json \
  --recipient release/server-001.pub.json \
  --project   752581f8-d239-44f6-a85e-49a892040ca8 \
  --source    path/to/your-app \
  --output    release/server-001/your-app
```

Lo que debes saber:

- Por defecto, `pack` cifra `.php`, `.phtml`, `.inc` y `.php8`. **Los demás ficheros no se copian**
  salvo que lo pidas: añade `--asset "public/**"` (repetible) para imágenes, CSS, plantillas, etc.
- `pack` nunca sobrescribe un `--output` existente, y el origen y la salida no pueden estar anidados.
- Cifra para varios servidores a la vez repitiendo `--recipient`.
- Por defecto se escribe un **manifiesto** firmado (detecta un fichero borrado o sustituido); mantén la
  carpeta empaquetada junta, como una sola unidad.

Eso es todo: `release/server-001/your-app` contiene ahora tu proyecto sin ningún PHP legible.

---

## Paso 7 — Instala el loader en el servidor

El loader es **genérico**: el mismo binario sirve a cualquier identidad. La instalación más sencilla es
[PIE](https://github.com/php/pie), que elige el binario precompilado adecuado para el PHP del servidor:

```bash
pie install miguelenred/envelock
```

¿No tienes PIE o tu plataforma es poco habitual? Compílalo desde el código fuente: consulta
[HOSTING.md](HOSTING.md) (lo que permite cada tipo de hosting) y
[BUILDING.md](BUILDING.md). Puedes comprobar un servidor antes de desplegar con
`scripts/envelock-preflight.php`.

---

## Paso 8 — Dale al servidor su fichero de identidad secreto

El servidor necesita un pequeño fichero que contiene la clave **privada** de su destinatario más el
desarrollador en el que confía (la clave pública de tu owner). Créalo en tu máquina de confianza:

```bash
python encoder/envelock.py export-identity \
  --recipient private/server-001.enc.json \
  --owner     private/owner.enc.json \
  --out       private/identity.bin
```

Después copia `private/identity.bin` al servidor e instálalo allí en un solo paso, como root
(propiedad de root, modo 0400; en el servidor no se escribe nada secreto), y borra la copia que
subiste:

```bash
python encoder/envelock.py server-install --identity identity.bin --out /etc/envelock/identity.bin
```

Por último, apunta `php.ini` al loader y al fichero de identidad:

```ini
extension=envelock
envelock.identity=/etc/envelock/identity.bin
```

(Si PIE ya activó la extensión por ti, solo necesitas la línea `envelock.identity`.)

---

## Paso 9 — Despliega y verifica

Copia al servidor la carpeta cifrada del paso 6 y ejecútala como lo harías normalmente. Para una
comprobación rápida y puntual sin tocar `php.ini`:

```bash
sudo php -n -d opcache.enable=0 -d opcache.enable_cli=0 \
  -d extension=envelock \
  -d envelock.identity=/etc/envelock/identity.bin \
  your-app/index.php
```

Ejecútalo como root (`sudo`): tras el paso 8, el fichero de identidad es de root, con modo 0400.
`your-app` es la carpeta que copiaste; `extension=envelock` carga el módulo que instaló PIE (si no,
indica la ruta completa del `.so`).

Si la página se muestra, has terminado. Un paquete dirigido a otra clave, o un fichero manipulado,
se **rechaza**: de eso se trata.

---

## El mismo flujo con proyectos (recomendado para cada versión después de la primera)

Los pasos 2 a 6 pueden vivir en el **almacén**: una base de datos por usuario (`store.sqlite`, en
`%LOCALAPPDATA%\Envelock` en Windows y en `~/.local/share/Envelock` en los demás sistemas; `--store` o
`ENVELOCK_STORE` eligen otra) que guarda tus claves y, para cada proyecto, su UUID, sus carpetas, sus
claves y todas las opciones de `pack`. Así cifras una versión nueva con una sola orden en lugar de
volver a escribirlo todo. Los detalles están en [MANUAL.md](MANUAL.md) §7.1; el asistente gráfico hace
lo mismo en sus pestañas *Proyectos* y *Almacén* ([ASSISTANT.md](ASSISTANT.md)).

**P1 — Mete tus claves en el almacén.** Créalas allí:

```bash
python encoder/envelock.py store add-owner     --label me --with-recovery
python encoder/envelock.py store add-recipient --label server-001
```

o importa los ficheros que creaste en los pasos 2 y 3 (cifrados o no; cada uno conserva su propia
contraseña):

```bash
python encoder/envelock.py store import-key --label me private/owner.enc.json
python encoder/envelock.py store import-key private/server-001.enc.json
python encoder/envelock.py store keys        # las etiquetas que usarás abajo
```

Un fichero owner no tiene etiqueta propia, de ahí `--label me` (nombra un solo fichero por orden); la
clave del servidor conserva la suya, `server-001`.

Ahora el almacén es la única copia de una clave que hayas creado dentro: haz una copia de seguridad
enseguida (P6).

**P2 — Crea el proyecto.** `--recommend` parte de lo que `recommend` (paso 5) considera seguro para tu
código, exclusiones incluidas (no el modo bytecode, que antes hay que preparar: una nota indica cómo);
usa `--uuid` para conservar el UUID de un proyecto que ya distribuiste, o créalo a partir de un
paquete que ya cifraste con `project import release/server-001/your-app --name "Your app"`:

```bash
python encoder/envelock.py project new "Your app" \
  --source path/to/your-app --output release/server-001/your-app-1.0 \
  --owner-key me --recipient-key server-001 --recommend
```

Las carpetas se guardan como rutas absolutas, así que `project pack` funciona desde cualquier carpeta.

**P3 — Revisa y ajusta las opciones.** Cualquier opción de `pack` se puede fijar en el proyecto, y
`--clear` vuelve a quitarla:

```bash
python encoder/envelock.py project show "Your app"
python encoder/envelock.py project set "Your app" --asset "public/**" --sealed
python encoder/envelock.py project set "Your app" --clear sealed
```

**P4 — Cifra una versión.** Empaqueta con las claves y opciones guardadas, muestra las mismas notas y
avisos que `pack` y anota la versión en el historial del proyecto:

```bash
python encoder/envelock.py project pack "Your app"
```

`pack` nunca sobrescribe una carpeta, así que cada versión va a una nueva: `project pack "Your app"
--output release/server-001/your-app-1.1`, o cámbiala de forma permanente con
`project set "Your app" --output …`.

**P5 — El fichero de identidad del servidor** (paso 8) se crea con la clave del servidor y tu
descriptor público de desarrollador, exportados del almacén (una clave privada siempre se exporta
cifrada):

```bash
python encoder/envelock.py store export-key me --public --out release/developer.json
python encoder/envelock.py store export-key server-001 --out private/server-001.enc.json
python encoder/envelock.py export-identity --recipient private/server-001.enc.json \
  --developer release/developer.json --out private/identity.bin
```

**P6 — Protege el almacén y haz copias de seguridad.**

```bash
python encoder/envelock.py store set-master-password    # muestra UNA vez un CÓDIGO DE RECUPERACIÓN: guárdalo lejos de este ordenador
python encoder/envelock.py store backup --out /lugar/seguro/envelock-store.backup
python encoder/envelock.py store restore --in /lugar/seguro/envelock-store.backup   # si alguna vez hace falta
```

Con contraseña maestra, todas las claves, proyectos y opciones del fichero van cifrados, y cada orden la
pide (o la lee de `ENVELOCK_MASTER_PASSWORD_FILE`). Si la olvidas, `store recover` pone una nueva con el
código de recuperación; **sin los dos, nadie puede recuperar nada del almacén**. Una copia de seguridad
se cifra con su propia contraseña; guárdala en otro disco u otro equipo.

---

## Mantén esto en secreto: no lo incluyas nunca en un commit

`owner*.json`, `recipient*.json`, todos los `identity*.bin`, el almacén (`store.sqlite`) y sus copias de
seguridad, tus contraseñas, el código de recuperación y cualquier código fuente privado. `.gitignore` ayuda, pero no sustituye a revisar lo que incluyes en cada commit. La
clave pública (`*.pub.json`) y el paquete cifrado son lo único que debe salir de la máquina de
empaquetado.

---

## Para ir más allá (protección más fuerte)

El comando del paso 6 es la opción segura por defecto. Cuando quieras más, `recommend` (paso 5)
te dice cuáles de estas son seguras para *tu* código; todas se detallan en [MANUAL.md](MANUAL.md):

- `--strip-comments`, `--compact`, `--obfuscate`, `--encode-strings`: reducen y ocultan el código fuente.
- `--vault-strings`: mantiene los literales de cadena fuera de la imagen compilada.
- `--bytecode`: distribuye bytecode precompilado para que el servidor nunca maneje código fuente PHP
  (requiere la compilación exacta de PHP del servidor).
- `--sealed`, `--no-ffi`, `--no-prepend`, `--include-protection`: restringen cómo puede ejecutarse el paquete.
- **Licencias** de despliegue firmadas con caducidad o vinculación a la máquina (`licence issue`), y
  anti-rollback (`minimum set`).

Prueba siempre un paquete protegido con tu aplicación real antes de confiar en él.

---

## Si algo sale mal

| Síntoma | Causa probable |
|---|---|
| Un fichero da 404 o falta un asset | No era `.php` y no se copió: añade un `--asset` para él en el paso 6. |
| El loader rechaza el paquete | El `identity.bin` del servidor no corresponde al destinatario para el que empaquetaste, o el fichero se ha manipulado. |
| `pack` se niega a ejecutarse | `--output` ya existe, o el origen y la salida están anidados: usa una carpeta de salida nueva. |
| Algo lee su propio fichero y se rompe | `preflight` (paso 5) los enumera; no son compatibles con el cifrado. |
| Necesitas más detalle sobre tu hosting | Consulta [HOSTING.md](HOSTING.md) y ejecuta `scripts/envelock-preflight.php` en el servidor. |

---

Más profundidad, todas las opciones y el modelo de seguridad: **[MANUAL.md](MANUAL.md)** ·
**[HOSTING.md](HOSTING.md)** · **[SEGURIDAD.md](SEGURIDAD.md)**.
