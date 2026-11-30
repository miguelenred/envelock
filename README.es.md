<p align="center">
  <img src="docs/img/envelock-icon-256.png" alt="Logotipo de Envelock" width="140" height="140">
</p>

# Envelock

[English](README.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

**Encoder sin conexión y extensión loader para PHP 8.2–8.6.**  
Versión **1.2.0** · Python + C + OpenSSL 3 · licencia Apache-2.0.  
Página del proyecto: **[miguelenred.es/envelock](https://miguelenred.es/envelock)** · Código fuente: **[github.com/miguelenred/envelock](https://github.com/miguelenred/envelock)**

Distribuye proyectos PHP sin entregar sus ficheros en texto legible. Una extensión **genérica** (sin claves incrustadas) verifica la firma de cada fichero, desenvuelve la clave de contenido con la clave privada del destinatario, descifra en memoria y entrega el resultado al compilador normal de PHP. La clave privada y el firmante de confianza se leen de un fichero de identidad externo al que apunta `envelock.identity` en `php.ini`. Un mismo host puede servir varios proyectos desde carpetas distintas, cada uno cifrado con claves diferentes.

> **No es un compilador a código máquina ni un sistema invulnerable.** Su objetivo es mantener el PHP fuera del texto legible e impedir que el motor público, o las claves de otro desarrollador, descifren paquetes destinados a otros destinatarios, siempre sujeto a los supuestos criptográficos y a una implementación correcta. El modelo de amenazas completo, incluido lo que el propio operador del servidor puede y no puede hacer, está en [docs/SEGURIDAD.md](docs/es/SEGURIDAD.md).

## Documentación

Un **asistente** con ventanas (en español/inglés) cubre todo el flujo para usuarios menos técnicos: `python gui/envelock_gui.py`, o compila un ejecutable independiente con `bash scripts/build-gui.sh` (consulta la [guía del asistente](docs/es/ASSISTANT.md), que también da el comando equivalente de cada botón).

- **[Inicio rápido: cifra tu proyecto PHP paso a paso](docs/es/QUICKSTART.md)**
- **[Manual completo: cómo funciona, uso e instalación](docs/es/MANUAL.md)**
- [Visión técnica: cómo funciona la aplicación, de extremo a extremo](docs/es/TECHNICAL.md)
- [Guía del asistente, pestaña a pestaña, con los comandos equivalentes](docs/es/ASSISTANT.md)
- **[Desplegar con Docker: la imagen lista para usar, elegir la versión de PHP, Compose y Kubernetes](docs/es/DOCKER.md)**
- **[Requisitos del servidor y compatibilidad con el hosting: dependencias, php.ini, lo que permite cada tipo de hosting, comprobación previa](docs/es/HOSTING.md)**
- [Compilar desde el código fuente: loader, bibliotecas y ejecutables del asistente](docs/es/BUILDING.md) · [Compiladores del loader por plataforma](docs/es/PLATAFORMAS.md)
- [Binarios precompilados](docs/es/PREBUILT.md) · [Código fuente de terceros](docs/es/THIRD-PARTY.md)
- [Modelo de seguridad y límites](docs/es/SEGURIDAD.md)
- [Formato binario y criptografía](docs/es/FORMATO.md)
- [Revisiones realizadas, hallazgos y correcciones](docs/es/AUDITORIA.md)
- [Resultados y matriz de verificación](docs/es/VERIFICACION.md)
- [Cómo contribuir](docs/es/CONTRIBUTING.md) · [Comunicar vulnerabilidades](docs/es/SECURITY.md) · [Cambios](docs/es/CHANGELOG.md)

## Estado de entrega

El código admite **8.2, 8.3, 8.4, 8.5 y 8.6**, con binarios distintos por ABI, sistema, arquitectura y TS/NTS. Consulta la matriz verificable en `docs/VERIFICACION.md` y el manifiesto que acompaña a los binarios.

**Los binarios precompilados dependen de la distribución.** La distribución **completa** incluye, en `prebuilt/` y todos enumerados en `prebuilt/SHA256SUMS` (solo en la distribución completa): 21 loaders (Linux x86-64 PHP 8.2–8.6 NTS más 8.4 ZTS, Windows x64 PHP 8.2–8.6 en NTS y TS, y macOS en Apple silicon PHP 8.2–8.6 NTS), el asistente gráfico para Linux y Windows, un Python portátil (Windows x64, Linux x86-64 y ARM64, macOS Apple silicon) y el conjunto de wheels para instalar sin conexión. Esos mismos 21 loaders son los assets de PIE de la Release de GitHub, todos compilados, probados y atestados por `.github/workflows/release.yml`, que también compila el asistente como aplicación de macOS (Apple silicon), publicada como el asset de la Release `envelock-assistant-<version>-macos-arm64.zip`. La distribución **solo de código fuente** no incluye nada de esto: compila el loader para tu ABI/plataforma como se indica más abajo. Linux ARM64, musl/Alpine, macOS en Intel y FreeBSD no tienen loader precompilado y necesitan su propia compilación y validación. Los loaders y el asistente de macOS no están notarizados: a una copia descargada con un navegador hay que quitarle antes la marca de cuarentena ([cómo](docs/es/PLATAFORMAS.md#firma-cuarentena-y-la-excepción-de-gatekeeper)).

**Estado de las pruebas por plataforma (con franqueza).** **Linux x86-64** y **Windows x64** están compilados y probados: los loaders de la 1.2.0 (PHP 8.2–8.6; en Linux también 8.4 ZTS, en Windows NTS y TS) los compila y los pasa por `tests/test_native.py` el workflow de publicación en los runners de GitHub, y los conjuntos anteriores de PHP 8.2–8.5 se probaron además en ejecución en Linux y de forma nativa en Windows 11 con las compilaciones oficiales de PHP para Windows. **macOS en Apple silicon**: los loaders de la 1.2.0 (PHP 8.2–8.6 NTS) se compilan y se prueban, y la app del asistente se compila y se arranca una vez con `--selftest`, **solo en la CI**, en los runners macOS 15 de GitHub; los autores no los han ejecutado ellos mismos en un Mac real, ni han ejecutado Envelock en producción en un Mac: pruébalos en el tuyo antes de confiar en ellos. **Linux ARM64** se compila y su batería de tests se ejecuta en la CI (PHP 8.3/8.4), pero no se distribuye ningún loader precompilado para él: compila el loader tú mismo y pruébalo antes de confiar en él. Los pasos de compilación, firma y notarización para macOS están en [docs/PLATAFORMAS.md](docs/es/PLATAFORMAS.md). Las licencias vinculadas a la máquina son solo para Linux (macOS y Windows no informan de ninguna identidad de máquina). Si ejecutas Envelock en macOS —o en cualquier otro sitio— y encuentras un problema o un bug, abre un issue, por favor; nos alegrará recibirlo y corregirlo.

Las fuentes de Envelock y el `nikic/php-parser` incluido en el repositorio están presentes. En la distribución solo de código fuente **no** se incluyen los árboles de código fuente originales de Python, OpenSSL y las dependencias de Python (la distribución completa los incluye en `third_party/`). Instala las dependencias de Python con los requisitos con hashes fijados que se indican más abajo, o usa el Python portátil que se distribuye en `prebuilt/python/` en la distribución completa. En POSIX, usa `sh ./envelock` si tu copia no conservó el bit de ejecución. Consulta [prebuilt/README.md](docs/es/PREBUILT.md) y [BUILDING.md](docs/es/BUILDING.md).

El módulo loader es **genérico**: el mismo binario (por ABI/sistema operativo/arquitectura/TS) sirve a cualquier identidad. Lo que no es universal es la capacidad de descifrar: cada servidor solo abre los paquetes dirigidos a las claves de su fichero de identidad. Ese fichero y las claves privadas se guardan **fuera de este repositorio**.

## Características

- Ninguna llamada a servicios externos durante la ejecución.
- Envoltura de la clave de contenido **por destinatario** con X25519 + HKDF-SHA256 + AES-256-GCM: solo descifra quien tiene la clave privada.
- AES-256-GCM para el código fuente; firma Ed25519 verificada **antes** de descifrar; clave privada de firma solo en la máquina de quien crea el paquete.
- **Binario genérico**: sin claves incrustadas; la identidad del servidor (clave privada + firmante de confianza) se configura aparte mediante `php.ini`.
- Varias identidades por host: un mismo loader sirve varios proyectos cifrados con claves diferentes.
- **Almacén de confianza por instalación**: firmantes de confianza configurados aparte (nunca a partir del paquete), identificados por `developer_id = SHA256(public key)`, con una **clave de recuperación** opcional para rotar sin recompilar.
- Formato v2 con protección anti-downgrade: el loader v2 rechaza el formato v1 anterior.
- Una clave de contenido nueva en cada `pack`; nonces únicos por contador dentro de cada paquete.
- Claves privadas de empaquetado cifradas con scrypt y AES-GCM **por defecto** (sin cifrar solo con un `--no-encrypt` explícito).
- Convivencia con OPcache: los ficheros protegidos se rechazan por defecto cuando su caché SHM está activa, con una activación explícita (`envelock.allow_opcache` + `opcache.blacklist_filename`); si la lista negra falta o es incorrecta, el loader falla en cerrado (fail-closed) en lugar de guardar en caché opcodes descifrados. `file_cache`/la precarga se rechazan siempre. Se rechazan los ficheros manipulados y los paquetes no dirigidos a la identidad del servidor. `envelock.harden_memory` (activado por defecto) bloquea en la RAM las claves cargadas y marca el proceso como no volcable; ponlo a `0` para permitir un profiler o un volcado de memoria (core dump).
- Exclusión de secretos habituales y rechazo de assets con PHP visible, copias de seguridad peligrosas y rutas no portables.
- En tiempo de ejecución del loader, los búferes explícitos de código fuente se limpian después de compilar y no se escriben ficheros PHP temporales descifrados. La compilación a bytecode sin conexión, por separado, usa ficheros de código fuente temporales en la ruta de despliegue indicada.
- El renombrado opcional del AST para código cerrado puede restringirse con una lista estricta de permitidos por símbolo; **no** es adecuado para frameworks ni para aplicaciones PSR-4/classmap. Consulta [MANUAL.md §14](docs/es/MANUAL.md#14-frameworks-composer-y-recursos).
- Almacén opcional por usuario (SQLite) de claves y proyectos, con contraseña maestra opcional, un código de recuperación que se muestra una vez y copias de seguridad cifradas (`store …`, `project …`, las pestañas Proyectos y Almacén del asistente); solo del lado del desarrollador, el loader nunca lo lee. Consulta [MANUAL.md §7.1](docs/es/MANUAL.md#71-proyectos-y-claves-en-el-almacén-sqlite).
- Imágenes de Docker listas para usar y atestadas para PHP 8.2–8.6 en GHCR (`ghcr.io/miguelenred/envelock`); consulta [docs/DOCKER.md](docs/es/DOCKER.md).

## Inicio rápido

En tu máquina de empaquetado, instala Python 3.10+ y las dependencias con hashes fijados:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python encoder/envelock.py init-owner --out private/owner.enc.json --with-recovery
python encoder/envelock.py init-recipient --out private/cliente.enc.json --label cliente-001
python encoder/envelock.py export-public --recipient private/cliente.enc.json --out release/cliente-001.pub.json
python encoder/envelock.py new-project
```

Las claves privadas se cifran por defecto con una contraseña (que se pide en el terminal o se lee del fichero indicado por `ENVELOCK_PASSWORD_FILE`). `init-recipient` crea el par X25519 del destinatario (privado). `export-public` extrae su clave pública, que es todo lo que necesitas para empaquetar. Conserva el UUID del proyecto. Un ejemplo de empaquetado válido (modo personal: el destinatario eres tú):

```bash
python encoder/envelock.py pack \
  --owner private/owner.enc.json \
  --recipient release/cliente-001.pub.json \
  --project 752581f8-d239-44f6-a85e-49a892040ca8 \
  --source examples/project-a --output release/cliente-001/proyecto-a
```

Repite `--recipient` para cifrar el mismo paquete para varios destinatarios.

Crea un UUID nuevo para cada proyecto distinto. `pack` no sobrescribe destinos ni acepta árboles de origen/destino anidados. Por defecto cifra `.php`, `.phtml`, `.inc` y `.php8`; los demás recursos solo se copian mediante `--asset`. El encoder no transpila la sintaxis: para ejecutar un único paquete en PHP 8.2, tu aplicación debe ser compatible con PHP 8.2.

La distribución completa incluye loaders precompilados (lista en [prebuilt/README.md](docs/es/PREBUILT.md); lo que necesita cada uno del servidor, en [docs/HOSTING.md](docs/es/HOSTING.md)). `pie install miguelenred/envelock` instala y activa el adecuado para el PHP del servidor, a partir de los binarios adjuntos a cada [Release de GitHub](https://github.com/miguelenred/envelock/releases) ([PIE](https://github.com/php/pie); consulta [docs/HOSTING.md](docs/es/HOSTING.md) §4.1). Para compilar tú mismo un loader compatible, en Linux/macOS, usa PHP de desarrollo, OpenSSL 3, autoconf, make y pkg-config:

```bash
# El módulo es genérico: no lleva claves.
bash scripts/build-unix.sh release/envelock.so
# En cada servidor, crea su fichero de identidad (secreto) y apúntalo desde php.ini:
python encoder/envelock.py export-identity \
  --recipient private/cliente.enc.json --owner private/owner.enc.json --out private/identity.bin
php -n -d opcache.enable=0 -d opcache.enable_cli=0 \
  -d extension="$PWD/release/envelock.so" -d envelock.identity="$PWD/private/identity.bin" \
  release/cliente-001/proyecto-a/index.php
```

En Windows, usa `scripts/build-windows.ps1` en un entorno nativo con el builder oficial de PHP. El [manual de plataformas](docs/es/PLATAFORMAS.md) detalla los requisitos, la elección de versión y las pruebas.

## Tests y revisión

```bash
python -m pytest -q tests
ENVELOCK_REQUIRE_NATIVE=1 python -m pytest -q tests
bash scripts/audit-native.sh /absolute/path/new-audit
```

Sin `ENVELOCK_REQUIRE_NATIVE=1`, los tests nativos pueden omitirse si faltan herramientas. Un resultado con tests omitidos no demuestra la compatibilidad en esa plataforma. El análisis de dependencias se limita a las versiones y a la fecha del informe.

## CI y repositorio público

`.github/workflows/checks.yml` define compilaciones nativas de PHP 8.2–8.6 en Linux/macOS y Windows x64 NTS/TS. Sus artefactos usan **claves públicas de demostración**, reproducibles con `scripts/demo_material.py`, y van marcados como `DEMO_ONLY`. **No sirven para proteger un producto.** Se ejecuta en cada push al repositorio público, <https://github.com/miguelenred/envelock> (Linux x86-64 y ARM64, macOS, Windows NTS/TS, FPM, Laravel/Symfony, PHP estático, fuzzing, lint); los resultados registrados en cada versión están en [TEST-STATUS.md](docs/es/TEST-STATUS.md).

No publiques `owner*.json`, `recipient*.json`, ficheros de identidad `identity*.bin`, contraseñas, copias de seguridad, `.pdb` ni fuentes privadas. Los ficheros compilados solo se aceptan en `prebuilt/` y solo si están enumerados en `prebuilt/SHA256SUMS` (`scripts/check_release.py` lo exige). `.gitignore` ayuda, pero no sustituye a revisar el commit y los artefactos. Para personalizar loaders de producción, usa un entorno de compilación privado y de confianza.

## Alcance pendiente

El código incluye restricciones de licencia firmadas (incluidas la caducidad y una huella de la máquina) y una mini-VM en cuarentena, restringida a la investigación de laboratorio no segura (no a producción), pero no hay revocación general en línea ni sellado TPM/DPAPI de la identidad del servidor. El aplanamiento real del flujo de control y la mezcla de constantes siguen sin terminar; la pasada de nombres del AST y la lista estricta de permitidos no demuestran un perímetro de aplicación cerrado. Consulta [ROADMAP-PROTECCION.md](docs/es/ROADMAP-PROTECCION.md) para ver los objetivos restantes y las limitaciones medidas.

Las protecciones opcionales por paquete incluyen anti-rollback por número de serie, vinculación a la ruta, protección de includes, no-prepend, ofuscación de variables locales / métodos privados / propiedades privadas, ofuscación de flujo con ramas muertas, codificación de literales de cadena y una bóveda de literales en C, rechazo de FFI/`dl()`, un árbol sellado, rechazo de extensiones de depuración y aplicación en tiempo de ejecución de un manifiesto de ficheros firmado. Aun así, esto no es un entorno aislado completo de integridad del despliegue: sin el manifiesto firmado (exigido por defecto; se desactiva con `--no-manifest`) se puede borrar un fichero o sustituir toda la carpeta de un paquete, se permite PHP normal junto a los ficheros protegidos y —como en cualquier sistema— el propio operador del servidor aún podría leer fragmentos de la memoria del proceso. OPcache se rechaza para los ficheros protegidos salvo que el operador lo active expresamente y ponga en la lista negra el árbol protegido (`envelock.allow_opcache`); la precarga y `opcache.file_cache` no se permiten nunca. PHAR, `__halt_compiler()` en el código fuente original y el código que lee su propio fichero no tienen compatibilidad garantizada.

**Antes de confiar en él en producción:** una revisión independiente, tests nativos en cada objetivo, una evaluación con FPM/Apache/ZTS, pruebas de estrés y validación con tus aplicaciones reales.

## Exención de responsabilidad

Envelock está hecho con cuidado, lo mejor que hemos sabido y podido, e intentamos publicar una corrección en cuanto detectamos un fallo o un bug (puedes comunicarlo como se explica en [SECURITY](docs/es/SECURITY.md)). Aun así, ningún software está libre de defectos y ninguna protección es absoluta: quien controla un servidor puede, con el esfuerzo suficiente, observar lo que se ejecuta en él (consulta el [modelo de seguridad y sus límites](docs/es/SEGURIDAD.md)).

Envelock se ofrece «tal cual» ("AS IS"), sin garantías ni condiciones de ningún tipo, según las secciones 7 y 8 de la [Licencia Apache 2.0](LICENSE), que es la que rige su uso. En particular, los autores y colaboradores no se hacen responsables de ningún daño, pérdida de datos ni exposición de código o información que se produzca porque un tercero malintencionado consiga comprometer Envelock, las aplicaciones que protege o los servidores y datos en los que se ejecutan. Decidir si Envelock se ajusta a tu modelo de amenazas, y proteger tus servidores, claves y copias de seguridad, es responsabilidad tuya.

## Autoría

Este proyecto lo dirige Miguel Sanchez y cuenta con la ayuda de la inteligencia artificial. El concepto, la arquitectura, la especificación funcional y técnica, las decisiones de diseño, las prioridades, los criterios de aceptación y la revisión son del autor. La implementación —el código fuente, las baterías de tests, los benchmarks y la documentación— se produce con la ayuda de varios modelos de IA, a partir de esa especificación y bajo la dirección del autor, y él la revisa antes de conservarla.

Cada decisión de diseño y cada compromiso los tomó una persona. Ninguna línea se publica sin su revisión. Consulta [AUTHORS](AUTHORS) y [NOTICE](NOTICE).

## Licencia

Apache License 2.0: consulta [LICENSE](LICENSE) y [NOTICE](NOTICE). Copyright 2026 Miguel Sanchez.

Puedes usar, modificar y redistribuir este proyecto para cualquier fin, personal, profesional o comercial. La licencia exige que conserves el aviso de copyright, que reproduzcas el contenido del fichero `NOTICE` en cualquier redistribución y que indiques los cambios que hagas en los ficheros de código fuente.

Más allá de eso, y no como condición legal: si este proyecto te resulta útil, se agradece un crédito visible y un enlace al repositorio original. Algo tan sencillo como «powered by Envelock» con un enlace es suficiente.
