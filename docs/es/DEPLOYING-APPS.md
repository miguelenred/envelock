# Desplegar una aplicación real protegida con Envelock

[English](../DEPLOYING-APPS.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Envelock protege **código PHP**. Una aplicación real (un CMS, un framework) es más que código: también
son recursos (CSS, JS, JSON, imágenes, fuentes), un fichero de configuración y una zona con permisos de
escritura. Un árbol desplegable son los ficheros `.php` cifrados **más** todo lo demás, dispuesto
exactamente como lo espera la aplicación.

Esta receta se validó de principio a fin con un núcleo completo de WordPress (2086 ficheros PHP):
tanto con cifrado del código fuente como en bytecode, el sitio protegido produjo una salida idéntica
byte a byte a la del original sin cifrar. Los mismos cinco puntos se aplican a cualquier aplicación.

## 1. Cifra el PHP, lleva los recursos sin cambios

`pack_tree` cifra los ficheros que reconoce como PHP y **no copia el resto**. Por tanto, un paquete
creado a partir del núcleo de un CMS contiene el `.php` cifrado y nada más — ni `.css`, ni `.js`, ni
`.json`, ni imágenes ni fuentes — y la aplicación se muestra en blanco o a medias porque no los
encuentra.

Despliega el PHP cifrado sobre una copia completa de la aplicación, de modo que todos los recursos que
no son PHP estén presentes e intactos junto a él. Por ejemplo, tras empaquetar en `dist/`:

```sh
# copia todos los ficheros que no son PHP, sin cambios, sin tocar los .php cifrados
rsync -a --exclude='*.php' app/ dist/
```

`pack_tree(..., assets=[...])` también puede, en su lugar, copiar al paquete los patrones de recursos
que indiques.

## 2. Deja el fichero de configuración fuera del paquete

El fichero de configuración (`wp-config.php`, `.env`, `config/config.php`, …) contiene secretos y se
escribe para cada servidor. **No** debe cifrarse ni distribuirse. Pásalo a `exclude` para que
`pack_tree` lo deje fuera del paquete, y despliega el real, sin cifrar, en el servidor:

```python
pack_tree(src, dst, recipients, owner, project, exclude=['wp-config.php'])
```

Ten en cuenta que `exclude` significa *no está en el paquete* (no "copiado en claro"): coloca tú mismo
el fichero de configuración real en el servidor.

## 3. Ejecuta el loader con OPcache desactivado (o en la lista negra)

Por defecto, los ficheros protegidos se rechazan bajo la memoria compartida de OPcache — falla en
cerrado (fail-closed), para que el código descifrado nunca se guarde en caché entre peticiones. O bien
desactiva OPcache — en `php.ini`, o solo para el sitio protegido (`php_admin_flag` del vhost o del pool
de FPM, `.user.ini`), algo que aceptan los loaders compilados a partir del 2026-11-11 (los anteriores
lo rechazaban: HOST-1, `docs/HOSTING.md` §3.3) — o bien permite la coexistencia de forma explícita.

```ini
; lo más sencillo: sin OPcache para este sitio (php.ini, el vhost/pool o un .user.ini en el sitio)
opcache.enable = 0

; o bien: conserva OPcache para el código no protegido y excluye el árbol protegido
envelock.allow_opcache = 1
opcache.blacklist_filename = /path/to/envelock-opcache.blacklist
```

## 4. Los paquetes de bytecode están ligados a su ruta de despliegue

Con `--bytecode`, `__DIR__`, `__FILE__` y las rutas de include resueltas estáticamente quedan grabadas
en el op_array compilado, así que el paquete debe **compilarse para la ruta desde la que se
ejecutará**. Pasa esa ruta como `deploy_root`:

```python
pack_tree(src, dst, recipients, owner, project,
          exclude=['wp-config.php'],
          bytecode=True, bytecode_loader='/path/to/emit-loader.so',
          deploy_root='/var/www/app')      # the absolute path on the server
```

Si la aplicación va a estar en `/var/www/app`, compila con `deploy_root=/var/www/app` y despliégala
ahí. Compilar un árbol grande puede superar el `memory_limit` por defecto de PHP; súbelo para el paso
de emisión (p. ej. `php -d memory_limit=2G`).

## 5. Instala la identidad del servidor

El loader lee su fichero de identidad (las claves privadas del servidor) una vez, al arrancar, desde
`envelock.identity`. Propiedad del usuario que arranca PHP, modo `0600` (root para PHP-FPM/Apache).
Consulta `docs/MANUAL.md` §6 (`export-identity`, `server-install`) y §10–12.

## 6. Código que lee su propio código fuente en tiempo de ejecución

Algunas aplicaciones leen su propio PHP **como texto** en tiempo de ejecución, no solo lo ejecutan. El
cifrado sustituye ese texto por un stub cifrado, así que esos mecanismos dejan de funcionar aunque el
código siga ejecutándose. Dos patrones vistos en CMS reales:

- **Mapas de clases / cachés generados** tokenizando el código fuente (p. ej. el `class_index.php` de
  PrestaShop, creado con `token_get_all()` sobre cada fichero). Solución: **genera el artefacto a
  partir del árbol en claro y despliégalo** junto al código cifrado, para que la aplicación lea el mapa
  en lugar de volver a analizar el código. Es la misma idea que distribuir cualquier caché pregenerada.
- **Lectores de anotaciones que analizan las sentencias `use` del código fuente** (p. ej. las
  anotaciones de Doctrine ORM como `@ORM\Table`). No pueden leerse de un fichero cifrado. Solución:
  excluye del cifrado las clases anotadas, o usa una versión que declare los metadatos con **atributos
  de PHP 8** (`#[ORM\Table]`), que se leen mediante reflexión y sobreviven al cifrado.

De forma más general: la reflexión sobre una clase cifrada funciona (los metadatos de métodos,
propiedades y atributos viven en el op_array compilado), pero no funciona nada que vuelva a abrir el
fichero `.php` para leer su texto. Cuando una aplicación depende de esto último, excluye esos ficheros
concretos o pregenera lo que producen.

**Encuéntralos automáticamente:** `envelock preflight --source <dir>` analiza el árbol (en solo
lectura) y lista cada fichero que coincide con estos patrones, cada uno con su solución. Ejecútalo
antes de empaquetar cualquier código de terceros o de un framework; usa `--strict` para que una
compilación de CI falle ante cualquier hallazgo.

## 7. Anotaciones de Doctrine / Symfony

El lector de anotaciones de Doctrine resuelve `@ORM\Table` (y similares) tokenizando las sentencias
`use` del fichero, que un fichero cifrado ya no expone — de ahí
`The annotation "@..." in class ... was never imported`. Hay dos formas de que siga funcionando,
**ambas validadas contra `doctrine/annotations` con la entidad cifrada, y ninguna expone el código
fuente**:

- **Atributos de PHP 8 (recomendado).** Declara el mapeo con `#[ORM\Table]` en lugar de
  `/** @ORM\Table */`. Los atributos se leen mediante reflexión desde la clase compilada, que
  sobrevive al cifrado — y el propio Doctrine los recomienda ("a native replacement for annotations").
  Verificado: un atributo en una clase cifrada se lee correctamente.
- **Caché de metadatos pregenerada (para código que no puedes cambiar).** Precalienta los metadatos en
  una compilación EN CLARO (`php bin/console cache:warmup`, o el `PsrCachedReader` de Doctrine / la
  caché de metadatos del ORM) y distribuye esa caché junto al código cifrado, en modo **no debug**
  para que el lector no vuelva a comprobar el fichero contra su marca de tiempo. Así, el lector
  responde desde la caché y nunca vuelve a abrir el `.php`. Verificado: con la caché rellenada
  previamente en claro, las anotaciones de una entidad cifrada se leen correctamente; **sin la caché,
  la misma entidad cifrada falla** — prueba de que lo que se lee es la caché, no el código fuente. En
  cualquier caso, esta es la configuración estándar de producción para Symfony/Doctrine.

Lo que NO hay que hacer: dejar los docblocks legibles dentro del paquete cifrado para que el lector
pueda analizarlos — eso expone parte del código fuente y anula la protección. Saca siempre los
metadatos FUERA del código fuente (atributos o caché); nunca distribuyas código fuente cifrado a
medias.

**La opción robusta, de doble seguridad: excluir del cifrado las clases de entidad anotadas.** Puede
que la caché de metadatos del contenedor compilado no cubra *todas* las lecturas de anotaciones en
tiempo de ejecución — una entidad leída de forma diferida por un servicio o un presenter aún puede
hacer que el lector actúe sobre el fichero real. Las clases de entidad son estructura (columnas,
getters/setters), no lógica de negocio, así que excluirlas cuesta poca protección. **Validado en
PrestaShop 9 (paquete completo, cifrado):** dejar solo `var/` en claro dejó vacío el bloque de
productos destacados — el presenter de productos lee `@ORM` en `FeatureFlag` en tiempo de ejecución,
algo que la caché del contenedor no cubría, y el hook se tragó la excepción. Dejar `var/` en claro
**y** excluir los 33 ficheros de entidad con `@ORM` (`src/.../Entity/*`) hizo que la tienda cifrada se
mostrara idéntica a la referencia (189 productos; las diferencias restantes son solo hashes de caché y
marcas de tiempo). `preflight` lista exactamente esos ficheros que hay que excluir.

## Drupal en bytecode (validado de principio a fin)

El árbol completo de Drupal 11 funciona empaquetado con `--bytecode`, y se muestra idéntico byte a
byte a la referencia en claro. Dos puntos específicos de Drupal:

- **Excluye el directorio escribible del sitio con un glob, no con una ruta sin más.** `--exclude`
  compara cada ruta relativa con `fnmatch`, así que `--exclude sites/default` no coincide con nada —
  usa `--exclude 'sites/default/*'`. Así, `settings.php` (configuración) y `sites/default/files/` (los
  datos de SQLite/MySQL, las plantillas Twig compiladas y el contenedor de servicios) quedan fuera del
  paquete, de modo que siguen en claro y con permisos de escritura.
- **El empaquetador no copia los recursos.** Como en §1, copia tú mismo con rsync los recursos que no
  son PHP (y los `.twig`/`.yml` de Drupal) a la raíz de despliegue, excluyendo las extensiones que
  contienen PHP para no sobrescribir los ficheros cifrados:
  `--exclude='*.php' --exclude='*.module' --exclude='*.inc' --exclude='*.install' --exclude='*.theme' --exclude='*.engine' --exclude='*.profile'`.
  Pasa esas mismas extensiones al empaquetador con `--php-ext` para que se cifren. Después, copia
  `sites/default` en claro.

Drupal declara los plugins con atributos de PHP 8 y carga las clases automáticamente mediante
Composer PSR-4, así que no tiene el problema de las anotaciones que tokenizan el código fuente.
`--include-protection` puede quedarse activado: solo rechaza que un fichero en claro incluya uno
protegido, no que el código protegido incluya el PHP en claro que genera Drupal (Twig compilado, el
contenedor). Consulta la pasada 25 de `docs/AUDITORIA.md`.

## Magento 2.4 (medido: el núcleo completo, tres perfiles)

Medido una vez el 2026-11-19, como los cuatro CMS de más abajo, en los runners de GitHub con un
workflow desechable: Magento Open Source 2.4.8 instalado desde su versión publicada en git con Composer
(sin claves de Adobe), PHP 8.4 en su servidor integrado con el `phpserver/router.php` del propio
Magento, MariaDB 11.4 y OpenSearch 2.19, modo por defecto y la caché de página completa desactivada,
para que cada sonda genere su página a través del código protegido.

- **Qué se empaquetó:** el núcleo completo — `app/code`, `lib/internal`, los scripts de entrada
  (`pub/index.php`, `pub/static.php`, `pub/get.php`, `bin/magento`, `phpserver/router.php`) y todas
  las plantillas `.phtml` (PHP que Magento carga con `include`; `pack` cifra `.phtml` por defecto), sin
  las carpetas `Test/` de los módulos: 14 138 ficheros, 42.7 MB. `vendor/` se queda en claro.
  `generated/` y todas las cachés se borraron antes de la ejecución protegida, así que Magento
  regeneró sus interceptores, factorías y proxies a partir de las clases protegidas.
- **Resultado: 15 de 15 idénticas en cada uno de los tres perfiles** — solo cifrado, `--bytecode` (sin
  distribuir código fuente PHP) y lo que `envelock recommend` activa para este árbol
  (`--encode-strings --obfuscate --obfuscate-flow --obfuscate-methods --no-ffi --no-prepend`). Las
  sondas: la página de inicio, el inicio de sesión y la creación de cuenta de cliente, el carrito, una
  búsqueda en el catálogo (OpenSearch), el formulario de contacto, la página 404, la página de inicio
  de sesión del administrador, REST (la moneda, un país, crear un carrito de invitado), GraphQL, y
  `bin/magento --version`, `module:status` y `cache:status`. Se comparan el estado, el cuerpo completo
  y las cabeceras tras enmascarar solo lo que Magento cambia en cada petición incluso sin proteger: la
  form key y los valores de las cookies, los nonces de CSP, sus ids de elemento aleatorios
  (`id="idQ8Zu4JfG"`), la URL key y la form key del administrador, el sello de versión del contenido
  estático, la marca de tiempo del captcha y la hora del servidor que imprime.
- **Qué eligió `recommend`, y por qué.** Dejó desactivados `--strip-comments` y `--compact` (Magento
  lee docblocks en tiempo de ejecución), `--sealed` (las plantillas usan `eval()`),
  `--include-protection` (`bin/magento` no tiene extensión `.php` y se queda en claro) y `--bytecode`,
  manteniendo en claro dos ficheros del framework que leen su propio código fuente
  (`lib/internal/Magento/Framework/App/DeploymentConfig/CommentParser.php` y
  `.../Framework/Code/Reader/NamespaceResolver.php`). El perfil de bytecode, que también empaqueta esos
  dos ficheros, fue idéntico en estas sondas; recommend es conservador porque sus rutas de lectura del
  código fuente no están entre ellas.
- **Velocidad.** Por petición, ambos lados sin OPcache (los ficheros protegidos nunca se guardan en su
  caché, y la referencia sin proteger también se ejecutó sin él): bytecode tan rápido como la tienda
  sin proteger, solo cifrado alrededor de un 20 % más lento y el conjunto de recommend alrededor de un
  28 % más lento (página de inicio: 0.26–0.28 s sin proteger; 0.27 s con bytecode, 0.32 s solo cifrado,
  0.36 s con ofuscación). Frente a una tienda sin proteger CON OPcache, la diferencia es mayor. El
  empaquetado tardó 16–23 s.
- **No medido:** el modo producción (`setup:di:compile`, que lee ficheros PHP como texto para encontrar
  clases, y `setup:static-content:deploy`), PHP-FPM y Varnish, los datos de ejemplo, un checkout
  completo y una sola extensión protegida bajo `app/code` — el caso habitual de un proveedor de
  extensiones, más pequeño que el núcleo completo.
- **Receta:** empaqueta la carpeta de tu módulo bajo `app/code` (sus `.php` y `.phtml`), deja `vendor/`
  en claro, despliega, borra `generated/` para que Magento lo regenere a partir de tus clases
  protegidas, y ejecuta primero `envelock recommend` sobre el módulo.

## CodeIgniter 4 (medido)

Medido una vez el 2026-11-19, como los cuatro CMS de más abajo, en los runners de GitHub: CodeIgniter
4.7.6 (`codeigniter4/appstarter`) con una pequeña aplicación de prueba (un servicio de
`Config\Services`, un Model sobre SQLite, una validación que responde 422, un atributo de PHP 8 leído
mediante reflexión y un 404), con su propio código empaquetado como bytecode con
`--encode-strings --obfuscate --strip-comments --compact`, servida en modo producción y comparada
petición a petición con la aplicación sin proteger. `vendor/` y `writable/` se quedan en claro.

- **Deja `app/Config/Filters.php` en claro.** CodeIgniter encuentra la clase de un `Config/Filters.php`
  leyendo el fichero y tokenizándolo (`FileLocator::getClassname`, al que llama el descubrimiento de
  filtros en cada petición, activado por defecto). En un fichero cifrado no encuentra ninguna clase,
  toma la configuración de filtros de la propia aplicación por la de un módulo y la carga con `include`
  por segunda vez: todas las peticiones mueren con `Cannot redeclare class Config\Filters` (medido). El
  fichero es configuración; déjalo en claro, o desactiva el descubrimiento de filtros en
  `app/Config/Modules.php` (está obsoleto desde la 4.4.2 en favor de los Registrars).
- **El mismo lector** lo usan las migraciones (`spark migrate`) y el buscador de controladores de
  `spark routes`: deja `app/Database/Migrations/` en claro si las migraciones se ejecutan en el
  servidor (leído en el código de CodeIgniter, no medido).
- Con ese único fichero en claro, todas las sondas son idénticas a la aplicación sin proteger: estado,
  cuerpo completo y cabeceras.

## Opciones de ofuscación / endurecimiento (hardening) frente a CMS reales (medido)

Qué opciones de empaquetado mantienen idéntica la salida de un CMS real, verificado empaquetando la
aplicación completa, sirviéndola a través del loader de producción y comparando la página de inicio
generada con la referencia en claro (✅ = idéntica byte a byte; ❌ = se rompe). El cifrado + bytecode +
el manifiesto firmado están siempre activos y siempre pasan; esta tabla trata solo de los flags
OPCIONALES de ofuscación/endurecimiento.

| Opción (flag) | Drupal 11 | WordPress | Joomla 5 | PrestaShop 9 |
|---|---|---|---|---|
| Eliminar comentarios `--strip-comments` | ✅ | ✅ | ✅ | ❌ docblocks (ver más abajo) |
| Compactar `--compact` | ✅ | ✅ | ✅ | ❌ docblocks (ver más abajo) |
| Codificar cadenas `--encode-strings` | ✅ | ✅ | ✅ | ✅ |
| Ofuscar variables locales `--obfuscate` | ✅ | ✅ | ✅ | ✅ |
| Ofuscar el flujo `--obfuscate-flow` | ✅ | ✅ | ✅ | ✅ |
| Renombrar métodos privados `--obfuscate-methods` | ✅ | ✅ | ✅ | ✅ |
| Protección de include `--include-protection` | ✅ | ✅ | ✅ | ✅ |
| Rechazar FFI/dl `--no-ffi` | ✅ | ✅ | ✅ | ✅ |
| Rechazar auto_prepend/append `--no-prepend` | ✅ | ✅ | ✅ | ✅ |
| Renombrar PROPIEDADES privadas `--obfuscate-properties` | ❌ HTTP 500 | ⚠️ inicio OK, inseguro en otras partes | ❌ HTTP 500 | ❌ HTTP 500 |
| Árbol sellado `--sealed` | ✅ con `sealed_cleartext` | ❌ eval en tiempo de ejecución | ✅ con `sealed_cleartext` | ❌ eval en tiempo de ejecución |
| Bóveda de literales `--vault-strings` | ⏱️ impracticable con 13.6 k ficheros | ✅ idéntica (medido de nuevo, ver abajo), ~20 % más lenta | — no medido | — no medido |

Los cuatro CMS se **midieron** (aplicación completa empaquetada, servida a través del loader de
producción, página de inicio comparada byte a byte con la referencia en claro tras normalizar los
tokens de cada petición — tokens CSRF, cache-busters de recursos, ids aleatorios de widgets). La
predicción anterior de que PrestaShop se comportaría igual que Drupal estaba **equivocada en dos
flags** y se ha corregido arriba: PrestaShop se rompe con `--strip-comments`/`--compact`.

Notas de las ejecuciones:

- **PrestaShop y `--strip-comments` / `--compact`: incompatibles.** La capa de presentación del
  front-office de PrestaShop (`src/Adapter/Presenter/AbstractLazyArray.php`, la clase base de los
  presenters de producto, carrito y pedido) lee los **docblocks de sus propios métodos en tiempo de
  ejecución** mediante `getDocComment()` para encontrar la anotación `@arrayAccess`, que marca qué
  métodos exponen claves de array. El cifrado simple conserva los docblocks, así que el paquete base se
  muestra idéntico — pero `--strip-comments` y `--compact` eliminan físicamente los docblocks, así que
  `@arrayAccess` desaparece, los presenters no exponen nada y los datos de producto desaparecen sin
  avisar (HTTP 200 con la sección de productos destacados simplemente ausente — sin ningún error). Es
  la misma clase de autointrospección que un mapa de clases tokenizado o una cabecera de fichero de
  WordPress. `envelock preflight` detecta ahora `getDocComment()` (categoría `reads-own-docblock`) y
  `pack` muestra un WARNING activo cuando `--strip-comments`/`--compact` se combina con un árbol que lo
  contiene. Solución: quita esos dos flags en PrestaShop (el resto del conjunto seguro sigue siendo
  válido), o excluye con `--exclude` los ficheros de los presenters.
- **`--include-protection` es compatible** (esto corrige indicaciones anteriores). Solo rechaza que un
  fichero *en claro* incluya uno *protegido*; NO rechaza que el código protegido incluya el PHP en
  claro que estos CMS generan en tiempo de ejecución (caché de Twig/Smarty, el contenedor de
  servicios).
- **`--sealed` y la lista de permitidos `envelock.sealed_cleartext`.** Por defecto, sealed rechaza todo
  `.php` en claro **y** todo `eval()` bajo el árbol. La directiva **`envelock.sealed_cleartext`**
  (prefijos de ruta absolutos separados por `PATH_SEPARATOR`) vuelve a permitir `.php` en claro bajo
  los directorios indicados — el fichero de configuración de la aplicación y las carpetas en las que
  escribe PHP generado — mientras que cualquier otro fichero en claro se sigue rechazando.
  Deliberadamente **no** relaja el rechazo de `eval()`: `eval()` es el vector principal que sealed
  existe para bloquear. Consecuencia, todo medido:
  - **Drupal ✅** y **Joomla ✅** con sealed y la lista de permitidos — solo *escriben PHP de caché en
    claro* (Twig/contenedor; `cache/` y `tmp/` de Joomla), no hacen `eval()` en la ruta del front.
    Drupal: `envelock.sealed_cleartext=/var/www/app/sites/default`. Joomla: el fichero de configuración
    más `cache`, `tmp`, `administrator`.
  - **PrestaShop ❌** — su autoloader de Composer/PrestaShop hace `eval()` de stubs de clases
    (`vendor/prestashop/autoload/src/Autoloader.php`), algo que la lista de permitidos no puede ni debe
    cubrir.
  - **WordPress ❌** — eval en tiempo de ejecución.
  Incluye solo directorios en los que escribe la propia aplicación, y haz que las subidas no confiables
  no sean ejecutables en el servidor web, ya que un `.php` dejado en un directorio permitido se
  ejecutaría. Si no necesitas sealed, `--include-protection` ya da la mayor parte del beneficio sin
  nada de esto.
- **`--obfuscate` (variables locales) es seguro incluso en WordPress**, a pesar del uso intensivo que
  hace WordPress de `compact()`/`extract()`: el ofuscador los detecta (y también
  `get_defined_vars`/`parse_str`/las variables variables) y deja esos ámbitos sin tocar.
- **`--obfuscate-properties` sigue siendo de ALTO RIESGO — ❌ en todos los CMS probados.** Rompe el
  autoloader de Composer (a propiedades privadas de `ClassLoader` como `$prefixLengthsPsr4` se accede
  por nombre mediante `Closure::bind`, así que renombrarlas vacía el mapa PSR-4 y las clases dejan de
  cargarse: `Class … not found`, HTTP 500 en Drupal, Joomla y PrestaShop) y la deserialización de
  objetos en caché de Drupal. WordPress muestra su página de inicio, pero es inseguro en otras partes.
  Déjalo desactivado en un CMS.
- **`--vault-strings` es impracticable en un árbol muy grande** (no terminó con los 13.6 k ficheros de
  Drupal en >10 min; desde la versión siguiente a la 1.2.0 solo se reescriben y se vuelven a comprobar
  los ficheros que fallan, varios a la vez — unas 3,5 veces más rápido en un árbol de prueba de 300
  ficheros, sin volver a medir en Drupal). En WordPress pareció al principio que rompía la salida;
  medido de nuevo el 2026-12-01 (WordPress 7.1.5, con los patrones del tema en claro como se explica
  abajo, la versión siguiente a la 1.2.0) diez páginas salen idénticas byte a byte a las del código en
  claro, y cada petición tarda alrededor de un 20 % más que el mismo paquete sin la bóveda. La rotura
  anterior eran los patrones del tema de bloques, que fallan también sin la bóveda. Sigue siendo una
  capa lenta y opcional: prueba el paquete y mide antes de usarla en una aplicación entera.

**Conjunto seguro universal (los cuatro CMS, idéntico byte a byte):** cifrado + bytecode + manifiesto
firmado + `--encode-strings` + `--obfuscate` + `--obfuscate-flow` + `--obfuscate-methods` +
`--include-protection` + `--no-ffi` + `--no-prepend`. Drupal, WordPress y Joomla toleran además
`--strip-comments` + `--compact`; PrestaShop no (anotaciones en docblocks, arriba). Joomla tolera
además `--sealed` con la lista de permitidos; combinado con todo el conjunto, fue idéntico byte a
byte. En Laravel y Symfony (código propio empaquetado, `vendor/` en claro; Windows 11, PHP 8.4,
2026-11-10) el conjunto que funciona es cifrado + bytecode +
`--encode-strings --obfuscate --obfuscate-flow --obfuscate-methods --strip-comments --compact --no-ffi --no-prepend`
— todas las rutas web y la consola coinciden con la aplicación sin proteger — pero **no**
`--include-protection`, porque sus scripts de consola (`artisan`, `bin/console`) no tienen extensión
`.php` y se quedan en claro — y, con `vendor/` en claro, porque un manejador de excepciones o de
apagado registrado desde `vendor/` se rechazaría al cargar una de las clases protegidas (auditoría
externa 2026-11-12, H-03). `--no-ffi` necesita `enable_dl = Off` en php.ini (ver la tabla más abajo).

## Elegir opciones: compromisos y cuándo usar cada una

Todas las opciones de aquí son **opcionales y están desactivadas por defecto**; el cifrado, la firma
Ed25519 y (por defecto) el manifiesto firmado están siempre activos. Piensa en dos ejes
independientes:

- **Confidencialidad / anti-root** — lo difícil que es recuperar el original una vez que se ejecuta en
  el servidor (`--bytecode`, `--sealed`, `--no-ffi`, `--include-protection`, `--vault-strings`).
  Ninguna de ellas derrota a un root decidido en la máquina — ese límite es inherente a ejecutar en
  una máquina que controla el adversario —; lo que hacen es aumentar el coste.
- **Ofuscación / legibilidad** — lo ilegible que es el código *si* alguien llega a recuperarlo
  (`--strip-comments`, `--compact`, `--encode-strings`, `--obfuscate`, `--obfuscate-flow`,
  `--obfuscate-methods`, `--obfuscate-properties`).

El coste que pagas está en **fiabilidad, compatibilidad y (a veces) velocidad de ejecución**. La regla
de oro: **cuanto más agresivo es el flag, más debes probar la aplicación empaquetada como si fuera una
versión real** — algunos de ellos pueden romper una aplicación en silencio (HTTP 200, salida
incorrecta), no de forma visible. Ejecuta primero `envelock preflight`; señala los patrones de
autointrospección que rompen los flags agresivos.

### Perfiles recomendados

- **Máxima protección (código que controlas de principio a fin, servidores propios):** `--bytecode` +
  el conjunto completo de ofuscación
  (`--strip-comments --compact --encode-strings --obfuscate --obfuscate-flow --obfuscate-flatten --obfuscate-methods`) +
  `--include-protection --no-ffi --no-prepend --sealed` (con `envelock.sealed_cleartext` para las rutas
  en las que escribe la aplicación). Así no queda código fuente en memoria y se rechazan el código en
  claro inyectado y eval. Prueba a fondo; quita `--sealed`/`--strip-comments`/`--compact` según las
  notas sobre CMS de arriba cuando no sean aplicables.
- **Equilibrado (la mayoría de aplicaciones, CMS incluidos):** cifrado + `--bytecode` + el conjunto
  seguro universal
  (`--encode-strings --obfuscate --obfuscate-flow --obfuscate-methods --include-protection --no-ffi --no-prepend`).
  Idéntico byte a byte en los cuatro CMS. Este es el punto óptimo: fuerte y de bajo riesgo. Para una
  aplicación de framework cuyo script de consola no tiene extensión `.php` (Laravel, Symfony), omite
  `--include-protection` — `envelock recommend` lo hace por ti.
- **Mínimo / primer despliegue:** solo cifrado + manifiesto firmado. Todo sigue siendo privado para tu
  clave; añade las capas de arriba una vez confirmado que el paquete básico funciona.

### Referencia por opción

| Opción | Qué te aporta | Coste / riesgo | Úsala cuando | Evítala cuando |
|---|---|---|---|---|
| **`--bytecode`** | Distribuye op_arrays compilados, no texto fuente: el código fuente nunca llega a `zend_compile_file`, así que no hay código fuente descifrado en memoria que volcar. La mayor ganancia anti-root por sí sola. | Ya no es más lento en caliente: medido con el loader publicado de la 1.2.0, 234.1 µs/fichero frente a 282.7 con un paquete cifrado por defecto (PHP 8.4, ficheros de 19 KB); en una CPU sin instrucciones SHA la primera petición de cada worker es más lenta (`docs/RENDIMIENTO.md`) — elígelo por la protección, no por la velocidad; la imagen está ligada a la compilación exacta de PHP y a la ruta de despliegue (`--deploy-root`); incompatible con `--vault-strings`; en un servidor que confía en más de un desarrollador se rechaza salvo que `envelock.allow_bytecode=1` (el valor por defecto `"auto"` solo permite bytecode en servidores con un único desarrollador; C-16). | Quieres la máxima confidencialidad y controlas la versión de PHP del servidor. | La compilación/versión de PHP del servidor no es fija, o no puedes compilar en la ruta de despliegue. |
| **`--include-protection`** | Un fichero protegido se niega a ejecutarse si un fichero *en claro* intenta incluirlo — impide que un script cargador plantado traiga tu código a un ámbito legible. | Prácticamente ninguno en los cuatro CMS (compatible según lo medido). Depende del orden: todos los puntos de entrada deben estar protegidos. `pack` solo cifra ficheros con extensión PHP, así que un script de consola sin ella (`artisan`, `bin/console`) se queda en claro y sus comandos se rechazan (medido en Laravel: `php artisan route:list` → "it can only be loaded by its own application"); `recommend` la desactiva en esos proyectos. | Todos los puntos de entrada (web y consola) están protegidos. | La aplicación tiene puntos de entrada de consola sin extensión `.php`. |
| **`--no-ffi`** | Falla en cerrado si FFI o `dl()` son alcanzables, para que el código del propio proceso no pueda cargar un shim de C para leer memoria descifrada. | Ninguno en los CMS, **pero exige un requisito en php.ini**: `enable_dl = Off` (el valor por defecto interno de PHP es On; las plantillas `php.ini-production`/`-development` lo ponen en Off) y FFI sin armar (`ffi.enable = 0` o sin extensión ffi; el `preload` por defecto de FFI lo arma en la CLI, y Debian/Ubuntu cargan FFI). Si no, todos los ficheros protegidos se niegan a cargarse (medido: 0 de 10 rutas de Laravel). | La aplicación no necesita ni FFI ni `dl()` (la mayoría no) y controlas el php.ini del servidor. | La aplicación usa FFI/`dl()` legítimamente, o el php.ini del servidor no lo configuras tú. |
| **`--no-prepend`** | Rechaza `auto_prepend_file`/`auto_append_file`, un punto de inyección clásico. | Ninguno medido; requiere que ambas directivas estén vacías en el servidor. | Casi siempre. | El despliegue depende de un bootstrap con auto-prepend (algunos agentes de seguridad/monitorización de hostings usan uno). |
| **`--sealed`** (+ `envelock.sealed_cleartext`) | Rechaza *todo* `.php` en claro bajo el árbol **y** `eval()` mientras está activo — cierra la vía de "dejar un script legible junto al código protegido" y la compilación de cadenas en tiempo de ejecución. La defensa más fuerte contra la inyección. | Rompe cualquier aplicación que ejecute PHP en claro generado por ella misma (cachés de plantillas/contenedor) o que use `eval()`; necesita la lista de permitidos `sealed_cleartext` para los directorios en los que escribe la aplicación, y nunca relaja el rechazo de `eval()`. Medido: Drupal/Joomla OK con la lista de permitidos; WordPress/PrestaShop ❌ (hacen `eval()`). | Todos los `.php` del árbol están protegidos y la aplicación no hace `eval()`. | La aplicación distribuye/escribe PHP en claro o depende de `eval()` (no lo fuerces). |
| **`--enforce-manifest`** (activado por defecto) | Inventario firmado de todos los ficheros; el loader falla en cerrado si se ha borrado un fichero protegido (p. ej. una comprobación de autenticación eliminada sin avisar). También activa la ruta rápida de arranque en frío (~5×) cuando el servidor confía en un único desarrollador. | Ninguno; activado por defecto (se desactiva con `--no-manifest`). | Siempre — despliega el paquete como una unidad. | Solo si distribuyes paquetes parciales a propósito. |
| **`--strip-comments`** | Elimina comentarios/docblocks — menos que leer si se recupera el código. | **Elimina docblocks que algún código lee en tiempo de ejecución** (`getDocComment()`, anotaciones en docblocks que analiza un lector de anotaciones). Puede romper en silencio. Conserva los números de línea. | Drupal, WordPress, Joomla y cualquier aplicación que no lea sus propios docblocks. | PrestaShop y cualquier aplicación con anotaciones en docblocks en tiempo de ejecución (`preflight` señala `reads-own-docblock`/`docblock-annotation`). |
| **`--compact`** | Reduce espacios en blanco/comentarios a un solo espacio — elimina la sangría y la estructura de líneas. | La misma advertencia sobre docblocks que `--strip-comments`; **no conserva los números de línea** (los errores indican la línea compactada). | No necesitas números de línea en producción y la aplicación supera la comprobación de docblocks. | PrestaShop (docblocks), o cuando necesitas números de línea exactos en los errores. |
| **`--encode-strings`** | Los literales de cadena pasan a ser escapes `\xNN` — oculta las cadenas legibles (URLs, mensajes, SQL) a un `strings`/grep casual. | Bajo; idéntico byte a byte en los cuatro CMS según lo medido. | Casi siempre — buena ganancia de ilegibilidad por poco coste. | No hay ningún motivo fuerte para evitarla. |
| **`--obfuscate`** (variables locales) | Renombra las variables locales con nombres cortos; la mejor reducción de legibilidad con el menor riesgo. Segura incluso en WordPress (se salta los ámbitos con `compact()`/`extract()`/variables variables). | Bajo; idéntico byte a byte en los cuatro CMS. Los avisos muestran nombres cortos. | Casi siempre. | No hay ningún motivo fuerte para evitarla. |
| **`--obfuscate-flow`** | Inserta ramas muertas tras predicados opacos siempre falsos — un ruido modesto en el flujo de control. | Bajo; idéntico byte a byte en los cuatro CMS. Es *modesta* (código muerto, no un verdadero aplanamiento), y lo decimos con franqueza. | Cuando quieres algo más de coste de análisis con un riesgo casi nulo. | Si esperas que derrote a un analista serio — por sí sola no lo hará. |
| **`--obfuscate-methods`** (privados) | Renombra los métodos **privados** con nombres cortos; conservadora (se salta el despacho dinámico, `__call` y los usos que parecen de reflexión). | Bajo; idéntico byte a byte en los cuatro CMS — pero una llamada dinámica que no pueda ver se rompería, así que prueba. | La mayoría de aplicaciones. | Una clase resuelve los nombres de sus propios métodos dinámicamente de formas que el análisis no puede ver. |
| **`--obfuscate-properties`** (privadas) | Renombra las propiedades **privadas** — evita que los nombres de las propiedades revelen la intención. | **ALTO RIESGO. ❌ en todos los CMS probados (HTTP 500).** Rompe el autoloader de Composer (a las propiedades privadas de `ClassLoader` se accede por nombre mediante `Closure::bind`) y todo lo que serializa objetos (sesiones, cachés, colas) — la forma serializada lleva los nombres antiguos. | Solo una aplicación autocontenida que puedas probar exhaustivamente y que nunca serialice los objetos afectados. | Cualquier CMS o framework que use el autoload de Composer o la serialización de objetos — es decir, casi todo. |
| **`--vault-strings`** | Saca los literales de cadena del op_array a una tabla cifrada que se descifra al usarlos — las cadenas ni siquiera están en la forma compilada. | Lenta en árboles muy grandes (no terminó con los 13.6 k ficheros de Drupal en >10 min antes de la versión siguiente a la 1.2.0), alrededor de un 20 % más por petición en WordPress (con la salida idéntica) e incompatible con `--bytecode`. +~15 ns por cada acceso a un literal. | Un módulo pequeño y muy usado donde unos pocos secretos no deben quedar en memoria como constantes simples del op_array. | Aplicaciones grandes completas / CMS, o junto con `--bytecode`. |

### Temas de bloques (FSE) de WordPress: deja sin cifrar los patrones del tema

Un **tema de bloques** de WordPress (FSE — el predeterminado desde Twenty Twenty-Two) registra sus
*patrones* de bloques desde `wp-content/themes/<theme>/patterns/*.php` leyendo el comentario de
cabecera de cada fichero (`Title:`, `Slug:`) con `get_file_data()` — es decir, desde el TEXTO del
fichero, exactamente igual que una anotación de Doctrine (§7). Si cifras esos ficheros, la cabecera
desaparece, así que los patrones nunca se registran y las plantillas FSE se muestran **vacías** (la
página devuelve HTTP 200 casi sin contenido y sin ningún error de PHP — fácil de pasar por alto).
Medido: la página de inicio de Twenty Twenty-Four cifrada pasó de 215 bloques a 10; excluir los
patrones la devolvió a 215, idéntica byte a byte a la versión en claro.

Solución: mantén en claro los ficheros de patrones. Exclúyelos del paquete y cópialos aparte como
recursos:

```bash
envelock pack ... --exclude 'wp-content/themes/*/patterns/*'
# después copia los ficheros de patrones en claro al despliegue (son PHP, así que tu rsync de recursos se los saltó):
#   cp -a src/wp-content/themes/<theme>/patterns/*.php deploy/wp-content/themes/<theme>/patterns/
```

No contienen lógica de negocio que merezca protegerse (solo el marcado de los bloques + una cabecera),
así que dejarlos en claro no cuesta nada. Envelock **no tiene condiciones por CMS** — protege cualquier
proyecto PHP de la misma forma —, así que no te señala estos ficheros; aplica la receta de arriba
cuando despliegues un tema de bloques. (`preflight` sí señala los casos *genéricos* que puede ver en el
propio código: un fichero leído como texto por un tokenizador, una anotación en un docblock o código
que lee su propio código fuente.) Los temas clásicos (no FSE) no necesitan esto.

## Lista de comprobación

- [ ] `.php` cifrados desplegados sobre una copia completa de la aplicación (recursos presentes).
- [ ] Fichero de configuración excluido del paquete; el real, colocado en el servidor.
- [ ] OPcache desactivado o el árbol protegido en la lista negra.
- [ ] Paquetes de bytecode compilados con `deploy_root` = la ruta real del servidor.
- [ ] `envelock.identity` instalado, `0600`, propiedad del usuario del proceso maestro de PHP.
- [ ] Zonas escribibles (subidas, caché) fuera del árbol protegido.
- [ ] Mapas de clases/cachés generados, pregenerados a partir del código en claro y desplegados.
- [ ] Lectores de anotaciones que tokenizan el código fuente resueltos (excluye esas clases o usa atributos de PHP 8).
- [ ] Doctrine/Symfony: atributos de PHP 8, o la caché de metadatos pregenerada desplegada en modo no debug.
- [ ] Doctrine con anotaciones: excluye también las clases de entidad con `@ORM` (`preflight` las lista) — puede
      que la caché del contenedor no cubra todas las lecturas en tiempo de ejecución.

Consulta las pasadas 19–25 de `docs/AUDITORIA.md` para ver las validaciones en las que se basa esta guía
(WordPress, Joomla y Drupal de principio a fin, tanto con cifrado del código fuente como en bytecode;
PrestaShop 9 cifrado de principio a fin con esta receta).
