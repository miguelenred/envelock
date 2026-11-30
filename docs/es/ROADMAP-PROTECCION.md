# Envelock — hoja de ruta de la protección del código fuente

[English](../../ROADMAP-PROTECCION.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Objetivo: elevar todo lo posible el coste de leer o extraer el código fuente PHP protegido mientras
la aplicación sigue funcionando sin cambios en un servidor web real. La fiabilidad forma parte de la
fortaleza, no es un freno: un protector que rompe la aplicación no protege nada.

> **Nota sobre la versión.** La arquitectura anti-root que esta hoja de ruta llama «2.0» es el
> **nombre en clave** interno del trabajo, no un número de versión publicada. Se incluyó en la
> primera versión de Envelock, la 1.0.0 (2026-11-12), y forma parte de la actual versión **1.2.0**
> (toda ella opcional y desactivada por defecto). En todo este fichero, «2.0» significa ese nombre
> en clave.

**Modelo de amenazas honesto.** Envelock no derrota por completo al administrador/root del servidor
que ejecuta la aplicación: con control total, root aún puede leer la memoria del proceso. Ninguna
herramienta de este tipo (incluidos los encoders comerciales maduros) lo derrota tampoco: también se
descompilan. «Máxima protección» significa aquí llevar al atacante de «volcar y hacer `cat` en
minutos» a «derrotar el bytecode + la ofuscación», algo incompleto y caro, sin romper nunca la
aplicación.

## 1.0 — la versión recomendada

La línea 1.0 es el cifrado de código fuente más fuerte de su categoría y es la versión recomendada
para su publicación: claves asimétricas por servidor (ningún loader universal con un secreto
global), cifrado del contenido con AES-256-GCM, envoltura de clave con X25519+HKDF, firma Ed25519
verificada antes de cualquier operación con claves, y una pila de protecciones opcionales:
eliminación de comentarios, compactación, codificación de literales de cadena, ofuscación de
símbolos locales/privados, ofuscación de flujo conservadora, la bóveda de literales en C
(`--vault-strings`), protección de includes, `--no-prepend`, `--no-ffi`, modo sellado (`--sealed`) y
un manifiesto firmado que se exige en el despliegue (`verify`) y en tiempo de ejecución
(`--enforce-manifest`). Se reprodujeron y corrigieron tres auditorías externas (consulta
`docs/AUDITORIA.md`). Todas las capacidades son opcionales y están desactivadas por defecto, salvo el
manifiesto firmado de tiempo de ejecución, que `pack` escribe por defecto (`--no-manifest` lo
desactiva); un paquete de código fuente de la 1.0 sigue funcionando con la 2.0.

## 2.0 — arquitectura anti-root (en desarrollo)

La línea 2.0 elimina el *código fuente* PHP descifrado del paquete y de la memoria del proceso.
Objetivos y estado actual:

| # | Objetivo | Estado |
|---|-----------|--------|
| O1 | Precompilar a un `zend_op_array` serializado y distribuirlo cifrado y firmado en lugar del código fuente (`--bytecode`). Ligado a la compilación exacta de PHP (una identidad de bytecode de Envelock —versión de PHP, ID de compilación de Zend, disposición de datos, tipo de VM— que falla en cerrado (fail-closed); sustituyó a `zend_system_id`, que difiere entre la CLI y el FPM de una misma compilación). Capa por versión en `extension/opcache/<ver>/`, opcional. | Hecho; capas por versión para 8.2–8.6; ida y vuelta verificada en Linux. Combinación AST→bytecode verificada en 8.3.6. |
| O2 | `memfd_secret` (Linux ≥5.14) para texto en claro transitorio y claves; `mlock`+`MADV_DONTDUMP` como alternativa. | Hecho. |
| O3 | Autocomprobación anti-reenganche (`compile_file` propio intacto, `zend_ast_process`/`TracerPid` ajenos), modo paranoico opcional. | Hecho. |
| O4 | Mini-VM de opcodes para funciones marcadas. | **Experimental / solo de laboratorio**, tras `--unsafe-vm-laboratory`; no forma parte de la recomendación para producción. |
| O5 | Instalación de la identidad con propietario root (`identity.bin` `0400 root:root`, `server-install`). | Hecho. |
| O6 | Ofuscación global del AST (clases/métodos/propiedades/funciones) dentro de un perímetro cerrado con una lista de permitidos; el renombrado público solo si se activa. | Hecho; fuzzer diferencial con 0 divergencias. |
| O7 | Bóveda de literales de cadena cifrada en reposo dentro del texto en claro, descifrada en cada acceso. | Hecho (bit 7 del formato). |
| O8 | Licencias de despliegue (caducidad, dominio, IP, huella de la máquina) con hora de confianza en línea verificada. | Hecho. |
| O9 | Caché de opcodes en RAM por worker. | **Descartado por motivos de seguridad**: revertiría la garantía de que «nada descifrado persiste entre peticiones». O1 es, en su lugar, la respuesta al rendimiento. |
| O10 | Distribución estática en un solo binario (loader + aplicación). | La mitad del loader está hecha; la compilación estática de PHP y el envoltorio de binario único se producen en la CI. |
| O11 | Validación real de extremo a extremo con Laravel y Symfony (proteger solo el código propio; mantener `vendor/` y las cachés de ejecución fuera del árbol sellado). | Empaquetado demostrado en una aplicación Laravel real (526 ficheros, 0 en claro); el arranque y comparación se ejecuta en la CI. **WordPress** (2086 ficheros) y **Joomla** (5902 ficheros) validados de extremo a extremo, tanto con cifrado del código fuente como con bytecode, idénticos byte a byte a la referencia; esto sacó a la luz y permitió corregir el fallo de armado de autoglobals del bytecode. **Drupal 11** (13641 ficheros) validado de extremo a extremo **tanto con cifrado del código fuente como con bytecode**, idéntico byte a byte (usa atributos de PHP 8, sin problema de anotaciones; la caída de la emisión de bytecode del árbol completo era el fallo de dimensionado de la arena, corregido en la Pasada 25). **PrestaShop 9** (34138 ficheros) validado cifrado de extremo a extremo con la receta de `docs/DEPLOYING-APPS.md` §7 (vaciar `var/` + excluir las entidades `@ORM`): se muestra idéntico a la referencia (189 productos); su **emisión** de bytecode se validó en el 100 % de los ficheros (la representación se infiere de los tres sitios validados con bytecode). Los cuatro CMS validados. La **matriz de opciones opcionales de ofuscación/endurecimiento ya está medida en los cuatro** (Pasada 29): Joomla 5.2.2 y PrestaShop 9 añadidos empíricamente; PrestaShop se rompe con `--strip-comments`/`--compact` (su `AbstractLazyArray` lee docblocks `@arrayAccess` en tiempo de ejecución, lo que ahora señala el detector `reads-own-docblock` de `preflight`); Joomla tolera el conjunto completo, incluido `--sealed` con la lista de permitidos; `--obfuscate-properties` rompe todos los CMS (autoloader de Composer). Consulta `docs/AUDITORIA.md`, Pasadas 19–29, y `docs/DEPLOYING-APPS.md`. |

## Limitaciones medidas (actuales)

- **Extracción por root.** O1 mantiene el *código fuente* descifrado fuera del paquete y de la
  memoria del proceso, lo que eleva notablemente el coste, pero root aún puede volcar el op_array
  deserializado, los literales y los datos de ejecución. Límite de diseño conocido; no resuelto.
- **Ofuscación.** El renombrado global del AST y la ofuscación de flujo conservadora están
  incluidos; el aplanamiento real del flujo de control y la mezcla de constantes están sin terminar,
  y la VM de opcodes (O4) es solo de laboratorio y no está endurecida para producción. Un analista
  competente aún puede recuperar la lógica, sobre todo a partir del bytecode.
- **Windows 2.0 — hecho (compilado y validado de forma nativa en Windows 11).** Los módulos nativos
  de la 2.0 y la capa de bytecode (O1) se portaron a la cadena de herramientas MSVC/Windows; las ocho
  DLL de PHP 8.2–8.5 se compilaron de forma nativa en Windows 11 x64 (VS Build Tools 2022) y pasaron
  allí `tests/test_native.py`, y desde la 1.2.0 las diez DLL (PHP 8.2–8.6, NTS y TS; 8.6 con Visual
  Studio 2026) se compilan y lo pasan en el workflow de publicación (`release.yml`) en los runners de
  GitHub (la capa de bytecode va en las compilaciones NTS; las TS son solo de código fuente). La 2.0
  de Linux está completa y probada; los loaders de macOS (Apple silicon) para PHP 8.2–8.6 los compila
  y los prueba la CI desde la 1.2.0, todavía no un Mac real.
- **OPcache.** Los ficheros protegidos se rechazan por defecto con la SHM de OPcache (falla en
  cerrado); la convivencia hay que activarla expresamente mediante `opcache.blacklist_filename`. El
  código descifrado nunca se guarda en caché entre peticiones, por diseño.

## Trabajo pendiente para cerrar la 2.0

- La combinación AST→bytecode en 8.2/8.5/8.6 y el arranque y comparación reales de Laravel/Symfony
  (O11): se ejecutan en la CI (aquí no hay tokenizer en esas compilaciones, y ejecutar código de
  aplicaciones descargado no es posible en el entorno aislado de desarrollo).
- Loaders precompilados para Linux ARM64: compilarlos, probarlos y publicarlos desde la CI como los
  21 loaders que `release.yml` ya compila para Linux x86-64, Windows x64 y macOS arm64.
- Ejecutar los loaders y el asistente de macOS en un Mac real (desde la 1.2.0 solo los compila y los
  prueba la CI; las DLL de Windows de PHP 8.2–8.5 también se validaron de forma nativa en Windows 11,
  las de 8.6, solo en la CI).
- Una auditoría externa acreditada del C/Zend y del empaquetado.

Consulta `docs/AUDITORIA.md` para el registro de revisiones por pasada y `docs/VERIFICACION.md` para
los recuentos medidos.
