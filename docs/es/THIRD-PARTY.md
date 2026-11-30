# Código fuente de terceros

[English](../../third_party/README.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

La distribución completa incluye el código fuente de todas las bibliotecas externas que usa Envelock
y de CPython, para que el proyecto pueda auditarse y recompilarse sin descargar nada; la
distribución solo de código fuente (y el repositorio Git) solo lleva `php-parser/`. (Las
bibliotecas compiladas dentro del Python portátil —OpenSSL 3.5, SQLite, Tcl/Tk…— se referencian,
no se copian: consulta [prebuilt/README.md](PREBUILT.md#python-portátil-python).) Cómo compilarlas:
[docs/BUILDING.md](BUILDING.md). Sus formas compiladas están en [`prebuilt/`](PREBUILT.md).

| Carpeta | Qué es | La usa | Licencia |
|---|---|---|---|
| `cryptography-50.0.2/` | Biblioteca de criptografía para Python (Rust + Python) | encoder, asistente | Apache-2.0 OR BSD-3-Clause |
| `cryptography-50.0.2/vendor/` | los 32 crates de Rust que necesita cryptography (`cargo vendor --locked`) | compilación de cryptography | ver más abajo |
| `cffi-2.1.1/` | Interfaz de funciones externas en C para Python (incluye libffi para Windows) | cryptography | MIT-0 (libffi: MIT) |
| `pycparser-3.11/`, `pycparser-3.12/` | Parser de C usado por cffi (3.11 para Python 3.10, 3.12 para 3.11+) | cffi | BSD-3-Clause |
| `typing_extensions-4.16.0/` | adaptaciones de funcionalidades de typing para versiones anteriores (solo se necesitan en Python 3.10) | cryptography | PSF-2.0 |
| `openssl-4.0.3/` | OpenSSL, la versión incluida en las compilaciones oficiales de cryptography 50.0.2 | cryptography (estático). No es el del loader: los loaders de Linux y macOS llevan dentro OpenSSL 3.5.9, compilado desde su tarball oficial (SHA-256 comprobado), y las DLL de Windows usan el `libcrypto-3-x64.dll` del propio PHP (`libcrypto-4-x64.dll` con PHP 8.6) | Apache-2.0 |
| `cpython-3.13.15/` | CPython, el intérprete del Python portátil de `prebuilt/python/` (sus bibliotecas incluidas: consulta [prebuilt/README.md](PREBUILT.md#python-portátil-python)) | Python portátil | PSF-2.0 |
| `php-parser/` | Parser de AST de PHP (nikic/php-parser, serie v5) para el ofuscador de nombres/flujo del encoder | encoder (al empaquetar, objetivo O6) | BSD-3-Clause |

Las bibliotecas de Python son las versiones exactas fijadas en `requirements.lock`. Cada biblioteca
conserva sus propios ficheros de licencia en su carpeta; sus avisos de copyright se resumen en
[NOTICE](../../NOTICE).

Licencias de los crates de Rust (según el `Cargo.toml` de cada crate): MIT OR Apache-2.0 (23 crates,
entre ellos pyo3, syn, libc, cc), MIT (openssl-sys, pem), Apache-2.0 (openssl), BSD-3-Clause (asn1,
asn1_derive), Apache-2.0 OR MIT (portable-atomic), Apache-2.0 OR GPL-2.0-only (self_cell, usado bajo
Apache-2.0), Apache-2.0 WITH LLVM-exception (target-lexicon), (MIT OR Apache-2.0) AND Unicode-3.0
(unicode-ident).

## Origen e integridad

Cada carpeta es el archivo de código fuente oficial, extraído. SHA-256 de los archivos originales:

> `php-parser/` es la distribución original de nikic/php-parser (github.com/nikic/PHP-Parser),
> solo `lib/`, `LICENSE`, `composer.json` y `README.md`; cada fichero está enumerado byte a byte en
> `SHA256SUMS`. Fíjalo a una etiqueta concreta del proyecto original al preparar una versión.

| Archivo | SHA-256 | Origen |
|---|---|---|
| `cryptography-50.0.2.tar.gz` | `7b46165bb56eb4704e2eaaf86f3c940d19154535d9b0ca7d6d590b04060e00d5` | PyPI |
| `cffi-2.1.1.tar.gz` | `dd31f52ea1086513bb9df30f8fcee9b8918323ae067a3d5b78bc826a000712be` | PyPI |
| `pycparser-3.11.tar.gz` | `d875f09c3507d00e1aba0eecc6dcadc1352f30fff09dc6bff2f1c2935e97c2bc` | PyPI |
| `pycparser-3.12.tar.gz` | `f03387877eab82ce01bbdfd0ba7252ee55a90b1c708d5129e2ce915475cf1db6` | PyPI |
| `typing_extensions-4.16.0.tar.gz` | `dc983d19a509c94dba722ee6abd33940f7c05a89e243c47e907eb4db6f1a43e5` | PyPI |
| `openssl-4.0.3.tar.gz` | `325b5c806167c13b40b1ffeadfe0248197c00eccc4cf123ec1e28d2d2fd216d9` | releases de github.com/openssl/openssl (coincide con su `.sha256` publicado) |

`cpython-3.13.15/` es la etiqueta `v3.13.15` de github.com/python/cpython (commit
`4061bc4c35f7c26f25264666d4ba083b93d2f6f9`, 2026-08-05), exportada con `git archive`.

Los hashes de PyPI son los mismos que están fijados en `requirements.lock`. Para comprobar una
carpeta, descarga el archivo original, compara su SHA-256, extráelo y compáralo con `diff -r`: las
únicas diferencias deben ser las que se enumeran a continuación (git no guarda carpetas vacías, así
que las carpetas vacías de submódulos del archivo de OpenSSL, como `cloudflare-quiche/` o
`wycheproof/`, no aparecen en un clon).

**Byte a byte.** [`SHA256SUMS`](../../third_party/SHA256SUMS) enumera cada fichero de aquí con su
hash, y el control de publicación (`scripts/check_release.py`) rechaza cualquier fichero que falte
en él o que difiera de él: se detectan las salidas de compilación que queden en estas carpetas, un
fichero sustituido o una conversión de fin de línea. `.gitattributes` (`* -text`) impide que git
convierta los finales de línea, lo que de otro modo rompería las sumas de comprobación por fichero
que cargo guarda de los crates incluidos. Los binarios originales que se conservan aquí (objetos de
libffi para Windows en cffi, datos de prueba en el crate `vcpkg`) están cubiertos por la misma
lista.

## Cambios hechos para Envelock

La política de publicación de Envelock no nombra productos de inteligencia artificial, así que los
ficheros que lo hacen, y que no son necesarios para compilar, se eliminaron o editaron:

- `cryptography-50.0.2/`: eliminados dos ficheros para colaboradores con instrucciones para agentes
  de programación; eliminados sus dos nombres de la lista `[tool.check-sdist]` de `pyproject.toml`.
- `cryptography-50.0.2/vendor/pyo3/`: eliminado `README.md`, y su entrada en el
  `.cargo-checksum.json` de ese crate (para que cargo siga verificando todos los ficheros restantes).
- `openssl-4.0.3/`: eliminados `CHANGES.md` (notas de la versión) y `CONTRIBUTING.md`.
- `cpython-3.13.15/Lib/idlelib/News3.txt` (el registro de cambios de IDLE): el nombre de un producto
  de programación con IA sustituido por «an AI coding assistant» en 6 líneas de créditos. (Otras
  coincidencias de la misma palabra en CPython son nombres de personas en los créditos y se
  conservaron.)
- `cpython-3.13.15/`: su `.gitattributes` y cuatro ficheros `.gitignore` renombrados con el sufijo
  `.upstream` (harían que git convirtiera u omitiera ficheros de esta copia), y eliminados los tres
  enlaces simbólicos de `Misc/mypy/` (los recrea el `make_symlinks.py` que hay junto a ellos;
  los enlaces simbólicos no sobreviven a git en Windows).

Añadido:

- `cryptography-50.0.2/vendor/` (los crates, generados con `cargo vendor --locked` a partir del
  propio `Cargo.lock` del paquete) y `cryptography-50.0.2/.cargo/config.toml`, que indica a cargo
  esa carpeta y compila sin conexión.
- `.gitignore` y `.gitattributes` aquí y en `cryptography-50.0.2/vendor/` (conservar todos los ficheros,
  no convertir ninguno), `SHA256SUMS` y este README.

No se cambió nada del código de los programas.
