# Acerca de este archivo de código fuente

[English](../../ARCHIVE-NOTES.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Árbol de código fuente propio de Envelock 1.2.0, listo para subir a un servicio Git; supera el
control de publicación (`python scripts/check_release.py --require-complete`). Aquí `third_party/`
solo contiene el `php-parser` incluido en el repositorio (su `SHA256SUMS` enumera solo esos
ficheros), y `prebuilt/` solo su README: las fuentes originales (CPython, OpenSSL, cryptography,
cffi, …), los loaders y asistentes precompilados, los Python portátiles y los wheels para instalar
sin conexión van en el archivo completo, o se recompilan/descargan como explica `docs/BUILDING.md`.
En Linux, Windows y macOS (PHP 8.2–8.6) se compila el loader completo, incluida la capa de bytecode
(compilaciones NTS; las thread-safe solo ejecutan paquetes de código fuente); el workflow de release compila y prueba todos los loaders precompilados, también los de macOS. El loader también puede instalarse con PIE (`composer.json`,
`docs/HOSTING.md` §4.1). Consulta `TEST-STATUS.md`, `docs/PLATAFORMAS.md` y `docs/AUDITORIA.md`.
Este es el árbol de código fuente **1.2.0** de Envelock (PHP 8.6, un almacén por usuario de claves y
proyectos con contraseña maestra opcional y copias de seguridad, ficheros protegidos más rápidos, y las
correcciones de la auditoría interna del 2026-11-29), publicado el 2026-11-30 (etiqueta `1.2.0`); la primera versión, 1.0.0, se publicó el 2026-11-12 en
<https://github.com/miguelenred/envelock>.
