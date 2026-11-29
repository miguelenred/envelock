# Política de seguridad

[English](../../SECURITY.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

## Estado

Envelock 1.2.0 es un prototipo: no ha sido auditado de forma independiente y no se promete que esté libre de vulnerabilidades. La matriz de verificación efectiva está en `docs/VERIFICACION.md`; que el código esté pensado para una plataforma no equivale a un binario certificado para ella.

No se garantiza ocultar el código fuente a un administrador que controle el entorno de ejecución. Recuperar el código mediante un PHP modificado o extraer el secreto del binario son límites conocidos del modelo, no promesas de seguridad que puedan resolverse solo con AES.

Envelock se ofrece «tal cual» ("AS IS"), sin garantías y sin responsabilidad por lo que un tercero malintencionado pueda hacer con las aplicaciones, los servidores o los datos con los que se usa: consulta la [Exención de responsabilidad](../../README.es.md#exención-de-responsabilidad).

## Comunicar una vulnerabilidad

El repositorio es público (<https://github.com/miguelenred/envelock>). Comunica las vulnerabilidades **en privado** mediante el **Private Vulnerability Reporting** de GitHub en ese repositorio —la pestaña *Security*, *Report a vulnerability* (el mantenedor lo habilita en la configuración de seguridad del repositorio)— y **nunca en un issue público**.

Si no, usa un canal privado confirmado del mantenedor. No publiques secretos ni un exploit operativo en un issue abierto antes de coordinar la divulgación.

Incluye la versión, el sistema operativo, la arquitectura, PHP/ABI/TS, la configuración, el impacto, unos pasos mínimos reproducibles y, si es posible, una prueba que use claves públicas de demostración. No adjuntes nunca identidades privadas ni código fuente de clientes.

## Operación

Mantén PHP, OpenSSL y las dependencias actualizados, restringe los permisos, aísla a los clientes y protege la máquina de empaquetado. Consulta `docs/SEGURIDAD.md`, `docs/AUDITORIA.md` y `docs/MANUAL.md` antes de confiar en él en producción.
