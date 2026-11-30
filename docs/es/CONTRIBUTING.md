# Cómo contribuir

[English](../../CONTRIBUTING.md) · **Español** (traducción; si hay diferencias, prevalece el original en inglés)

Esta es una implementación de seguridad en fase de prototipo. Los cambios deben incluir un modelo de amenazas, tests de regresión y límites explícitos; no se aceptan afirmaciones de protección absoluta.

## Entorno

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.lock
python -m ruff check encoder tests scripts/demo_material.py
ENVELOCK_REQUIRE_NATIVE=1 python -m pytest -q tests
```

No uses identidades de producción en los tests. `scripts/demo_material.py` genera material reproducible públicamente. Para cambios en el parser en C, ejecuta también `scripts/audit-native.sh` y revisa sus logs. Anota las versiones de las herramientas y los objetivos realmente probados.

## Requisitos de un cambio

- Un fallo de seguridad debe tener un test de regresión siempre que sea posible.
- Revisa longitudes, enteros, desplazamientos (offsets), reserva/liberación de memoria, bailouts de Zend y limpieza de secretos.
- No introduzcas `eval`, criptografía casera, secretos universales de producción ni acceso a red en el loader.
- No cambies en silencio el formato, el AAD ni las firmas: versiónalos y documenta la compatibilidad.
- No trates la ofuscación, el anti-debug ni los permisos como una garantía frente a root.
- Ejecuta la matriz de PHP 8.2–8.6 y los sistemas afectados. Declara cualquier objetivo pendiente.
- Revisa los artefactos, no solo los tests: evita código fuente, cabeceras, PDB, contraseñas y logs privados.
- Actualiza el manual, el registro de cambios, los resultados y el modelo de amenazas, en inglés y en sus versiones en español (`README.es.md`, `docs/es/`).

No incluyas claves reales ni código fuente comercial en issues, pull requests o ejemplos. Para vulnerabilidades, usa el canal privado descrito en `SECURITY.md`.
