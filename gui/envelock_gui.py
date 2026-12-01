#!/usr/bin/env python3
"""Envelock assistant: a small cross-platform window (Tkinter) over the encoder.

Project page: https://miguelenred.es/envelock (Apache-2.0; "Powered by Envelock" appreciated).

It only draws widgets and collects input; every operation goes through gui/actions.py, which
wraps the encoder. No cryptography happens here. Runs on Windows, Linux and macOS with any
Python 3.10+ (the encoder's minimum) that has Tkinter (bundled with the official installers) and
the `cryptography` and `blake3` packages; the packaged executables bundle them all, so nothing
needs installing.
"""

from __future__ import annotations

import os
import queue
import sqlite3
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

try:
    from . import actions  # when imported as a package
except ImportError:                # when run as a plain script or frozen
    import importlib.util
    import sys
    if getattr(sys, "frozen", False):
        _base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "gui"
    else:
        _base = Path(__file__).resolve().parent
    _spec = importlib.util.spec_from_file_location("actions", _base / "actions.py")
    actions = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(actions)

# --- translations -----------------------------------------------------------------------------
# Two languages, chosen from a selector. Keys are stable; English and Spanish strings follow.
STRINGS = {
    "title": ("Envelock assistant", "Asistente de Envelock"),
    "language": ("Language", "Idioma"),
    "tab_pack": ("Encrypt a project", "Cifrar un proyecto"),
    "tab_keys": ("Keys", "Claves"),
    "tab_identity": ("Server identity", "Identidad del servidor"),
    "tab_rotate": ("Key rotation", "Rotación de claves"),
    "tab_inspect": ("Inspect", "Inspeccionar"),
    "browse": ("Browse…", "Examinar…"),
    "run": ("Run", "Ejecutar"),
    "done": ("Done", "Hecho"),
    "error": ("Error", "Error"),
    "working": ("Working…", "Trabajando…"),
    "busy": ("An operation is already running; please wait for it to finish.",
             "Ya hay una operación en curso; espera a que termine."),
    "close_busy": ("An operation is still running (it may be writing keys or files). Closing the "
                   "window now does not stop it: it finishes in the background before the program "
                   "exits.\n\nClose the window anyway?",
                   "Aún hay una operación en curso (puede estar escribiendo claves o ficheros). Cerrar "
                   "la ventana ahora no la detiene: termina en segundo plano antes de que el programa "
                   "salga.\n\n¿Cerrar la ventana de todos modos?"),
    "checking_php": ("Checking PHP…", "Comprobando PHP…"),
    "php_known": ("\n\nPHP was found in these usual folders. It is not used automatically (anyone on "
                  "this computer may be able to write there); if you trust one, choose it with Browse:"
                  "\n{paths}",
                  "\n\nSe encontró PHP en estas carpetas habituales. No se usa automáticamente "
                  "(cualquiera en este equipo podría escribir ahí); si confías en uno, elígelo con "
                  "Examinar:\n{paths}"),
    "password": ("Password", "Contraseña"),
    "password_confirm": ("Repeat password", "Repite la contraseña"),
    "password_mismatch": ("The passwords do not match", "Las contraseñas no coinciden"),
    "ask_password_for": ("Password for {name}", "Contraseña de {name}"),
    "field_required": ("Fill in: {name}", "Rellena: {name}"),
    "wrong_file_kind": ("That file looks like {got}. Here you must choose {want}.",
                        "Ese fichero parece {got}. Aquí tienes que elegir {want}."),
    "kind_owner": ("a signing key (owner)", "una clave de firma (owner)"),
    "kind_recipient": ("a server key (recipient)", "una clave de servidor (recipient)"),
    "kind_public": ("a public key (.pub.json)", "una clave pública (.pub.json)"),
    "kind_developer": ("a developer descriptor", "un descriptor de desarrollador"),
    "kind_encrypted": ("an encrypted key", "una clave cifrada"),
    "kind_unknown": ("not an Envelock key file", "no es un fichero de clave de Envelock"),
    "out_exists_not_empty": ("The output folder already exists and is not empty. Choose another, "
                             "or empty it.", "La carpeta de salida ya existe y no está vacía. Elige "
                             "otra, o vacíala."),
    # pack tab
    "pack_help": ("Encrypt your PHP project for one or more servers. Encrypt only your own code; "
                  "leave vendor/ out and deploy it separately.\n"
                  "Example names: owner → owner.enc.json · server → servidor1.pub.json · "
                  "output → \"<project> cifrado\" (a new, empty or non-existent folder).",
                  "Cifra tu proyecto PHP para uno o varios servidores. Cifra solo tu código; "
                  "deja vendor/ fuera y despliégalo aparte.\n"
                  "Ejemplos de nombres: owner → owner.enc.json · servidor → servidor1.pub.json · "
                  "salida → \"<proyecto> cifrado\" (una carpeta nueva, vacía o que no exista)."),
    "owner_file": ("Signing key (owner)", "Clave de firma (owner)"),
    "recipients": ("Server public keys", "Claves públicas de los servidores"),
    "recipients_help": ("Add the PUBLIC key (.pub.json) of each target server — the file you made "
                        "with 'Export public key', not the private .enc.json.",
                        "Añade la clave PÚBLICA (.pub.json) de cada servidor de destino — el fichero "
                        "que creaste con 'Exportar clave pública', no el privado .enc.json."),
    "add": ("Add", "Añadir"),
    "remove": ("Remove", "Quitar"),
    "project_id": ("Project ID", "ID del proyecto"),
    "new_project": ("New", "Nuevo"),
    "source": ("Project folder", "Carpeta del proyecto"),
    "output": ("Output folder (new)", "Carpeta de salida (nueva)"),
    "options": ("Options", "Opciones"),
    "opt_strip": ("Remove comments (less memory)", "Quitar comentarios (menos memoria)"),
    "opt_obf": ("Obfuscate local variables", "Ofuscar variables locales"),
    "opt_compact": ("Compact (remove formatting; no line numbers)",
                    "Compactar (quita formato; sin números de línea)"),
    "opt_encstr": ("Encode string literals (hide SQL, messages, paths)",
                   "Codificar cadenas (oculta SQL, mensajes, rutas)"),
    "opt_methods": ("Rename private methods (test the package)",
                    "Renombrar métodos privados (prueba el paquete)"),
    "opt_props": ("Rename private properties (HIGH RISK: breaks serialized data; test)",
                  "Renombrar propiedades privadas (ALTO RIESGO: rompe datos serializados; prueba)"),
    "opt_flow": ("Obfuscate control flow (opaque-predicate dead branches; test the package)",
                 "Ofuscar el flujo (ramas muertas con predicado opaco; prueba el paquete)"),
    "opt_vault": ("Vault string literals (keep SQL/messages out of the compiled code; test)",
                  "Guardar cadenas en bóveda (saca SQL/mensajes del código compilado; prueba)"),
    "opt_inc": ("Include protection", "Protección de includes"),
    "opt_prepend": ("Refuse auto_prepend/append", "Rechazar auto_prepend/append"),
    "opt_ffi": ("Refuse FFI/dl() (blocks memory reads; only if app needs neither)",
                "Rechazar FFI/dl() (bloquea lectura de memoria; solo si la app no los usa)"),
    "opt_sealed": ("Sealed tree (while active, refuse plain PHP anywhere and eval(); all .php must be protected)",
                   "Árbol sellado (mientras está activo, rechaza PHP plano en cualquier sitio y eval(); todo .php debe ir protegido)"),
    "opt_enforce_manifest": ("Signed manifest at runtime — default (integrity + ~5x faster; uncheck to opt out)",
                             "Manifiesto firmado en runtime — por defecto (integridad + ~5x; desmárcalo para desactivar)"),
    "opt_allow_downgrade": ("Allow lowering an existing minimum",
                            "Permitir bajar un mínimo ya fijado"),
    "exclude": ("Exclude, e.g. vendor/*, tests/*", "Excluir, p. ej. vendor/*, tests/*"),
    "assets": ("Copy as-is, e.g. *.css, *.png", "Copiar tal cual, p. ej. *.css, *.png"),
    "php_path": ("PHP 8 (for the source-transformation options)", "PHP 8 (para las opciones que transforman el código)"),
    "php_not_found": ("The source-transformation options (remove comments, compact, obfuscate, obfuscate "
                      "flow/methods/properties, encode strings, vault strings) need PHP 8 (php.exe), "
                      "which was not found at: {cmd}\n\nClick Browse next to 'PHP 8' and choose your "
                      "php.exe (for example C:\\wamp64\\bin\\php\\php8.3.x\\php.exe), or untick those options.",
                      "Las opciones que transforman el código (quitar comentarios, compactar, ofuscar, "
                      "ofuscar flujo/métodos/propiedades, codificar cadenas, bóveda de cadenas) necesitan "
                      "PHP 8 (php.exe), y no se encontró en: {cmd}\n\nPulsa Examinar junto a 'PHP 8' y "
                      "elige tu php.exe (por ejemplo C:\\wamp64\\bin\\php\\php8.3.x\\php.exe), o desmárcalas."),
    "php_old": ("{cmd} is PHP {detail}; these options need PHP 8 or newer. Choose a PHP 8 php.exe, "
                "or untick them.",
                "{cmd} es PHP {detail}; estas opciones necesitan PHP 8 o superior. Elige un php.exe "
                "de PHP 8, o desmárcalas."),
    "php_no_tokenizer": ("{cmd} (PHP {detail}) lacks the 'tokenizer' extension these options need. "
                         "Enable it in its php.ini, or choose another PHP.",
                         "{cmd} (PHP {detail}) no tiene la extensión 'tokenizer' que necesitan estas "
                         "opciones. Actívala en su php.ini, o elige otro PHP."),
    "php_error": ("{cmd} could not be run: {detail}", "No se pudo ejecutar {cmd}: {detail}"),
    "php_no_vcruntime": ("{cmd} cannot start: Microsoft's 'Visual C++ Redistributable' is missing.",
                         "{cmd} no arranca: falta el 'Visual C++ Redistributable' de Microsoft."),
    "php_offer_download": ("'Remove comments' and 'Obfuscate' need PHP 8, and there is no usable one "
                           "({cmd}).\n\nDownload the official PHP 8 for Windows from php.net over "
                           "HTTPS (about 35 MB), compare it with the SHA-256 that php.net's own "
                           "release list gives (this detects a damaged or altered download; it is not "
                           "a separate signature) and save it next to the assistant?",
                           "'Quitar comentarios' y 'Ofuscar' necesitan PHP 8 y no hay uno utilizable "
                           "({cmd}).\n\n¿Descargo el PHP 8 oficial para Windows desde php.net por "
                           "HTTPS (unos 35 MB), lo comparo con el SHA-256 que da la propia lista de "
                           "versiones de php.net (detecta una descarga dañada o alterada; no es una "
                           "firma aparte) y lo guardo junto al asistente?"),
    "php_folder_not_writable": ("The assistant's folder cannot be written ({folder}), probably because "
                                "it is protected. Save PHP in your user folder instead?\n\n{alt}",
                                "No se puede escribir en la carpeta del asistente ({folder}), "
                                "seguramente porque está protegida. ¿Guardo PHP en tu carpeta de "
                                "usuario?\n\n{alt}"),
    "php_downloading": ("Downloading PHP 8 from php.net…", "Descargando PHP 8 desde php.net…"),
    "php_ready": ("PHP {version} is ready:\n{path}", "PHP {version} listo:\n{path}"),
    "vc_offer": ("PHP needs Microsoft's 'Visual C++ Redistributable', which is not installed.\n\n"
                 "Download it from Microsoft and install it? It runs only if Microsoft's signature is "
                 "valid, and Windows will ask for administrator permission.",
                 "PHP necesita el 'Visual C++ Redistributable' de Microsoft, que no está instalado."
                 "\n\n¿Lo descargo de Microsoft y lo instalo? Solo se ejecuta si la firma de "
                 "Microsoft es válida, y Windows pedirá permiso de administrador."),
    "vc_installing": ("Installing Microsoft Visual C++…", "Instalando Microsoft Visual C++…"),
    "vc_failed": ("The Visual C++ installation did not finish (code {code}). If you cancelled the "
                  "administrator prompt, try again.",
                  "La instalación de Visual C++ no terminó (código {code}). Si cancelaste el permiso "
                  "de administrador, vuelve a intentarlo."),
    "php_install_hint": ("'Remove comments' and 'Obfuscate' need PHP 8 with the tokenizer, and there "
                         "is no usable one ({cmd}).\n\nInstall it with:\n    {command}\n\nthen try "
                         "again, or untick those two options.",
                         "'Quitar comentarios' y 'Ofuscar' necesitan PHP 8 con el tokenizer y no hay "
                         "uno utilizable ({cmd}).\n\nInstálalo con:\n    {command}\n\ny vuelve a "
                         "intentarlo, o desmarca esas dos opciones."),
    "encrypt": ("Encrypt the file with a password", "Cifrar el fichero con contraseña"),
    "pack_ok": ("Encrypted {n} file(s), copied {a} asset(s).\nProject {p}\nSerial {s}",
                "Cifrados {n} fichero(s), copiados {a} recurso(s).\nProyecto {p}\nSerial {s}"),
    "asset_not_copied": ("\n\nNOT copied: {asset} — {reason}.",
                         "\n\nNO copiado: {asset} — {reason}."),
    # Warnings the CLI prints to stderr, which the windowed assistant has none of (audit 2026-11-17).
    "pack_syntax": ("\n\nWARNING: PHP syntax error, packed anyway: {detail}",
                    "\n\nAVISO: error de sintaxis PHP, cifrado igualmente: {detail}"),
    "pack_not_transformed": ("\n\nWARNING: {n} file(s) contain __halt_compiler() and were NOT "
                             "obfuscated/vaulted (they ship as readable source inside the "
                             "encryption): {files}",
                             "\n\nAVISO: {n} fichero(s) contienen __halt_compiler() y NO se han "
                             "ofuscado ni puesto en la bóveda (van como código legible dentro del "
                             "cifrado): {files}"),
    "pack_inc_no_prepend": ("\n\nWARNING: 'Include protection' without 'Refuse auto_prepend/append' "
                            "can be bypassed by an auto_prepend_file/auto_append_file set on the "
                            "server. Tick that option too, or make sure the PHP pool leaves both "
                            "empty.",
                            "\n\nAVISO: 'Protección de includes' sin 'Rechazar auto_prepend/append' "
                            "se puede saltar con un auto_prepend_file/auto_append_file configurado "
                            "en el servidor. Marca también esa opción, o asegúrate de que el pool "
                            "de PHP los deja vacíos."),
    "pack_vendor": ("\n\nWARNING: vendor/ (Composer dependencies) is in the package encrypted: {n} PHP "
                    "file(s), {mb} MB of source. OPcache cannot cache protected files, so every request "
                    "recompiles the ones it uses, in every PHP worker: more memory and time per request. "
                    "Unless you need it, put vendor/* in 'Exclude' and deploy vendor/ next to the package; "
                    "the Recommend tab does this for you.",
                    "\n\nAVISO: vendor/ (dependencias de Composer) va cifrado en el paquete: {n} fichero(s) "
                    "PHP, {mb} MB de código. OPcache no puede guardar los ficheros protegidos, así que cada "
                    "petición vuelve a compilar los que usa, en cada proceso de PHP: más memoria y tiempo por "
                    "petición. Salvo que lo necesites, pon vendor/* en 'Excluir' y despliega vendor/ junto al "
                    "paquete; la pestaña Recomendar lo hace por ti."),
    "pack_vendor_ip": ("\n\nNote: vendor/ (Composer dependencies) is in the package encrypted ({n} PHP "
                       "file(s), {mb} MB of source), as 'Include protection' needs. OPcache cannot cache "
                       "protected files, so every request recompiles the ones it uses, in every PHP worker: "
                       "size memory_limit and the number of PHP workers for it.",
                       "\n\nNota: vendor/ (dependencias de Composer) va cifrado en el paquete ({n} fichero(s) "
                       "PHP, {mb} MB de código), como necesita 'Protección de includes'. OPcache no puede "
                       "guardar los ficheros protegidos, así que cada petición vuelve a compilar los que usa, "
                       "en cada proceso de PHP: dimensiona memory_limit y el número de procesos de PHP para "
                       "ello."),
    "pack_memory": ("\n\nMemory: this package encrypts {n} PHP file(s), {size} of source. OPcache cannot "
                    "cache protected files, so each request compiles the ones it uses into its own memory, in "
                    "every PHP worker: a request that loaded all of them would need {extra} more than with "
                    "OPcache (3-9x the source, measured).{limit} This is a ceiling, not a forecast: measure a "
                    "real request with memory_get_peak_usage(true).",
                    "\n\nMemoria: este paquete cifra {n} fichero(s) PHP, {size} de código. OPcache no puede "
                    "guardar los ficheros protegidos, así que cada petición compila los que usa en su propia "
                    "memoria, en cada proceso de PHP: una petición que los cargara todos necesitaría {extra} "
                    "más que con OPcache (de 3 a 9 veces el código, medido).{limit} Es un máximo, no una "
                    "previsión: mide una petición real con memory_get_peak_usage(true)."),
    "pack_memory_limit": (" That is above PHP's default memory_limit ({mb} MB), though a real request loads "
                          "only the files it uses.",
                          " Eso supera el memory_limit por defecto de PHP ({mb} MB), aunque una petición real "
                          "solo carga los ficheros que usa."),
    "mem_lt": ("less than 0.1 MB", "menos de 0.1 MB"),
    "mem_upto": ("up to about {high} MB", "hasta unos {high} MB"),
    "mem_range": ("roughly {low}-{high} MB", "unos {low}-{high} MB"),
    "saved_at": ("Saved to:\n{path}", "Guardado en:\n{path}"),
    # keys tab
    "keys_help": ("Create your keys once. The owner signs; each server has its own recipient key. "
                  "Share only the public (.pub) files and keep the private ones safe.",
                  "Crea tus claves una vez. El owner firma; cada servidor tiene su clave recipient. "
                  "Comparte solo los ficheros públicos (.pub) y guarda bien los privados."),
    "keys_naming": (
        "Name the files so you can tell them apart later. Suggested patterns:\n"
        "   • Signing key (owner):      owner-<yourname>.enc.json        e.g. owner-acme.enc.json\n"
        "   • Server key (recipient):   server-<site>.enc.json           e.g. server-shop-prod.enc.json\n"
        "   • Public key to share:      server-<site>.pub.json           e.g. server-shop-prod.pub.json\n"
        "   • Developer descriptor:     developer-<yourname>.json        e.g. developer-acme.json",
        "Nombra los ficheros para poder distinguirlos después. Patrones sugeridos:\n"
        "   • Clave de firma (owner):      owner-<tunombre>.enc.json      p. ej. owner-acme.enc.json\n"
        "   • Clave de servidor (recipient): servidor-<sitio>.enc.json    p. ej. servidor-tienda-prod.enc.json\n"
        "   • Clave pública a compartir:   servidor-<sitio>.pub.json      p. ej. servidor-tienda-prod.pub.json\n"
        "   • Descriptor de desarrollador: developer-<tunombre>.json      p. ej. developer-acme.json"),
    "key_created_title": ("Key created — back it up now", "Clave creada — haz copia de seguridad ya"),
    "pw_remember": ("remember the password you set (it cannot be recovered either)",
                    "recuerda la contraseña que pusiste (tampoco se puede recuperar)"),
    "pw_none": ("the file is NOT password-protected, so keep the file itself private",
                "el fichero NO está protegido con contraseña, así que mantén el propio fichero en privado"),
    "owner_created": (
        "Your SIGNING KEY (owner) was saved to:\n{path}\n\n"
        "This file is the identity that signs every package. If you lose it you CANNOT sign updates your "
        "servers will trust, and it cannot be recovered — there is no reset. Back it up now to a safe, "
        "OFFLINE place (a password manager or an encrypted USB), and {pw}. Never put it on a web server "
        "or in a public repository; share only its PUBLIC descriptor (Export developer descriptor).",
        "Tu CLAVE DE FIRMA (owner) se guardó en:\n{path}\n\n"
        "Este fichero es la identidad que firma cada paquete. Si lo pierdes NO podrás firmar "
        "actualizaciones en las que confíen tus servidores, y no se puede recuperar — no hay forma de "
        "restablecerlo. Haz una copia ahora en un lugar seguro y SIN CONEXIÓN (un gestor de contraseñas "
        "o un USB cifrado), y {pw}. No lo subas nunca a un servidor web ni a un repositorio público; "
        "comparte solo su descriptor PÚBLICO (Exportar descriptor de desarrollador)."),
    "recipient_created": (
        "The SERVER KEY (recipient) was saved to:\n{path}\n\n"
        "This private key lets its server decrypt your packages. Keep it safe and {pw}. To set the "
        "server up you need its PUBLIC half: use Export public key to make the .pub.json you encrypt for.",
        "La CLAVE DE SERVIDOR (recipient) se guardó en:\n{path}\n\n"
        "Esta clave privada permite a su servidor descifrar tus paquetes. Guárdala bien y {pw}. Para "
        "preparar el servidor necesitas su mitad PÚBLICA: usa Exportar clave pública para crear el "
        ".pub.json con el que cifras."),
    "create_owner": ("Create signing key (owner)", "Crear clave de firma (owner)"),
    "with_recovery": ("Also create a recovery key", "Crear también clave de recuperación"),
    "create_recipient": ("Create server key (recipient)", "Crear clave de servidor (recipient)"),
    "label": ("Label", "Etiqueta"),
    "export_public": ("Export public key (from a recipient)", "Exportar clave pública (de un recipient)"),
    "export_developer": ("Export developer descriptor (from owner)", "Exportar descriptor de desarrollador (del owner)"),
    "recipient_file": ("Recipient file", "Fichero recipient"),
    "out_file": ("Save to", "Guardar en"),
    "create": ("Create", "Crear"),
    # identity tab
    "identity_help": ("Build the secret identity file that goes on the server. It carries the "
                      "private key that decrypts and the trusted signer.",
                      "Construye el fichero de identidad secreto que va en el servidor. Lleva la "
                      "clave privada que descifra y el firmante de confianza."),
    "identity_file": ("Identity file (.bin)", "Fichero de identidad (.bin)"),
    "id_add": ("Build the server identity", "Crear la identidad del servidor"),
    "id_add_help": ("This builds the secret .bin that goes on the server. Give that server's "
                    "recipient key (its private .enc.json) and your owner (.enc.json); it stores "
                    "the private key that decrypts and your signer as trusted. It asks for both "
                    "passwords. Then copy only the .bin to the server.",
                    "Crea el .bin secreto que va en el servidor. Indica la clave recipient de ese "
                    "servidor (su .enc.json privado) y tu owner (.enc.json); guarda la clave "
                    "privada que descifra y tu firmante como de confianza. Pedirá las dos "
                    "contraseñas. Luego copia solo el .bin al servidor."),
    "id_remove_recipient": ("Remove recipient", "Quitar recipient"),
    "id_set_dev": ("Add/update trusted developer", "Añadir/actualizar desarrollador de confianza"),
    "id_remove_dev": ("Remove developer (by id)", "Quitar desarrollador (por id)"),
    "developer_file": ("Developer descriptor", "Descriptor de desarrollador"),
    "developer_id": ("Developer id", "Id de desarrollador"),
    "public_file": ("Server public key", "Clave pública del servidor"),
    "id_min": ("Refuse releases older than a package", "Rechazar releases anteriores a un paquete"),
    "package_dir": ("Packaged folder", "Carpeta cifrada"),
    "restart_note": ("Remember to restart PHP on the server after changing the identity file.",
                     "Recuerda reiniciar PHP en el servidor tras cambiar el fichero de identidad."),
    # rotate tab
    "rotate_help": ("Rotate a stolen or lost key without recompiling the loader.",
                    "Rota una clave robada o perdida sin recompilar el cargador."),
    "new_recovery": ("Replace the recovery key (in place)", "Reemplazar la clave de recuperación (en el sitio)"),
    "promote_recovery": ("Primary stolen: promote the recovery key", "Primaria robada: promover la recuperación"),
    "new_owner_file": ("New owner file", "Nuevo fichero owner"),
    "warning": ("Warning", "Aviso"),
    "promote_plaintext_warn": (
        "No password given: the new owner file will hold the NEW private signing keys in PLAIN "
        "TEXT, even if its name ends in .enc.json. Write it unencrypted anyway?",
        "Sin contraseña: el nuevo fichero owner guardará las NUEVAS claves privadas de firma en "
        "TEXTO PLANO, aunque su nombre acabe en .enc.json. ¿Escribirlo sin cifrar de todos modos?"),
    # inspect tab
    "inspect_help": ("Show the non-secret metadata of a package, identity file or descriptor.",
                     "Muestra los metadatos no secretos de un paquete, identidad o descriptor."),
    "file": ("File", "Fichero"),
    "inspect": ("Inspect", "Inspeccionar"),
    "tab_recommend": ("Recommend", "Recomendar"),
    "recommend_help": (
        "Analyse the project and recommend the STRONGEST protection that is safe for it, in three groups: "
        "options to enable; options to enable but CHECK FIRST, because they depend on the server or on "
        "code the analysis cannot see (each says why and how to check); and options not to enable, each "
        "with the reason. Read-only; it changes nothing.",
        "Analiza el proyecto y recomienda la MÁXIMA protección segura para él, en tres grupos: opciones "
        "que activar; opciones que activar pero COMPROBAR ANTES, porque dependen del servidor o de código "
        "que el análisis no ve (cada una dice por qué y cómo comprobarlo); y opciones que no activar, cada "
        "una con su motivo. Solo lectura; no cambia nada."),
    "recommend_btn": ("Analyse and recommend", "Analizar y recomendar"),
    # manifest option (Encrypt tab)
    "opt_manifest": ("Signed manifest for 'Verify' (lets you check the package later)",
                     "Manifiesto firmado para 'Verificar' (permite comprobar el paquete después)"),
    # verify tab
    "tab_verify": ("Verify", "Verificar"),
    "verify_help": (
        "Check a packed folder against its signed manifest: confirms every file is present and "
        "unchanged, and that your key signed it. Pack with the 'Signed manifest' option ticked (or "
        "the command line's --manifest) to create the manifest this reads.",
        "Comprueba una carpeta cifrada contra su manifiesto firmado: confirma que todos los ficheros "
        "están y no se han tocado, y que los firmó tu clave. Cifra con la opción 'Manifiesto firmado' "
        "marcada (o --manifest en la línea de comandos) para crear el manifiesto que esto lee."),
    "verify_descriptor": ("Developer or owner descriptor", "Descriptor de desarrollador u owner"),
    "verify_btn": ("Verify the package", "Verificar el paquete"),
    "verify_ok": ("OK — the package is intact and signed by that key.\n\n{detail}",
                  "OK — el paquete está intacto y firmado por esa clave.\n\n{detail}"),
    "verify_bad": ("MISMATCH — the package does not match its manifest:\n\n{detail}",
                   "NO COINCIDE — el paquete no concuerda con su manifiesto:\n\n{detail}"),
    # licence tab
    "tab_licence": ("Licence", "Licencia"),
    "licence_help": (
        "Issue a signed deployment licence (optional expiry or host binding), read this host's "
        "fingerprints to bind one, or inspect a licence. A licence is NOT secret: its integrity is "
        "the signature. Point envelock.licence at it on the server; issue one per host.",
        "Emite una licencia de despliegue firmada (caducidad o vínculo a un host, opcionales), lee "
        "las huellas de este equipo para vincular una, o inspecciona una licencia. Una licencia NO es "
        "secreta: su integridad es la firma. Apunta envelock.licence a ella en el servidor; una por host."),
    "lic_issue": ("Issue a licence", "Emitir una licencia"),
    "lic_issue_help": (
        "Sign a licence with your owner key. Leave the expiry and binding fields empty for a licence "
        "that never expires and runs on any host. A binding: 'this' uses THIS machine, or paste what "
        "the server reported. Domain and IP take several values separated by commas (the server must "
        "match one); a project UUID makes the licence apply to that project only. Those three need "
        "loaders of this release or later on the server.",
        "Firma una licencia con tu clave owner. Deja vacíos la caducidad y los vínculos para una "
        "licencia que no caduca y vale en cualquier host. Un vínculo: 'this' usa ESTA máquina, o pega "
        "lo que te dé el servidor. Dominio e IP admiten varios valores separados por comas (el "
        "servidor debe coincidir con uno); un UUID de proyecto hace que la licencia valga solo para "
        "ese proyecto. Esas tres cosas necesitan en el servidor cargadores de esta versión o "
        "posteriores."),
    "licence_out": ("Save licence to", "Guardar licencia en"),
    "lic_days": ("Expire in N days", "Caduca en N días"),
    "lic_expires": ("…or expire YYYY-MM-DD", "…o caduca AAAA-MM-DD"),
    "lic_machine": ("Machine ('this' / 64 hex)", "Máquina ('this' / 64 hex)"),
    "lic_domain": ("Domain(s) ('this' / names, comma-separated)",
                   "Dominio(s) ('this' / nombres, separados por comas)"),
    "lic_ip": ("IP ('this' / 64 hex / addresses, comma-separated)",
               "IP ('this' / 64 hex / direcciones, separadas por comas)"),
    "lic_project": ("Project UUID (optional)", "UUID del proyecto (opcional)"),
    "opt_overwrite": ("Overwrite the licence file if it exists",
                      "Sobrescribir el fichero de licencia si existe"),
    "lic_issue_btn": ("Issue", "Emitir"),
    "lic_days_not_number": ("'Expire in N days' must be a whole number of days, or empty.",
                            "'Caduca en N días' debe ser un número entero de días, o vacío."),
    "lic_issued": ("Licence written to:\n{path}\n\nformat  : {format}\nexpires : {expires}\n"
                   "machine : {machine}\ndomain  : {domain}\nip      : {ip}\nproject : {project}",
                   "Licencia escrita en:\n{path}\n\nformato : {format}\ncaduca  : {expires}\n"
                   "máquina : {machine}\ndominio : {domain}\nip      : {ip}\nproyecto: {project}"),
    "lic_ids": ("This host's fingerprints", "Huellas de este equipo"),
    "lic_ids_help": (
        "Run this ON THE SERVER to get the values to bind a licence to it. On a web server the loader "
        "compares SERVER_NAME (the site name), usually NOT this machine's own name.",
        "Ejecuta esto EN EL SERVIDOR para obtener los valores con los que vincular una licencia. En un "
        "servidor web el cargador compara SERVER_NAME (el nombre del sitio), normalmente NO el nombre "
        "propio de esta máquina."),
    "lic_machine_id_btn": ("Show machine id", "Mostrar id de máquina"),
    "lic_host_id_btn": ("Show domain / IP id", "Mostrar id de dominio / IP"),
    "lic_inspect": ("Inspect a licence", "Inspeccionar una licencia"),
    "licence_file": ("Licence file (.bin)", "Fichero de licencia (.bin)"),
    "lic_inspect_btn": ("Inspect licence", "Inspeccionar licencia"),
    # --- projects and the store (SQLite) ---
    "tab_projects": ("Projects", "Proyectos"),
    "tab_store": ("Store", "Almacén"),
    "projects_help": (
        "Your projects, saved with every option and the keys they are encrypted with. Choose one, "
        "change what you need, Save, and Encrypt. Keys come from the Store tab.",
        "Tus proyectos, guardados con todas sus opciones y las claves con las que se cifran. Elige "
        "uno, cambia lo que necesites, Guarda y Cifra. Las claves salen de la pestaña Almacén."),
    "store_locked": ("The store is locked: unlock it with the master password.",
                     "El almacén está bloqueado: desbloquéalo con la contraseña maestra."),
    "store_state_none": ("Store: {path} (no master password)", "Almacén: {path} (sin contraseña maestra)"),
    "store_state_locked": ("Store: {path} (locked)", "Almacén: {path} (bloqueado)"),
    "store_state_open": ("Store: {path} (unlocked)", "Almacén: {path} (desbloqueado)"),
    "store_state_new": ("Store: {path} (not created yet)", "Almacén: {path} (aún no creado)"),
    "unlock": ("Unlock", "Desbloquear"),
    "lock": ("Lock", "Bloquear"),
    "master_password": ("Master password", "Contraseña maestra"),
    "unlock_title": ("Unlock the Envelock store", "Desbloquear el almacén de Envelock"),
    "unlock_help": ("This store is protected with a master password.",
                    "Este almacén está protegido con una contraseña maestra."),
    "use_recovery": ("Use the recovery code", "Usar el código de recuperación"),
    "skip": ("Not now", "Ahora no"),
    "recovery_code": ("Recovery code", "Código de recuperación"),
    "recovery_title": ("Recovery code: save it now", "Código de recuperación: guárdalo ahora"),
    "recovery_text": (
        "This is your RECOVERY CODE. It is shown only now. Write it down or keep it in a password "
        "manager, away from this computer. If you forget the master password it is the only way back "
        "into the store: lose both and the keys and projects in it cannot be recovered by anyone.\n\n"
        "Type it again below to confirm you saved it.",
        "Este es tu CÓDIGO DE RECUPERACIÓN. Solo se muestra ahora. Anótalo o guárdalo en un gestor de "
        "contraseñas, lejos de este ordenador. Si olvidas la contraseña maestra es la única forma de "
        "volver a entrar en el almacén: si pierdes los dos, nadie podrá recuperar las claves ni los "
        "proyectos que contiene.\n\nEscríbelo otra vez abajo para confirmar que lo has guardado."),
    "recovery_retype": ("Type the code again", "Escribe el código otra vez"),
    "recovery_mismatch": ("That is not the code shown above.", "Ese no es el código de arriba."),
    "master_set_warn": (
        "A master password protects every key, project and option in the store, and is asked when "
        "the assistant starts. If you forget it, only the recovery code shown next opens the store; "
        "with neither, nothing in it can be recovered. Continue?",
        "Una contraseña maestra protege todas las claves, proyectos y opciones del almacén, y se pide "
        "al abrir el asistente. Si la olvidas, solo el código de recuperación que verás a continuación "
        "abre el almacén; sin ninguno de los dos, nada de lo que contiene se puede recuperar. ¿Continuar?"),
    "master_set": ("Set master password", "Activar contraseña maestra"),
    "master_change": ("Change master password", "Cambiar contraseña maestra"),
    "master_remove": ("Remove master password", "Quitar contraseña maestra"),
    "master_new_code": ("New recovery code", "Nuevo código de recuperación"),
    "master_recover": ("Forgot it: use the recovery code", "La olvidé: usar el código de recuperación"),
    "master_remove_help": (
        "Without a master password each private key is kept under its own password again. "
        "Give that password now (one for all the keys).",
        "Sin contraseña maestra cada clave privada vuelve a guardarse con su propia contraseña. "
        "Escríbela ahora (una para todas las claves)."),
    "keys_password_for": ("key {label}", "clave {label}"),
    "new_master_password": ("the new master password", "la nueva contraseña maestra"),
    "master_done": ("Done. The master password is now in force.", "Hecho. La contraseña maestra ya está activa."),
    "master_removed": ("Done. The store has no master password now.", "Hecho. El almacén ya no tiene contraseña maestra."),
    "store_keys": ("Stored keys", "Claves guardadas"),
    "store_create_owner": ("New signing key", "Nueva clave de firma"),
    "store_create_recipient": ("New server key", "Nueva clave de servidor"),
    "store_import": ("Import a key file…", "Importar fichero de clave…"),
    "store_export_public": ("Export public key…", "Exportar clave pública…"),
    "store_export_private": ("Export key (encrypted)…", "Exportar clave (cifrada)…"),
    "store_remove_key": ("Delete key", "Borrar clave"),
    "store_key_label": ("Label for the new key", "Etiqueta de la nueva clave"),
    "store_backups": ("Backups", "Copias de seguridad"),
    "backup_create": ("Create backup…", "Crear copia de seguridad…"),
    "backup_restore": ("Restore backup…", "Restaurar copia de seguridad…"),
    "backup_password": ("the backup", "la copia de seguridad"),
    "backup_done": ("Backup written to:\n{path}", "Copia de seguridad guardada en:\n{path}"),
    "restore_confirm": (
        "Replace the current store with this backup? The current one is kept next to it as "
        "'.before-restore-<date>'. The restored store keeps the master password and recovery code it "
        "had when the backup was made.",
        "¿Sustituir el almacén actual por esta copia? El actual se conserva a su lado como "
        "'.before-restore-<fecha>'. El almacén restaurado conserva la contraseña maestra y el código "
        "de recuperación que tenía al hacer la copia."),
    "restore_done": ("Store restored. The previous one was kept as:\n{path}",
                     "Almacén restaurado. El anterior se conservó como:\n{path}"),
    "delete_confirm": ("Delete {name}?", "¿Borrar {name}?"),
    "project_new": ("New project", "Nuevo proyecto"),
    "project_name": ("Project name", "Nombre del proyecto"),
    "project_rename": ("Rename", "Renombrar"),
    "project_import": ("Import from a package…", "Importar desde un paquete…"),
    "password_short": ("Use a password of at least {n} characters.",
                       "Usa una contraseña de al menos {n} caracteres."),
    "store_state_closed": ("Store: {path}", "Almacén: {path}"),
    "project_delete": ("Delete", "Borrar"),
    "project_save": ("Save", "Guardar"),
    "project_encrypt": ("Encrypt now", "Cifrar ahora"),
    "project_recommend": ("Recommended options", "Opciones recomendadas"),
    "project_owner": ("Signing key", "Clave de firma"),
    "project_recipients": ("Server keys (select one or more)", "Claves de servidor (elige una o varias)"),
    "project_saved": ("Project saved.", "Proyecto guardado."),
    "project_none": ("Choose or create a project first.", "Elige o crea primero un proyecto."),
    "project_last": ("Last release: {date} → {output}", "Última versión: {date} → {output}"),
    "project_never": ("Not encrypted yet.", "Aún no se ha cifrado."),
    "project_uuid": ("Project ID: {uuid}", "ID del proyecto: {uuid}"),
    "recommend_applied": (
        "The recommended options were applied (bytecode mode is left for you to set up). Review them "
        "and Save.",
        "Se aplicaron las opciones recomendadas (el modo bytecode lo configuras tú). Revísalas y "
        "Guarda."),
    "recommend_applied_bytecode": (
        "The recommended options were applied, bytecode mode included: this project already names the "
        "php, the emitter loader and the deploy path it needs. Review them and Save.",
        "Se aplicaron las opciones recomendadas, incluido el modo bytecode: este proyecto ya indica el "
        "php, el loader con emisor y la ruta de despliegue que necesita. Revísalas y Guarda."),
    "project_changed": (
        "Another project was chosen while this was running; nothing was changed. Try again.",
        "Se eligió otro proyecto mientras esto se ejecutaba; no se ha cambiado nada. Vuelve a "
        "intentarlo."),
    "project_hidden": (
        "Also set (from the command line or an imported package): {names}",
        "También activado (desde la línea de comandos o un paquete importado): {names}"),
    "project_hidden_clear": ("Clear these", "Quitar estas"),
    "project_hidden_cleared": (
        "They will be removed from the project when you Save (or Encrypt now).",
        "Se quitarán del proyecto al Guardar (o al Cifrar ahora)."),
    "project_bytecode": (
        "This project uses bytecode mode, which needs a deploy root (--deploy-root) the assistant "
        "cannot set. Pack it with 'envelock project pack' from the command line, or clear those "
        "options here.",
        "Este proyecto usa el modo bytecode, que necesita una ruta de despliegue (--deploy-root) que "
        "el asistente no puede configurar. Empaquétalo con 'envelock project pack' desde la línea de "
        "comandos, o quita esas opciones aquí."),
    "project_name_taken": ("{detail}\n\nChoose another name for the project:",
                           "{detail}\n\nElige otro nombre para el proyecto:"),
    "store_pick_key": ("Choose a key in the list first.", "Elige primero una clave de la lista."),
    "store_not_a_key": ("{name} is not an Envelock key file (it looks like {got}).",
                        "{name} no es un fichero de clave de Envelock (parece {got})."),
    "store_label_taken": ("{name}: {detail}\n\nChoose another label for this key:",
                          "{name}: {detail}\n\nElige otra etiqueta para esta clave:"),
    "store_import_short": (
        "{name} is encrypted with a password shorter than the store accepts: choose a new password "
        "(at least 16 characters) to keep it under.",
        "{name} está cifrado con una contraseña más corta de lo que admite el almacén: elige una "
        "contraseña nueva (de al menos 16 caracteres) para guardarla."),
    "import_ok": ("Imported: {names}", "Importadas: {names}"),
    "import_failed": ("Not imported:\n{items}", "No importadas:\n{items}"),
    "store_key_created": (
        "The key \"{label}\" was created inside the store, which is now its ONLY copy. Make a "
        "backup of the store now (Backups, below) and keep it somewhere safe: without it, losing "
        "this computer loses the key.",
        "La clave \"{label}\" se ha creado dentro del almacén, que ahora es su ÚNICA copia. Haz ya "
        "una copia de seguridad del almacén (Copias de seguridad, abajo) y guárdala en un lugar "
        "seguro: sin ella, si pierdes este ordenador pierdes la clave."),
    "restore_done_new": ("Store restored.", "Almacén restaurado."),
    "recovery_done": ("Done. The new recovery code is in force; the previous one no longer works.",
                      "Hecho. El nuevo código de recuperación ya está activo; el anterior ya no sirve."),
    "master_none": ("This store has no master password.", "Este almacén no tiene contraseña maestra."),
    "master_already": ("This store already has a master password (use Change).",
                       "Este almacén ya tiene contraseña maestra (usa Cambiar)."),
    "master_current": ("this store (your current master password)",
                       "este almacén (tu contraseña maestra actual)"),
    "err_wrong_master": ("Wrong master password.", "La contraseña maestra no es correcta."),
    "err_wrong_code": ("Wrong recovery code.", "El código de recuperación no es correcto."),
    "err_wrong_key_password": ("Wrong password for the key.", "La contraseña de la clave no es correcta."),
    "err_changed_elsewhere": (
        "The master password or the recovery code was changed in another window or command: lock "
        "the store and unlock it again.",
        "La contraseña maestra o el código de recuperación se cambiaron en otra ventana u orden: "
        "bloquea el almacén y vuelve a desbloquearlo."),
    "err_tampered": (
        "The store was changed outside Envelock (damaged or tampered with). Restore a backup.",
        "El almacén se ha cambiado fuera de Envelock (dañado o manipulado). Restaura una copia de "
        "seguridad."),
    "err_changed_retry": (
        "The store changed meanwhile (another window or command); nothing was changed. Try again.",
        "El almacén cambió mientras tanto (otra ventana u orden); no se ha cambiado nada. Vuelve a "
        "intentarlo."),
    "err_folder_private": (
        "The store's folder can be used by other accounts. Keep the store in a folder only yours.",
        "Otras cuentas pueden usar la carpeta del almacén. Guarda el almacén en una carpeta solo tuya."),
    "err_not_code": ("That is not a recovery code (25 letters and digits, in five groups).",
                     "Eso no es un código de recuperación (25 letras y cifras, en cinco grupos)."),
    "err_name_taken": ("That name is already in use.", "Ese nombre ya está en uso."),
}


# File-type filters for the browse dialogs, and the extension hint shown in each label.
ANY_FILES = [("All files", "*.*")]
_JSON = [("JSON key", "*.json")] + ANY_FILES
_PUB = [("Public key", "*.pub.json"), ("JSON", "*.json")] + ANY_FILES
_BIN = [("Identity file", "*.bin")] + ANY_FILES
_LIC = [("Licence file", "*.bin")] + ANY_FILES
FILETYPES = {
    "owner_file": (_JSON, ".json"),
    "recipient_file": (_JSON, ".json"),
    "developer_file": (_JSON, ".json"),
    "verify_descriptor": (_JSON, ".json"),
    "public_file": (_PUB, ".pub.json"),
    "out_file": (_JSON, ".json"),
    "new_owner_file": (_JSON, ".json"),
    "identity_file": (_BIN, ".bin"),
    "licence_out": (_LIC, ".bin"),
    "licence_file": (_LIC, ".bin"),
    "file": (ANY_FILES, ""),
    "php_path": ([("PHP", "php.exe"), ("PHP", "php")] + ANY_FILES, ""),
}

# When opening a file for one of these fields, the kind must be one of these (an encrypted file
# hides its real kind, so it is accepted here and verified later when the password is given).
EXPECT_KIND = {
    "owner_file": {"envelock-owner", "envelock-encrypted"},
    "recipient_file": {"envelock-recipient", "envelock-encrypted"},
    "developer_file": {"envelock-developer-public"},
    "public_file": {"envelock-recipient-public"},
    # verify accepts a public developer descriptor OR an owner (its signing public key), which may be
    # encrypted (its real kind is hidden until the password is given).
    "verify_descriptor": {"envelock-developer-public", "envelock-owner", "envelock-encrypted"},
}
# Human name of a detected kind, for the "wrong file" warning.
KIND_STRING = {
    "envelock-owner": "kind_owner", "envelock-recipient": "kind_recipient",
    "envelock-recipient-public": "kind_public", "envelock-developer-public": "kind_developer",
    "envelock-encrypted": "kind_encrypted", None: "kind_unknown",
}


# Project options shown as checkboxes in the Projects tab: (pack_tree option, label key).
PROJECT_CHECKS = (("strip_comments", "opt_strip"), ("obfuscate", "opt_obf"), ("compact", "opt_compact"),
                  ("encode_strings", "opt_encstr"), ("obfuscate_methods", "opt_methods"),
                  ("obfuscate_properties", "opt_props"), ("obfuscate_flow", "opt_flow"),
                  ("vault_strings", "opt_vault"), ("include_protection", "opt_inc"),
                  ("no_prepend", "opt_prepend"), ("no_ffi", "opt_ffi"), ("sealed", "opt_sealed"),
                  ("enforce_manifest", "opt_enforce_manifest"), ("manifest", "opt_manifest"))
# A project option's pack flag, for options the Projects tab lists without a control of its own.
OPTION_FLAG = {option: "--" + actions.a.OPTION_CLI_NAMES.get(option, option).replace("_", "-")
               for option in actions.a.PROJECT_OPTION_TYPES}
# Store messages (English, from the encoder) shown in the user's language: (prefix, string key).
STORE_ERRORS = (
    ("Wrong master password", "err_wrong_master"), ("Wrong recovery code", "err_wrong_code"),
    ("Wrong password for the key", "err_wrong_key_password"), ("The store is locked", "store_locked"),
    ("The master password or the recovery code was changed elsewhere", "err_changed_elsewhere"),
    ("Damaged or tampered store", "err_tampered"), ("The store changed while", "err_changed_retry"),
    ("The store's folder", "err_folder_private"), ("That is not a recovery code", "err_not_code"),
    ("A key labelled", "err_name_taken"), ("A project called", "err_name_taken"),
)


class Assistant(tk.Tk):
    def __init__(self, unlock_store: bool = False):
        super().__init__()
        self.lang = 0                       # 0 = English, 1 = Spanish
        self._php = None                    # detected PHP 8 CLI, kept across language switches
        self._php_var = None                # the "PHP 8" field of the current Encrypt tab
        self._busy = False                  # one operation at a time (ENV-18: no concurrent runs)
        self._closing = False               # the window was closed while an operation ran
        self._queue: queue.Queue = queue.Queue()
        self._worker: threading.Thread | None = None
        # The per-user store (projects, keys). Opened on first use; kept across language switches.
        self._store_path = actions.a.default_store_path()
        self._store = None
        self._project_id = None             # the project open in the Projects tab
        self._store_views = []              # refresh callbacks of the tabs that show the store
        self._build()
        self.after(100, self._drain)
        if unlock_store:                    # the real application, not --selftest / the tests
            self.after(200, self._startup_unlock)
        # Closing mid-operation must not kill a worker writing keys or a package (T-13).
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        # Look once for a PHP 8 CLI (the assistant's own download, else PATH) without blocking the
        # window. It only probes PHP (read-only), so it may be cut short at exit.
        self._detector = threading.Thread(target=self._detect_php, daemon=True)
        self._detector.start()

    def _on_close(self):
        """Close the window; while an operation runs, only after the user confirms. The window is
        hidden at once, and the store is closed and the program ends only once the operation has
        finished: closing the store under a running worker used to abort it (a master password
        never set, a release never recorded, audit 2026-11-29)."""
        if self._busy:
            if not messagebox.askyesno(self.t("warning"), self.t("close_busy")):
                return
            self._closing = True
            self.withdraw()
            self._finish_close()
            return
        self._close_store()
        self.destroy()

    def _finish_close(self):
        worker = self._worker
        if worker is not None and worker.is_alive():
            self.after(200, self._finish_close)
            return
        self._close_store()
        self.destroy()

    def _idle(self) -> bool:
        """True when no operation runs; else tell the user and return False. Every action handler
        checks this FIRST, before any dialog, PHP probe or file change (T-12)."""
        if self._busy:
            messagebox.showinfo(self.t("working"), self.t("busy"))
            return False
        return True

    def _detect_php(self):
        try:
            found = actions.find_php()
        except Exception:                 # detection is only a convenience: Run checks PHP again
            return
        if found:
            self._queue.put(("silent", found, self._apply_php))

    def _apply_php(self, found):
        """Remember the detected PHP and fill the field, unless the user chose another one."""
        self._php = found
        var = self._php_var
        try:
            if var is not None and var.get().strip() in ("", "php"):
                var.set(found)
        except tk.TclError:                           # the tab was rebuilt meanwhile
            pass

    def t(self, key: str, **kw) -> str:
        text = STRINGS[key][self.lang]
        return text.format(**kw) if kw else text

    # --- layout -------------------------------------------------------------------------------
    def _build(self):
        self.title(self.t("title"))
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text=self.t("language") + ":").pack(side="left")
        choice = ttk.Combobox(top, values=["English", "Español"], state="readonly", width=12)
        choice.current(self.lang)
        choice.pack(side="left", padx=6)
        choice.bind("<<ComboboxSelected>>", lambda e: self._switch_language(choice.current(), choice))
        # Project page (Apache-2.0; "Powered by Envelock" acknowledgements appreciated).
        ttk.Label(top, text="Envelock · miguelenred.es/envelock").pack(side="right")

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=8, pady=4)
        self._store_views = []
        for name, builder in (("tab_projects", self._tab_projects), ("tab_store", self._tab_store),
                              ("tab_pack", self._tab_pack), ("tab_recommend", self._tab_recommend),
                              ("tab_keys", self._tab_keys),
                              ("tab_identity", self._tab_identity), ("tab_rotate", self._tab_rotate),
                              ("tab_licence", self._tab_licence), ("tab_inspect", self._tab_inspect),
                              ("tab_verify", self._tab_verify)):
            frame = ttk.Frame(self.nb, padding=10)
            self.nb.add(frame, text=self.t(name))
            builder(frame)

        self.status = ttk.Label(self, relief="sunken", anchor="w", padding=4)
        self.status.pack(fill="x", side="bottom")
        self._refresh_store_views()        # once the whole window exists (it reports in the status bar)

        # Size the window to fit its tallest tab, so nothing is cut off, with sensible minimums.
        self.update_idletasks()
        width = max(self.winfo_reqwidth(), 800)
        height = max(self.winfo_reqheight() + 20, 600)
        self.geometry(f"{width}x{height}")
        self.minsize(min(width, 700), min(height, 600))

    def _switch_language(self, index: int, choice=None):
        # Not while an operation runs: rebuilding the window would destroy the widgets its result
        # goes to, and read the store its worker is using (audit 2026-11-29).
        if self._busy:
            if choice is not None:
                choice.current(self.lang)
            messagebox.showinfo(self.t("working"), self.t("busy"))
            return
        self.lang = index
        for widget in list(self.children.values()):
            widget.destroy()
        self._build()

    # --- helpers ------------------------------------------------------------------------------
    def _row(self, parent, key, kind="entry"):
        """A labelled row; returns the variable. kind: entry | dir | file | savefile. When the
        field expects a file, the label shows the extension and the browse dialog filters by it."""
        frame = ttk.Frame(parent)
        frame.pack(fill="x", pady=3)
        ftypes, hint = FILETYPES.get(key, (None, ""))
        label = self.t(key) + (f"  ({hint})" if hint and kind != "entry" else "")
        ttk.Label(frame, text=label, width=38, anchor="w").pack(side="left")
        var = tk.StringVar()
        ttk.Entry(frame, textvariable=var).pack(side="left", fill="x", expand=True)
        if kind == "savefile":
            self._save_vars = getattr(self, "_save_vars", []) + [var]
        if kind != "entry":
            ttk.Button(frame, text=self.t("browse"),
                       command=lambda: self._pick(var, kind, ftypes, key)).pack(side="left", padx=4)
        return var

    def _pick(self, var, kind, ftypes=None, key=None):
        if kind == "dir":
            path = filedialog.askdirectory()
        elif kind == "savefile":
            # Offer the suggested file name already shown in the field.
            current = Path(var.get()).name if var.get() else ""
            path = filedialog.asksaveasfilename(filetypes=ftypes or ANY_FILES,
                                                defaultextension=".json", initialfile=current)
        else:
            path = filedialog.askopenfilename(filetypes=ftypes or ANY_FILES)
            if path and not self._kind_ok(path, EXPECT_KIND.get(key)):
                return
        if path:
            var.set(path)

    def _wrong_kind_message(self, path, allowed):
        """The warning text if a chosen file is the wrong kind for the field, else None (pure,
        no dialog, so it is testable). Encrypted files pass: their kind is verified later."""
        if not allowed:
            return None
        got = actions.file_kind(Path(path))
        if got in allowed:
            return None
        wants = {"envelock-owner": "kind_owner", "envelock-recipient": "kind_recipient",
                 "envelock-recipient-public": "kind_public",
                 "envelock-developer-public": "kind_developer"}
        want_key = next((wants[k] for k in wants if k in allowed), "kind_unknown")
        return self.t("wrong_file_kind",
                      got=self.t(KIND_STRING.get(got, "kind_unknown")), want=self.t(want_key))

    def _kind_ok(self, path, allowed) -> bool:
        """Warn and reject if a chosen file is clearly the wrong kind for the field."""
        message = self._wrong_kind_message(path, allowed)
        if message:
            messagebox.showwarning(self.t("error"), message)
        return message is None

    def _ask_password(self, name: str, confirm: bool) -> bytes | None:
        """Modal password prompt; returns bytes, or None if cancelled."""
        dialog = tk.Toplevel(self)
        dialog.title(self.t("password"))
        dialog.transient(self)
        dialog.grab_set()
        result = {"value": None}
        ttk.Label(dialog, text=self.t("ask_password_for", name=name), padding=8).pack()
        first = tk.StringVar()
        second = tk.StringVar()
        ttk.Entry(dialog, textvariable=first, show="•", width=32).pack(padx=10, pady=2)
        if confirm:
            ttk.Label(dialog, text=self.t("password_confirm")).pack()
            ttk.Entry(dialog, textvariable=second, show="•", width=32).pack(padx=10, pady=2)

        def ok():
            if confirm and first.get() != second.get():
                messagebox.showerror(self.t("error"), self.t("password_mismatch"), parent=dialog)
                return
            result["value"] = first.get().encode()
            dialog.destroy()

        ttk.Button(dialog, text="OK", command=ok).pack(pady=8)
        dialog.bind("<Return>", lambda e: ok())
        self.wait_window(dialog)
        return result["value"]

    def _need(self, **fields) -> bool:
        for key, var in fields.items():
            if not var.get().strip():
                messagebox.showerror(self.t("error"), self.t("field_required", name=self.t(key)))
                return False
        # A file to WRITE given as a bare name ("owner.enc.json", the suggestion) used to land in the
        # process's current folder -- the executable's own, often Downloads -- and the notice named
        # the bare file only. Make it absolute here, once, so what is written and what every message
        # shows is the full path (audit 2026-11-17).
        for var in fields.values():
            if any(var is saved for saved in getattr(self, "_save_vars", ())):
                var.set(_absolute_path(var.get()))
        return True

    def _run_async(self, work, on_ok, status: str = "working"):
        """Run work() off the UI thread; report through the queue. One operation at a time: while
        one runs, another is refused, so two clicks cannot pack, write a key or rotate at once and
        race on the same files (ENV-18)."""
        if not self._idle():
            return
        self._busy = True
        self.status.config(text=self.t(status))

        def task():
            try:
                self._queue.put(("ok", work(), on_ok))
            except Exception as error:                        # surfaced to the user as-is
                self._queue.put(("error", str(error), None))
        # Not a daemon: closing the window must not kill an operation halfway (a key file's
        # .tmp-XXXX holding private keys, a half-written package, a .php-* extraction folder).
        self._worker = threading.Thread(target=task, daemon=False)
        self._worker.start()

    def _check_php_async(self, cmd: str, then):
        """Probe a PHP (up to 30 s) off the UI thread, then call then(reason, detail) on it."""
        self._run_async(lambda: actions.check_php(cmd), lambda result: then(*result),
                        status="checking_php")

    def _known_php_hint(self) -> str:
        """The usual-folder PHPs, listed for the user to choose (never run automatically)."""
        try:
            paths = actions.known_php_locations()
        except OSError:
            paths = []
        return self.t("php_known", paths="\n".join(paths[:6])) if paths else ""

    def _drain(self):
        # Reschedule in a finally: a callback that raises must never kill the drain loop (which
        # would leave _busy stuck True and freeze the UI). Each item is dispatched in its own
        # try/except so one bad callback cannot stop the rest or the reschedule.
        try:
            while True:
                try:
                    status, payload, on_ok = self._queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    if self._closing:                # the window is gone: only let the work end
                        self._busy = False
                        continue
                    if status == "silent":           # background result, no status change
                        on_ok(payload)
                    elif status == "ok":
                        self._busy = False           # cleared before on_ok, which may start the next op
                        self.status.config(text=self.t("done"))
                        (on_ok or (lambda r: None))(payload)
                    else:
                        self._busy = False
                        self.status.config(text=self.t("error"))
                        messagebox.showerror(self.t("error"), payload)
                except Exception as error:           # a callback failing never wedges the UI
                    self._busy = False
                    try:
                        messagebox.showerror(self.t("error"), str(error))
                    except Exception:  # nosec B110 # last resort: if even the dialog fails (Tk teardown), nothing else to do; finally still reschedules
                        pass
        finally:
            self.after(100, self._drain)

    def _fix_php(self, reason: str, cmd: str, php_var, retry) -> bool:
        """Offer to fix a missing or unusable PHP: on Windows download the official PHP 8 (next to
        the assistant) or install Microsoft's Visual C++ runtime; elsewhere show the install
        command. Returns True when it took over (a fix running in the background calls retry())."""
        import sys
        if sys.platform != "win32":
            if reason in ("not_found", "old", "no_tokenizer"):
                messagebox.showinfo(self.t("error"), self.t(
                    "php_install_hint", cmd=cmd, command=actions.php_install_hint())
                    + self._known_php_hint())
                return True
            return False
        if reason == "no_vcruntime":
            if not messagebox.askyesno(self.t("title"), self.t("vc_offer")):
                return False

            def install():
                import tempfile
                with tempfile.TemporaryDirectory() as work:
                    code = actions.install_vc_redist(Path(work))
                if not actions.vc_redist_installed(code):
                    raise ValueError(self.t("vc_failed", code=code))
            self._run_async(install, lambda _: retry(), status="vc_installing")
            return True
        if reason not in ("not_found", "old", "no_tokenizer"):   # another failure: just explain
            return False
        if not messagebox.askyesno(self.t("title"), self.t("php_offer_download", cmd=cmd)
                                   + self._known_php_hint()):
            return False
        dest = actions.php_home()
        if not actions.is_writable(dest):
            alt = actions.user_php_home()
            if not messagebox.askyesno(self.t("title"), self.t(
                    "php_folder_not_writable", folder=dest, alt=alt)):
                return True
            dest = alt

        def done(exe):
            self._php = str(exe)
            php_var.set(str(exe))
            messagebox.showinfo(self.t("done"), self.t("php_ready", version=exe.parent.name, path=exe))
            retry()
        self._run_async(lambda: actions.download_php(dest), done, status="php_downloading")
        return True

    def _encrypt_password(self, encrypt_var, name, confirm=True):
        """None if 'encrypt' is unticked, else the prompted password (raises on cancel)."""
        if not encrypt_var.get():
            return None
        pw = self._ask_password(name, confirm)
        if pw is None:
            raise ValueError("cancelled")
        return pw

    def _password_for(self, path_str):
        """Ask for a password only if the file is encrypted."""
        path = Path(path_str)
        if path.exists() and actions.is_encrypted(path):
            pw = self._ask_password(path.name, False)
            if pw is None:
                raise ValueError("cancelled")
            return pw
        return None

    # --- the store (projects, keys, master password, backups) -------------------------------------
    def _open_store(self, create: bool = True):
        """The store, opened on first use (created only when create). None if there is none yet."""
        if self._store is None:
            if not create and not self._store_path.exists():
                return None
            self._store = actions.a.Store(self._store_path, create=create)
        return self._store

    def _close_store(self):
        if self._store is not None:
            try:
                self._store.close()      # zeroes the data key it holds (best effort, see Store.lock)
            except Exception:  # nosec B110 # closing at exit: nothing left to report to
                pass
            self._store = None

    def _store_error(self, error) -> str:
        """A store error for the user, in their language when it is one of the common ones (the
        store's own messages are English)."""
        text = str(error)
        if self.lang == 0:
            return text
        for prefix, key in STORE_ERRORS:
            if text.startswith(prefix):
                return self.t(key) + "\n\n" + text
        return text

    def _store_ready(self) -> bool:
        """The store, unlocked; else ask to unlock it and return False."""
        try:
            store = self._open_store()
        except (OSError, ValueError, sqlite3.Error) as error:
            messagebox.showerror(self.t("error"), self._store_error(error))
            return False
        if store.locked:
            messagebox.showinfo(self.t("tab_store"), self.t("store_locked"))
            self._unlock_dialog()
            return False
        return True

    def _store_state_text(self) -> str:
        path = str(self._store_path)
        store = self._store
        if store is None:
            return self.t("store_state_closed" if self._store_path.exists() else "store_state_new", path=path)
        if store.locked:
            return self.t("store_state_locked", path=path)
        return self.t("store_state_open" if store.has_master else "store_state_none", path=path)

    def _refresh_store_views(self):
        """Redraw what shows the store. Never while an operation runs (its worker uses the same
        connection, maybe inside a transaction), and a store that cannot be read is reported in the
        status bar instead of breaking the window (audit 2026-11-29)."""
        if self._busy or self._closing:
            return
        for refresh in list(self._store_views):
            try:
                refresh()
            except tk.TclError:                       # a tab rebuilt meanwhile
                pass
            except (OSError, ValueError, sqlite3.Error) as error:
                if getattr(self, "status", None) is not None:
                    self.status.config(text=self.t("error") + ": " + self._store_error(error))
                break

    def _startup_unlock(self):
        """On start: a store with a master password asks for it (or the recovery code)."""
        try:
            store = self._open_store(create=False)
        except (OSError, ValueError, sqlite3.Error) as error:
            messagebox.showerror(self.t("error"), self._store_error(error))
            return
        if store is not None and store.locked:
            self._unlock_dialog()           # refreshes the views when the unlock ends
            return
        self._refresh_store_views()

    def _modal(self, title: str) -> tk.Toplevel:
        dialog = tk.Toplevel(self)
        dialog.title(title)
        dialog.transient(self)
        dialog.wait_visibility()            # a grab before the window is mapped fails on X11
        dialog.grab_set()
        return dialog

    def _unlock_dialog(self):
        if not self._idle():
            return
        try:
            store = self._open_store(create=False)
        except (OSError, ValueError, sqlite3.Error) as error:
            messagebox.showerror(self.t("error"), self._store_error(error))
            return
        if store is None or not store.locked:
            return
        dialog = self._modal(self.t("unlock_title"))
        ttk.Label(dialog, text=self.t("unlock_help"), padding=8).pack()
        ttk.Label(dialog, text=self.t("master_password")).pack()
        value = tk.StringVar()
        entry = ttk.Entry(dialog, textvariable=value, show="•", width=34)
        entry.pack(padx=10, pady=2)
        entry.focus_set()
        choice = {"action": None}

        def pick(action):
            choice["action"] = action
            dialog.destroy()
        buttons = ttk.Frame(dialog, padding=8)
        buttons.pack()
        ttk.Button(buttons, text=self.t("unlock"), command=lambda: pick("unlock")).pack(side="left", padx=3)
        ttk.Button(buttons, text=self.t("use_recovery"), command=lambda: pick("recover")).pack(side="left", padx=3)
        ttk.Button(buttons, text=self.t("skip"), command=lambda: pick(None)).pack(side="left", padx=3)
        dialog.bind("<Return>", lambda e: pick("unlock"))
        self.wait_window(dialog)
        if choice["action"] == "unlock":
            password = value.get().encode()
            value.set("")

            def failed_retry(message):
                messagebox.showerror(self.t("error"), message)
                self._unlock_dialog()
            self._run_store_op(lambda: store.unlock(password), lambda _: None, on_error=failed_retry)
        elif choice["action"] == "recover":
            self._recover_with_code()

    def _run_store_op(self, work, on_ok, on_error=None):
        """_run_async for a store operation. The views are refreshed afterwards, success or not
        (a failed operation may have changed part of what they show), and a failure goes to
        on_error, or to an error dialog."""
        def guarded():
            try:
                return ("ok", work())
            except Exception as error:                   # reported to the user below
                return ("error", error)

        def done(result):
            kind, payload = result
            if kind == "error":
                self.status.config(text=self.t("error"))
            self._refresh_store_views()
            if kind == "ok":
                on_ok(payload)
            elif on_error is not None:
                on_error(self._store_error(payload))
            else:
                messagebox.showerror(self.t("error"), self._store_error(payload))
        self._run_async(guarded, done)

    def _ask_text(self, title: str, prompt: str, initial: str = "") -> str | None:
        return simpledialog.askstring(title, prompt, initialvalue=initial, parent=self)

    def _ask_secret(self, title: str, prompt: str) -> str | None:
        """A one-line secret typed masked (the recovery code, as the command line reads it)."""
        dialog = self._modal(title)
        ttk.Label(dialog, text=prompt, padding=8).pack()
        value = tk.StringVar()
        entry = ttk.Entry(dialog, textvariable=value, show="•", width=34)
        entry.pack(padx=10, pady=2)
        entry.focus_set()
        result = {"value": None}

        def ok():
            result["value"] = value.get()
            value.set("")
            dialog.destroy()
        ttk.Button(dialog, text="OK", command=ok).pack(pady=8)
        dialog.bind("<Return>", lambda e: ok())
        self.wait_window(dialog)
        return result["value"]

    def _ask_new_password(self, name: str) -> bytes | None:
        """A new password (asked twice), at least 16 characters; None if cancelled."""
        while True:
            password = self._ask_password(name, True)
            if password is None:
                return None
            if len(password.decode("utf-8", "replace")) >= actions.MIN_PASSWORD:
                return password
            messagebox.showerror(self.t("error"), self.t("password_short", n=actions.MIN_PASSWORD))

    def _show_recovery_code(self, code: str) -> bool:
        """Show a new recovery code once; True only when the user typed it back (so it was saved)."""
        dialog = self._modal(self.t("recovery_title"))
        ttk.Label(dialog, text=self.t("recovery_text"), wraplength=460, padding=10).pack()
        shown = tk.StringVar(value=code)
        ttk.Entry(dialog, textvariable=shown, state="readonly", width=34,
                  font=("Courier", 13)).pack(padx=10, pady=4)
        ttk.Label(dialog, text=self.t("recovery_retype")).pack()
        typed = tk.StringVar()
        ttk.Entry(dialog, textvariable=typed, width=34).pack(padx=10, pady=4)
        result = {"ok": False}

        def ok():
            try:
                same = actions.a.normalize_recovery_code(typed.get()) == actions.a.normalize_recovery_code(code)
            except ValueError:
                same = False
            if not same:
                messagebox.showerror(self.t("error"), self.t("recovery_mismatch"), parent=dialog)
                return
            result["ok"] = True
            dialog.destroy()
        ttk.Button(dialog, text="OK", command=ok).pack(pady=8)
        self.wait_window(dialog)
        shown.set("")
        typed.set("")
        return result["ok"]

    def _recover_with_code(self):
        try:
            store = self._open_store(create=False)
        except (OSError, ValueError, sqlite3.Error) as error:
            messagebox.showerror(self.t("error"), self._store_error(error))
            return
        if store is None or not store.has_master:
            messagebox.showinfo(self.t("tab_store"), self.t("master_none"))
            return
        code = self._ask_secret(self.t("recovery_code"), self.t("recovery_code") + ":")
        if not code:
            return
        password = self._ask_new_password(self.t("new_master_password"))
        if password is None:
            return
        self._run_store_op(lambda: store.recover(code, password),
                           lambda _: messagebox.showinfo(self.t("done"), self.t("master_done")))

    def _with_master_confirmed(self, then):
        """Before a change that weakens or replaces the protection (change or remove the master
        password, export a private key): the master password again, checked off the UI thread,
        then then(). The store may have stayed unlocked for hours (audit 2026-11-29)."""
        store = self._store
        if store is None or not store.has_master:
            then()
            return
        password = self._ask_password(self.t("master_current"), False)
        if password is None:
            return
        self._run_store_op(lambda: store.check_master_password(password), lambda _: then())

    def _replace_after(self, out: Path, write):
        """write(path) into a new file next to out, then put it in place of out: the save dialog
        already asked whether to replace an existing file, and a failure leaves out as it was
        (the store never overwrites a file itself)."""
        tmp = out.with_name(f".{out.name}.new-{actions.a.secrets.token_hex(4)}")
        try:
            write(tmp)
            actions.a.replace_file(tmp, out)
        finally:
            if os.path.lexists(tmp):
                actions.a._unlink_secret(tmp)

    def _store_header(self, f):
        """The store's path and state, with Unlock / Lock (shared by the two store tabs)."""
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(0, 6))
        label = ttk.Label(bar, text=self._store_state_text(), foreground="#555")
        label.pack(side="left")

        def lock():
            if self._idle() and self._store is not None:
                self._store.lock()
                self._refresh_store_views()
        ttk.Button(bar, text=self.t("lock"), command=lock).pack(side="right")
        ttk.Button(bar, text=self.t("unlock"), command=self._unlock_dialog).pack(side="right", padx=4)
        self._store_views.append(lambda: label.config(text=self._store_state_text()))

    def _tab_projects(self, f):
        ttk.Label(f, text=self.t("projects_help"), wraplength=700, foreground="#555").pack(anchor="w", pady=(0, 6))
        self._store_header(f)
        body = ttk.Frame(f)
        body.pack(fill="both", expand=True)
        left = ttk.Frame(body)
        left.pack(side="left", fill="y")
        plist = tk.Listbox(left, height=16, width=28, exportselection=False)
        plist.pack(fill="y", expand=True)
        right = ttk.Frame(body, padding=(10, 0, 0, 0))
        right.pack(side="left", fill="both", expand=True)
        id_label = ttk.Label(right, text="", foreground="#555")
        id_label.pack(anchor="w")
        source = self._row(right, "source", "dir")
        output = self._row(right, "output", "dir")
        row = ttk.Frame(right)
        row.pack(fill="x", pady=3)
        ttk.Label(row, text=self.t("project_owner"), width=38, anchor="w").pack(side="left")
        owner = ttk.Combobox(row, state="readonly")
        owner.pack(side="left", fill="x", expand=True)
        ttk.Label(right, text=self.t("project_recipients")).pack(anchor="w")
        recipients = tk.Listbox(right, height=4, selectmode="multiple", exportselection=False)
        recipients.pack(fill="x")
        opts = ttk.LabelFrame(right, text=self.t("options"), padding=6)
        opts.pack(fill="x", pady=4)
        checks = {}
        grid = ttk.Frame(opts)
        grid.pack(fill="x")
        for i, (option, key) in enumerate(PROJECT_CHECKS):
            checks[option] = tk.BooleanVar(value=option == "enforce_manifest")
            ttk.Checkbutton(grid, text=self.t(key), variable=checks[option]).grid(
                row=i // 2, column=i % 2, sticky="w", padx=(0, 12))
        exclude = self._row(opts, "exclude")
        assets = self._row(opts, "assets")
        php = self._row(opts, "php_path", "file")
        # Options the command line or an imported package set and this editor has no control for
        # (bytecode, flattening, name obfuscation...): shown, kept on Save, and clearable here.
        hidden_row = ttk.Frame(opts)
        hidden_row.pack(fill="x", pady=(4, 0))
        hidden_label = ttk.Label(hidden_row, text="", foreground="#8a5a00", wraplength=520, justify="left")
        hidden_label.pack(side="left", fill="x", expand=True)
        last = ttk.Label(right, text="", foreground="#555")
        last.pack(anchor="w", pady=2)
        # shown: the (id, updated) of the project in the editor; extra: on/off choices for hidden
        # options not saved yet (from Recommended options).
        state = {"projects": [], "owners": [], "servers": [], "shown": None, "extra": {}}

        def hidden_options(options):
            shown = {option for option, _ in PROJECT_CHECKS} | {"exclude", "assets", "php"}
            return {k: v for k, v in options.items() if k not in shown and v not in (None, False, [], "")}

        def show_hidden(options):
            extra = hidden_options(options)
            hidden_label.config(text=self.t("project_hidden", names=", ".join(
                OPTION_FLAG.get(k, k) for k in sorted(extra))) if extra else "")
            clear_hidden.pack_forget()
            if extra:
                clear_hidden.pack(side="right")

        def keys_view():
            store = self._store
            keys = store.keys() if store is not None and not store.locked else []
            state["owners"] = [k for k in keys if k["kind"] == "envelock-owner"]
            state["servers"] = [k for k in keys if k["kind"] in ("envelock-recipient", "envelock-recipient-public")]
            owner.config(values=[k["label"] for k in state["owners"]])
            recipients.delete(0, "end")
            for k in state["servers"]:
                recipients.insert("end", k["label"])

        def choose_keys(owner_id, server_ids):
            owner.set(next((k["label"] for k in state["owners"] if k["id"] == owner_id), ""))
            recipients.selection_clear(0, "end")
            for i, k in enumerate(state["servers"]):
                if k["id"] in server_ids:
                    recipients.selection_set(i)

        def current_project():
            return next((p for p in state["projects"] if p["id"] == self._project_id), None)

        def fill(project):
            self._project_id = project["id"] if project else None
            state["shown"] = (project["id"], project.get("updated")) if project else None
            state["extra"] = {}
            id_label.config(text=self.t("project_uuid", uuid=project["uuid"]) if project else "")
            source.set((project.get("source") or "") if project else "")
            output.set((project.get("output") or "") if project else "")
            stored = project.get("options", {}) if project else {}
            options = dict(actions.a.PROJECT_OPTION_DEFAULTS, **stored)
            for option, var in checks.items():
                var.set(bool(options.get(option, False)))
            exclude.set(", ".join(options.get("exclude", [])))
            assets.set(", ".join(options.get("assets", [])))
            # The project's own PHP if it names one; else the one detected on this computer, shown
            # but never saved into the project (it is a path of this machine, audit 2026-11-29).
            php.set(stored.get("php") or self._php or "php")
            show_hidden(stored)
            choose_keys(project.get("owner_key") if project else None,
                        project.get("recipient_keys", []) if project else [])
            history = (project or {}).get("history") or []
            last.config(text=self.t("project_last", date=history[-1].get("date", ""), output=history[-1].get("output", ""))
                        if history else (self.t("project_never") if project else ""))

        def refresh():
            store = self._store
            # What the user chose in the editor and has not saved yet survives a refresh (going to the
            # Store tab to create a key used to drop every unsaved change, audit 2026-11-29).
            chosen_owner = next((k["id"] for k in state["owners"] if k["label"] == owner.get()), None)
            chosen_servers = [state["servers"][i]["id"] for i in recipients.curselection()
                              if i < len(state["servers"])]
            state["projects"] = store.projects() if store is not None and not store.locked else []
            keys_view()
            plist.delete(0, "end")
            for p in state["projects"]:
                plist.insert("end", p["name"])
            current = current_project()
            if current is not None:
                plist.selection_set(state["projects"].index(current))
            shown = (current["id"], current.get("updated")) if current is not None else None
            if current is None or shown != state["shown"]:
                fill(current)
            else:
                choose_keys(chosen_owner, chosen_servers)
        self._store_views.append(refresh)

        def selected(_event=None):
            if self._busy:                     # an operation runs on the project shown: keep it
                plist.selection_clear(0, "end")
                current = current_project()
                if current is not None:
                    plist.selection_set(state["projects"].index(current))
                return
            if plist.curselection():
                fill(state["projects"][plist.curselection()[0]])
        plist.bind("<<ListboxSelect>>", selected)

        def collect():
            """The editor's values as project changes (read on the UI thread)."""
            project = current_project()
            options = dict(project.get("options", {}))
            options.update(state["extra"])
            for option, var in checks.items():
                # enforce_manifest is on by default: store it only when turned off.
                on = var.get()
                if on == (option == "enforce_manifest"):
                    options.pop(option, None)
                else:
                    options[option] = on
            for option, var in (("exclude", exclude), ("assets", assets)):
                values = _split(var.get())
                if values:
                    options[option] = values
                else:
                    options.pop(option, None)
            cmd = php.get().strip()
            if cmd in ("", "php") or (cmd == self._php and "php" not in project.get("options", {})):
                options.pop("php", None)
            else:
                options["php"] = cmd
            owner_key = next((k["id"] for k in state["owners"] if k["label"] == owner.get()), None)
            servers = [state["servers"][i]["id"] for i in recipients.curselection()]
            return {"source": source.get().strip() or None, "output": output.get().strip() or None,
                    "owner_key": owner_key, "recipient_keys": servers, "options": options}

        def clear_hidden_options():
            if not self._idle() or current_project() is None:
                return
            project = current_project()
            for option in hidden_options(project.get("options", {})):
                state["extra"][option] = None
            show_hidden({k: v for k, v in dict(project.get("options", {}), **state["extra"]).items()
                         if v is not None})
            messagebox.showinfo(self.t("tab_projects"), self.t("project_hidden_cleared"))
        clear_hidden = ttk.Button(hidden_row, text=self.t("project_hidden_clear"), command=clear_hidden_options)

        def chosen() -> bool:
            if not self._idle() or not self._store_ready():
                return False
            if current_project() is None:
                messagebox.showinfo(self.t("tab_projects"), self.t("project_none"))
                return False
            return True

        def still(pid) -> bool:
            """The project an operation started on is still the one in the editor."""
            if self._project_id != pid:
                messagebox.showerror(self.t("error"), self.t("project_changed"))
                return False
            return True

        def new():
            if not self._idle() or not self._store_ready():
                return
            name = self._ask_text(self.t("project_new"), self.t("project_name") + ":")
            if not name:
                return
            store = self._store

            def created(project):
                self._project_id = project["id"]
                self._refresh_store_views()

            def failed(message):
                messagebox.showerror(self.t("error"), message)
            self._run_store_op(lambda: store.create_project(name), created, failed)

        def import_package(name=None, folder=None):
            if not self._idle() or not self._store_ready():
                return
            folder = folder or filedialog.askdirectory()
            if not folder:
                return
            store = self._store

            def imported(project):
                self._project_id = project["id"]
                self._refresh_store_views()

            def work():
                try:
                    return ("ok", store.import_project_from_package(Path(folder), name))
                except actions.a.StoreConflict as error:
                    return ("conflict", str(error))

            def done(result):
                kind, payload = result
                if kind == "ok":
                    imported(payload)
                    return
                # A project with that name exists already: ask for another name and try again.
                other = self._ask_text(self.t("project_import"), self.t("project_name_taken", detail=payload))
                if other:
                    import_package(other, folder)
            self._run_store_op(work, done)

        def rename():
            if not chosen():
                return
            current = current_project()
            name = self._ask_text(self.t("project_rename"), self.t("project_name") + ":", current["name"])
            if name:
                store, pid = self._store, current["id"]
                self._run_store_op(lambda: store.update_project(pid, name=name), lambda _: None)

        def delete():
            if not chosen():
                return
            current = current_project()
            if messagebox.askyesno(self.t("warning"), self.t("delete_confirm", name=current["name"])):
                store, pid = self._store, current["id"]

                def removed(_):
                    self._project_id = None
                    self._refresh_store_views()
                self._run_store_op(lambda: store.remove_project(pid), removed)

        def save():
            if not chosen():
                return
            changes, store, pid = collect(), self._store, self._project_id
            self._run_store_op(lambda: store.update_project(pid, **changes),
                               lambda _: messagebox.showinfo(self.t("done"), self.t("project_saved")))

        def recommend():
            if not chosen():
                return
            folder = source.get().strip()
            if not folder:
                messagebox.showerror(self.t("error"), self.t("field_required", name=self.t("source")))
                return
            pid = self._project_id

            def apply(result):
                if not still(pid):
                    return
                rec = result["recommendation"]
                # What the project already has (saved, plus options changed here and not yet saved)
                # decides whether --bytecode can be turned on: it needs the php, the emitter loader
                # and the deploy path, which only the user can provide.
                have = dict(current_project().get("options", {}), **state["extra"])
                switches = actions.a.recommendation_switches(rec, have)
                shown = {option for option, _ in PROJECT_CHECKS}
                for option, value in switches.items():
                    if option in checks:
                        checks[option].set(bool(value))
                    elif option not in shown:
                        state["extra"][option] = value or None
                excluded = actions.a.recommendation_exclude(rec)
                if excluded:
                    exclude.set(", ".join(dict.fromkeys(_split(exclude.get()) + excluded)))
                project = current_project()
                show_hidden({k: v for k, v in dict(project.get("options", {}), **state["extra"]).items()
                             if v is not None})
                bytecode_left = "--bytecode" in actions.a.recommendation_left_off(rec, have)
                messagebox.showinfo(self.t("project_recommend"),
                                    self.t("recommend_applied" if bytecode_left or "--bytecode" not in
                                           rec.get("on", []) else "recommend_applied_bytecode"))
            self._run_async(lambda: actions.recommend(Path(folder)), apply)

        def encrypt():
            if not chosen():
                return
            pid = self._project_id
            changes = collect()
            if not changes["owner_key"] or not changes["recipient_keys"] or not changes["source"] \
                    or not changes["output"]:
                messagebox.showerror(self.t("error"), self.t("field_required", name=", ".join(
                    self.t(k) for k in ("project_owner", "project_recipients", "source", "output"))))
                return
            options = changes["options"]
            if options.get("bytecode") and not options.get("deploy_root"):
                messagebox.showerror(self.t("error"), self.t("project_bytecode"))
                return
            needs_php = any(options.get(o) for o in actions.a.PHP_PARSING_OPTIONS)
            cmd = options.get("php") or php.get().strip() or self._php or "php"

            def go():
                if not self._idle() or not still(pid):     # nothing may have started meanwhile
                    return
                store = self._store
                password = None
                if store.key_needs_password(changes["owner_key"]):
                    label = next(k["label"] for k in state["owners"] if k["id"] == changes["owner_key"])
                    password = self._ask_password(label, False)
                    if password is None:
                        return
                if not self._idle() or not still(pid):     # checked again before the folder is touched
                    return
                out_path = Path(changes["output"])
                if out_path.exists():
                    try:
                        out_path.rmdir()               # an existing EMPTY folder, as in the Encrypt tab
                    except OSError:
                        messagebox.showerror(self.t("error"), self.t("out_exists_not_empty"))
                        return
                warn_prepend = bool(options.get("include_protection") and not options.get("no_prepend"))

                def work():
                    store.update_project(pid, **changes)
                    return store.pack_project(pid, password, php=cmd if needs_php else None)

                def report(info):
                    text, warned = self._pack_summary(info, warn_prepend)
                    (messagebox.showwarning if warned else messagebox.showinfo)(self.t("done"), text)
                self._run_store_op(work, report)

            if needs_php:
                def php_checked(reason, detail):
                    if reason != "ok":
                        # Offer a download / runtime install (it re-runs Encrypt now when ready).
                        if not self._fix_php(reason, cmd, php, encrypt):
                            hint = self._known_php_hint() if reason == "not_found" else ""
                            messagebox.showerror(self.t("error"), self.t("php_" + reason, cmd=cmd, detail=detail) + hint)
                        return
                    go()
                self._check_php_async(cmd, php_checked)
                return
            go()

        buttons = ttk.Frame(left)
        buttons.pack(fill="x", pady=4)
        for key, command in (("project_new", new), ("project_import", import_package),
                             ("project_rename", rename), ("project_delete", delete)):
            ttk.Button(buttons, text=self.t(key), command=command).pack(fill="x", pady=1)
        actions_row = ttk.Frame(right)
        actions_row.pack(fill="x", pady=6)
        ttk.Button(actions_row, text=self.t("project_save"), command=save).pack(side="left")
        ttk.Button(actions_row, text=self.t("project_recommend"), command=recommend).pack(side="left", padx=6)
        ttk.Button(actions_row, text=self.t("project_encrypt"), command=encrypt).pack(side="right")

    def _tab_store(self, f):
        self._store_header(f)
        master = ttk.LabelFrame(f, text=self.t("master_password"), padding=6)
        master.pack(fill="x", pady=4)
        keys_frame = ttk.LabelFrame(f, text=self.t("store_keys"), padding=6)
        keys_frame.pack(fill="both", expand=True, pady=4)
        tree = ttk.Treeview(keys_frame, columns=("kind",), height=7, selectmode="browse")
        tree.heading("#0", text=self.t("label"))
        tree.heading("kind", text="")
        tree.pack(side="left", fill="both", expand=True)
        key_buttons = ttk.Frame(keys_frame)
        key_buttons.pack(side="left", padx=6, fill="y")
        backups = ttk.LabelFrame(f, text=self.t("store_backups"), padding=6)
        backups.pack(fill="x", pady=4)
        kinds = {"envelock-owner": "kind_owner", "envelock-recipient": "kind_recipient",
                 "envelock-recipient-public": "kind_public", "envelock-developer-public": "kind_developer"}
        listed = {"keys": []}

        def refresh():
            tree.delete(*tree.get_children())
            store = self._store
            listed["keys"] = store.keys() if store is not None and not store.locked else []
            for k in listed["keys"]:
                tree.insert("", "end", iid=str(k["id"]), text=k["label"], values=(self.t(kinds[k["kind"]]),))
        self._store_views.append(refresh)

        def selected_key():
            chosen = tree.selection()
            if not chosen:
                messagebox.showinfo(self.t("tab_store"), self.t("store_pick_key"))
                return None
            key_id = int(chosen[0])
            return next((k for k in listed["keys"] if k["id"] == key_id), None)

        def ready_with(need_master):
            """Idle, unlocked, and the store has (need_master=True) or has not (False) a master
            password; else say why the button does nothing now."""
            if not self._idle() or not self._store_ready():
                return None
            store = self._store
            if need_master is not None and store.has_master != need_master:
                messagebox.showinfo(self.t("master_password"),
                                    self.t("master_none" if need_master else "master_already"))
                return None
            return store

        # master password
        def set_master():
            store = ready_with(False)
            if store is None:
                return
            if not messagebox.askyesno(self.t("master_password"), self.t("master_set_warn")):
                return
            password = self._ask_new_password(self.t("master_password"))
            if password is None:
                return
            passwords = {}
            for k in store.keys():
                if store.key_needs_password(k["id"]):
                    pw = self._ask_password(self.t("keys_password_for", label=k["label"]), False)
                    if pw is None:
                        return
                    passwords[k["id"]] = (k["label"], pw)

            def verified(_):
                # Every key password is right: only now is a recovery code shown (a wrong one used to
                # be found after the user had written down a code that never took effect).
                code = actions.a.new_recovery_code()
                if not self._show_recovery_code(code):
                    return
                by_label = {label: pw for label, pw in passwords.values()}
                changed = self.t("err_changed_retry")

                def key_password(label):
                    if label not in by_label:      # a key added meanwhile, by another window
                        raise ValueError(changed)
                    return by_label[label]
                self._run_store_op(lambda: store.set_master_password(password, key_password, code),
                                   lambda _: messagebox.showinfo(self.t("done"), self.t("master_done")))
            self._run_store_op(lambda: [store.private_key(key_id, pw) for key_id, (_, pw) in passwords.items()],
                               verified)

        def change_master():
            store = ready_with(True)
            if store is None:
                return

            def go():
                password = self._ask_new_password(self.t("new_master_password"))
                if password is not None:
                    self._run_store_op(lambda: store.change_master_password(password),
                                       lambda _: messagebox.showinfo(self.t("done"), self.t("master_done")))
            self._with_master_confirmed(go)

        def remove_master():
            store = ready_with(True)
            if store is None:
                return

            def go():
                messagebox.showinfo(self.t("master_remove"), self.t("master_remove_help"))
                password = self._ask_new_password(self.t("store_keys"))
                if password is not None:
                    self._run_store_op(lambda: store.remove_master_password(password),
                                       lambda _: messagebox.showinfo(self.t("done"), self.t("master_removed")))
            self._with_master_confirmed(go)

        def new_code():
            store = ready_with(True)
            if store is None:
                return
            code = actions.a.new_recovery_code()
            if self._show_recovery_code(code):
                self._run_store_op(lambda: store.new_recovery_code(code),
                                   lambda _: messagebox.showinfo(self.t("done"), self.t("recovery_done")))

        def recover():
            if self._idle():
                self._recover_with_code()
        for key, command in (("master_set", set_master), ("master_change", change_master),
                             ("master_remove", remove_master), ("master_new_code", new_code),
                             ("master_recover", recover)):
            ttk.Button(master, text=self.t(key), command=command).pack(side="left", padx=2)

        # keys
        def create(kind):
            store = ready_with(None)
            if store is None:
                return
            label = self._ask_text(self.t("store_key_label"), self.t("store_key_label") + ":")
            if not label:
                return
            password = None
            if not store.has_master:
                password = self._ask_new_password(label)
                if password is None:
                    return
            make = (lambda: actions.a.make_owner(with_recovery=True)) if kind == "owner" else \
                (lambda: actions.a.make_recipient(label))
            # The store is now the key's only copy: say so, as the Keys tab does for a key file.
            self._run_store_op(lambda: store.add_key(make(), label, password),
                               lambda _: messagebox.showwarning(self.t("key_created_title"),
                                                                self.t("store_key_created", label=label)))

        def import_files():
            store = ready_with(None)
            if store is None:
                return
            jobs = []
            for path in filedialog.askopenfilenames(filetypes=_JSON):
                path = Path(path)
                kind = actions.file_kind(path)
                if kind not in ("envelock-encrypted", *actions.a.STORE_KEY_KINDS):
                    messagebox.showerror(self.t("error"), self.t(
                        "store_not_a_key", name=path.name, got=self.t(KIND_STRING.get(kind, "kind_unknown"))))
                    return
                file_pw = store_pw = None
                if kind == "envelock-encrypted":
                    file_pw = self._ask_password(path.name, False)
                    if file_pw is None:
                        return
                    # Kept under the file's own password in a store without a master password: a
                    # password shorter than the store allows needs a new one.
                    if not store.has_master and \
                            len(file_pw.decode("utf-8", "replace")) < actions.MIN_PASSWORD:
                        messagebox.showinfo(self.t("store_import"), self.t("store_import_short", name=path.name))
                        store_pw = self._ask_new_password(path.name)
                        if store_pw is None:
                            return
                elif kind in actions.a.STORE_PRIVATE_KINDS and not store.has_master:
                    store_pw = self._ask_new_password(path.name)
                    if store_pw is None:
                        return
                jobs.append((path, None, file_pw, store_pw))
            if jobs:
                import_jobs(store, jobs)

        def import_jobs(store, jobs):
            """Import file by file: one failing does not stop the rest, and the report names which
            went in and which did not (and why); a label already taken asks for another one."""
            def work():
                results = []
                for job in jobs:
                    path, label, file_pw, store_pw = job
                    try:
                        store.import_key_file(path, label, file_pw, store_pw)
                        results.append((job, None, False))
                    except actions.a.StoreConflict as error:
                        results.append((job, str(error), True))
                    except (OSError, ValueError, sqlite3.Error) as error:
                        results.append((job, self._store_error(error), False))
                return results

            def report(results):
                good = [job[0].name for job, error, _ in results if error is None]
                bad = [f"{job[0].name}: {error}" for job, error, conflict in results if error and not conflict]
                lines = []
                if good:
                    lines.append(self.t("import_ok", names=", ".join(good)))
                if bad:
                    lines.append(self.t("import_failed", items="\n".join(bad)))
                if lines:
                    (messagebox.showwarning if bad else messagebox.showinfo)(self.t("store_import"), "\n\n".join(lines))
                retry = []
                for job, error, conflict in results:
                    if conflict:
                        label = self._ask_text(self.t("store_key_label"),
                                               self.t("store_label_taken", name=job[0].name, detail=error))
                        if label:
                            retry.append((job[0], label, job[2], job[3]))
                if retry:
                    import_jobs(store, retry)
            self._run_store_op(work, report)

        def export(public):
            store = ready_with(None)
            if store is None:
                return
            key = selected_key()
            if key is None:
                return
            key_id, label = key["id"], key["label"]
            private = key["kind"] in actions.a.STORE_PRIVATE_KINDS
            if public or not private:
                # An owner's public half is a developer descriptor (Identity tab, Verify tab), not a
                # server .pub.json, and is named so (audit 2026-11-29).
                is_dev = key["kind"] in ("envelock-owner", "envelock-developer-public")
                suggested = label + (".developer.json" if is_dev else ".pub.json")
            else:
                suggested = label + ".enc.json"

            def go():
                out = filedialog.asksaveasfilename(defaultextension=".json", initialfile=suggested, filetypes=_JSON)
                if not out:
                    return
                key_pw = file_pw = None
                if private and not public:
                    if store.key_needs_password(key_id):
                        key_pw = self._ask_password(label, False)
                        if key_pw is None:
                            return
                    file_pw = self._ask_new_password(Path(out).name)
                    if file_pw is None:
                        return
                target = Path(out)
                self._run_store_op(
                    lambda: self._replace_after(target, lambda tmp: store.export_key(
                        key_id, tmp, file_pw, key_pw, public=public)),
                    lambda _: messagebox.showinfo(self.t("done"), self.t("saved_at", path=out)))
            if private and not public:
                self._with_master_confirmed(go)
            else:
                go()

        def remove():
            store = ready_with(None)
            if store is None:
                return
            key = selected_key()
            if key is not None and messagebox.askyesno(
                    self.t("warning"), self.t("delete_confirm", name=key["label"])):
                key_id = key["id"]
                self._run_store_op(lambda: store.remove_key(key_id), lambda _: None)
        for key, command in (("store_create_owner", lambda: create("owner")),
                             ("store_create_recipient", lambda: create("recipient")),
                             ("store_import", import_files),
                             ("store_export_public", lambda: export(True)),
                             ("store_export_private", lambda: export(False)),
                             ("store_remove_key", remove)):
            ttk.Button(key_buttons, text=self.t(key), command=command).pack(fill="x", pady=1)

        # backups
        def backup():
            store = ready_with(None)
            if store is None:
                return
            out = filedialog.asksaveasfilename(
                defaultextension=".backup", filetypes=[("Envelock backup", "*.backup")] + ANY_FILES,
                initialfile=time.strftime("envelock-store-%Y%m%d.backup"))
            if not out:
                return
            password = self._ask_new_password(self.t("backup_password"))
            if password is not None:
                target = Path(out)
                self._run_store_op(lambda: self._replace_after(target, lambda tmp: store.backup(tmp, password)),
                                   lambda _: messagebox.showinfo(self.t("done"), self.t("backup_done", path=out)))

        def restore():
            if not self._idle():
                return
            path = filedialog.askopenfilename(filetypes=[("Envelock backup", "*.backup")] + ANY_FILES)
            if not path or not messagebox.askyesno(self.t("backup_restore"), self.t("restore_confirm")):
                return
            password = self._ask_password(self.t("backup_password"), False)
            if password is None:
                return
            self._close_store()
            self._project_id = None
            target = self._store_path

            def done(info):
                kept = info.get("previous_store_kept_as")
                messagebox.showinfo(self.t("done"), self.t("restore_done", path=kept) if kept
                                    else self.t("restore_done_new"))
                self._startup_unlock()
            self._run_store_op(lambda: actions.a.Store.restore(Path(path), password, target), done)
        ttk.Button(backups, text=self.t("backup_create"), command=backup).pack(side="left", padx=2)
        ttk.Button(backups, text=self.t("backup_restore"), command=restore).pack(side="left", padx=2)

    # --- tabs ---------------------------------------------------------------------------------
    def _tab_pack(self, f):
        ttk.Label(f, text=self.t("pack_help"), wraplength=660, foreground="#555").pack(anchor="w", pady=(0, 8))
        owner = self._row(f, "owner_file", "file")

        recip_frame = ttk.LabelFrame(f, text=self.t("recipients") + "  (.pub.json)", padding=6)
        recip_frame.pack(fill="x", pady=4)
        ttk.Label(recip_frame, text=self.t("recipients_help"), wraplength=560,
                  foreground="#555").pack(anchor="w")
        inner = ttk.Frame(recip_frame)
        inner.pack(fill="x")
        recip_list = tk.Listbox(inner, height=3)
        recip_list.pack(side="left", fill="x", expand=True)
        buttons = ttk.Frame(inner)
        buttons.pack(side="left", padx=4)

        def add_recipient():
            path = filedialog.askopenfilename(filetypes=_PUB)
            if path and self._kind_ok(path, {"envelock-recipient-public"}):
                recip_list.insert("end", path)
        ttk.Button(buttons, text=self.t("add"), command=add_recipient).pack(fill="x")
        ttk.Button(buttons, text=self.t("remove"),
                   command=lambda: [recip_list.delete(i) for i in reversed(recip_list.curselection())]).pack(fill="x")

        proj_frame = ttk.Frame(f)
        proj_frame.pack(fill="x", pady=3)
        ttk.Label(proj_frame, text=self.t("project_id"), width=38, anchor="w").pack(side="left")
        project = tk.StringVar()
        ttk.Entry(proj_frame, textvariable=project).pack(side="left", fill="x", expand=True)
        ttk.Button(proj_frame, text=self.t("new_project"),
                   command=lambda: project.set(actions.new_project())).pack(side="left", padx=4)

        source = self._row(f, "source", "dir")
        output = self._row(f, "output", "dir")
        # When the project folder is chosen, suggest a sibling "<name> cifrado" as the output,
        # unless the user already typed one.
        def suggest_output(*_):
            src = source.get().strip()
            if src and not output.get().strip():
                p = Path(src)
                output.set(str(p.with_name(p.name + " cifrado")))
        source.trace_add("write", suggest_output)

        opts = ttk.LabelFrame(f, text=self.t("options"), padding=6)
        opts.pack(fill="x", pady=4)
        strip = tk.BooleanVar()
        obf = tk.BooleanVar()
        comp = tk.BooleanVar()
        enc = tk.BooleanVar()
        meth = tk.BooleanVar()
        prop = tk.BooleanVar()
        flow = tk.BooleanVar()
        vault = tk.BooleanVar()
        inc = tk.BooleanVar()
        prep = tk.BooleanVar()
        ffi = tk.BooleanVar()
        seal = tk.BooleanVar()
        enfman = tk.BooleanVar(value=True)   # runtime manifest on by default (parity with the CLI)
        man = tk.BooleanVar()                # signed JSON manifest, for the Verify tab (off by default)
        for var, key in ((strip, "opt_strip"), (obf, "opt_obf"), (comp, "opt_compact"),
                         (enc, "opt_encstr"), (meth, "opt_methods"), (prop, "opt_props"),
                         (flow, "opt_flow"), (vault, "opt_vault"), (inc, "opt_inc"), (prep, "opt_prepend"),
                         (ffi, "opt_ffi"), (seal, "opt_sealed"), (enfman, "opt_enforce_manifest"),
                         (man, "opt_manifest")):
            ttk.Checkbutton(opts, text=self.t(key), variable=var).pack(anchor="w")
        exclude = self._row(opts, "exclude")
        assets = self._row(opts, "assets")
        php = self._row(opts, "php_path", "file")
        php.set(self._php or "php")
        self._php_var = php

        def run():
            if not self._idle():
                return
            if not self._need(owner_file=owner, source=source, output=output, project_id=project):
                return
            recipients = list(recip_list.get(0, "end"))
            if not recipients:
                messagebox.showerror(self.t("error"), self.t("field_required", name=self.t("recipients")))
                return
            # The source transformations run the user's PHP: check it before anything else, off
            # the UI thread (the probe may take up to 30 s), then continue in php_checked.
            if (strip.get() or obf.get() or comp.get() or enc.get() or meth.get()
                    or prop.get() or flow.get() or vault.get()):
                cmd = php.get().strip() or "php"

                def php_checked(reason, detail):
                    if reason != "ok":
                        # Offer a download / runtime install (it re-runs this when ready); else explain.
                        if not self._fix_php(reason, cmd, php, run):
                            hint = self._known_php_hint() if reason == "not_found" else ""
                            messagebox.showerror(self.t("error"),
                                                 self.t("php_" + reason, cmd=cmd, detail=detail) + hint)
                        return
                    proceed(recipients)
                self._check_php_async(cmd, php_checked)
                return
            proceed(recipients)

        def proceed(recipients):
            # Ask for (and decrypt) the key passwords FIRST, before touching the output folder: the
            # old order removed an existing empty output folder and only then prompted, so cancelling
            # the password dialog deleted a folder the user had just created (ENV-2026-21).
            try:
                owner_pw = self._password_for(owner.get())
                # A recipient should be a public .pub.json (no password). If an encrypted private
                # recipient was chosen by mistake, ask for its password instead of failing.
                recipient_pws = [self._password_for(r) for r in recipients]
            except ValueError:
                return
            if not self._idle():          # nothing may have started meanwhile: check before rmdir
                return
            # The output must be a new folder. The folder picker can only select an existing one,
            # so accept an existing EMPTY folder (remove it so pack recreates it); refuse a
            # non-empty one with a clear message.
            out_path = Path(output.get())
            if out_path.exists():
                try:
                    out_path.rmdir()               # succeeds only if it is empty
                except OSError:
                    messagebox.showerror(self.t("error"), self.t("out_exists_not_empty"))
                    return

            # Every field is read here, on the UI thread: a worker must not touch Tk variables.
            args = (Path(owner.get()), owner_pw, [Path(r) for r in recipients], project.get().strip(),
                    Path(source.get()), Path(output.get()))
            kwargs = dict(
                recipient_passwords=recipient_pws,
                assets=_split(assets.get()), exclude=_split(exclude.get()),
                strip_comments=strip.get(), obfuscate=obf.get(), compact=comp.get(),
                encode_strings=enc.get(), obfuscate_methods=meth.get(),
                obfuscate_properties=prop.get(),
                obfuscate_flow=flow.get(), vault_strings=vault.get(),
                include_protection=inc.get(), no_prepend=prep.get(), no_ffi=ffi.get(),
                sealed=seal.get(), enforce_manifest=enfman.get(), manifest=man.get(),
                php=php.get() or "php")

            def work():
                return actions.pack(*args, **kwargs)

            warn_prepend = inc.get() and not prep.get()

            def report(info):
                text, warned = self._pack_summary(info, warn_prepend)
                (messagebox.showwarning if warned else messagebox.showinfo)(self.t("done"), text)

            self._run_async(work, report)

        ttk.Button(f, text=self.t("run"), command=run).pack(pady=8)

    def _pack_summary(self, info, warn_prepend: bool) -> tuple[str, bool]:
        """The text shown after a pack, and whether it carries a warning (pure, so it is testable).
        It used to show only the counts: the syntax errors pack found (C-17), the files it could not
        obfuscate and the C-30 advisory went to stderr, which the windowed assistant does not have,
        so the user saw a plain success (audit 2026-11-17)."""
        text = self.t("pack_ok", n=info["protected_files"], a=info["copied_assets"],
                      p=info["project_id"], s=info["serial"])
        extra = [self.t("asset_not_copied", asset=m["asset"], reason=m["reason"])
                 for m in info.get("assets_not_copied", [])]
        extra += [self.t("pack_syntax", detail=w) for w in info.get("syntax_warnings", [])]
        halted = info.get("files_not_token_transformed") or []
        if halted and not info.get("bytecode"):
            extra.append(self.t("pack_not_transformed", n=len(halted), files=", ".join(halted)))
        if warn_prepend:
            extra.append(self.t("pack_inc_no_prepend"))
        vendor = info.get("vendor_encrypted")
        if vendor:
            extra.append(self.t("pack_vendor_ip" if info.get("include_protection") else "pack_vendor",
                                n=vendor["files"], mb=f"{vendor['bytes'] / 1048576:.1f}"))
        # The memory ceiling is information, not a warning: it is always shown and never marks the result.
        mem = info.get("memory_estimate")
        note = ""
        if mem and mem.get("protected_files"):
            low, high = mem["worst_case_extra_mb"]
            amount = (self.t("mem_lt") if high < 0.05 else
                      self.t("mem_upto", high=f"{high:.1f}") if low < 0.05 else
                      self.t("mem_range", low=f"{low:.1f}", high=f"{high:.1f}"))
            limit_mb = actions.a.PHP_DEFAULT_MEMORY_LIMIT_MB
            note = self.t("pack_memory", n=mem["protected_files"],
                          size=actions.a._size(mem["protected_source_bytes"]), extra=amount,
                          limit=self.t("pack_memory_limit", mb=limit_mb) if high > limit_mb else "")
        return text + "".join(extra) + note, bool(extra)

    def _tab_keys(self, f):
        ttk.Label(f, text=self.t("keys_help"), wraplength=660, foreground="#555").pack(anchor="w", pady=(0, 4))
        ttk.Label(f, text=self.t("keys_naming"), wraplength=680, foreground="#1a6b3a",
                  justify="left", font=("TkFixedFont", 9)).pack(anchor="w", pady=(0, 8))

        box = ttk.LabelFrame(f, text=self.t("create_owner"), padding=6)
        box.pack(fill="x", pady=4)
        owner_out = self._row(box, "out_file", "savefile")
        owner_out.set("owner.enc.json")
        recovery = tk.BooleanVar(value=True)
        ttk.Checkbutton(box, text=self.t("with_recovery"), variable=recovery).pack(anchor="w")
        enc1 = self._encrypt_check(box)
        ttk.Button(box, text=self.t("create"), command=lambda: self._do_create_owner(
            owner_out, recovery, enc1)).pack(anchor="e")

        box = ttk.LabelFrame(f, text=self.t("create_recipient"), padding=6)
        box.pack(fill="x", pady=4)
        rec_out = self._row(box, "out_file", "savefile")
        rec_out.set("servidor1.enc.json")
        label = self._row(box, "label")
        # Suggest "<label>.enc.json" while the save field is still a bare suggestion (no folder).
        label.trace_add("write", lambda *a: _suggest(rec_out, label.get(), ".enc.json"))
        enc2 = self._encrypt_check(box)
        ttk.Button(box, text=self.t("create"), command=lambda: self._do_create_recipient(
            rec_out, label, enc2)).pack(anchor="e")

        box = ttk.LabelFrame(f, text=self.t("export_public"), padding=6)
        box.pack(fill="x", pady=4)
        rec_in = self._row(box, "recipient_file", "file")
        pub_out = self._row(box, "out_file", "savefile")
        pub_out.set("servidor1.pub.json")
        # Suggest "<recipient name>.pub.json" from the chosen recipient file.
        rec_in.trace_add("write", lambda *a: _suggest(
            pub_out, Path(rec_in.get()).name.split(".")[0], ".pub.json"))
        ttk.Button(box, text=self.t("create"), command=lambda: self._do_export_public(
            rec_in, pub_out)).pack(anchor="e")

        box = ttk.LabelFrame(f, text=self.t("export_developer"), padding=6)
        box.pack(fill="x", pady=4)
        own_in = self._row(box, "owner_file", "file")
        dev_out = self._row(box, "out_file", "savefile")
        dev_out.set("developer.json")
        ttk.Button(box, text=self.t("create"), command=lambda: self._do_export_developer(
            own_in, dev_out)).pack(anchor="e")

    def _encrypt_check(self, parent):
        var = tk.BooleanVar(value=True)
        ttk.Checkbutton(parent, text=self.t("encrypt"), variable=var).pack(anchor="w")
        return var

    def _do_create_owner(self, out, recovery, enc):
        if not self._idle():
            return
        if not self._need(out_file=out):
            return
        try:
            pw = self._encrypt_password(enc, Path(out.get()).name)
        except ValueError:
            return
        path, encrypted, with_recovery = out.get(), enc.get(), recovery.get()
        self._run_async(lambda: actions.create_owner(Path(path), with_recovery, pw, encrypted),
                        lambda r: self._key_saved("owner_created", path, encrypted))

    def _do_create_recipient(self, out, label, enc):
        if not self._idle():
            return
        if not self._need(out_file=out, label=label):
            return
        try:
            pw = self._encrypt_password(enc, Path(out.get()).name)
        except ValueError:
            return
        path, encrypted, name = out.get(), enc.get(), label.get()
        self._run_async(lambda: actions.create_recipient(Path(path), name, pw, encrypted),
                        lambda r: self._key_saved("recipient_created", path, encrypted))

    def _key_saved(self, key, path, encrypted):
        """Emphatic post-creation notice: a generated key cannot be recovered, so the user MUST back it
        up now (addresses the request to insist on saving the keys)."""
        pw = self.t("pw_remember") if encrypted else self.t("pw_none")
        messagebox.showwarning(self.t("key_created_title"), self.t(key).format(path=path, pw=pw))

    def _do_export_public(self, rec_in, pub_out):
        if not self._idle():
            return
        if not self._need(recipient_file=rec_in, out_file=pub_out):
            return
        try:
            pw = self._password_for(rec_in.get())
        except ValueError:
            return
        source, target = rec_in.get(), pub_out.get()
        self._run_async(lambda: actions.export_public(Path(source), pw, Path(target)),
                        lambda r: messagebox.showinfo(self.t("done"), self.t("saved_at", path=target)))

    def _do_export_developer(self, own_in, dev_out):
        if not self._idle():
            return
        if not self._need(owner_file=own_in, out_file=dev_out):
            return
        try:
            pw = self._password_for(own_in.get())
        except ValueError:
            return
        source, target = own_in.get(), dev_out.get()
        self._run_async(lambda: actions.export_developer(Path(source), pw, Path(target)),
                        lambda r: messagebox.showinfo(self.t("done"), self.t("saved_at", path=target)))

    def _tab_identity(self, f):
        ttk.Label(f, text=self.t("identity_help"), wraplength=660, foreground="#555").pack(anchor="w", pady=(0, 6))
        identity = self._row(f, "identity_file", "savefile")
        identity.set("identity-servidor1.bin")

        box = ttk.LabelFrame(f, text=self.t("id_add"), padding=6)
        box.pack(fill="x", pady=3)
        ttk.Label(box, text=self.t("id_add_help"), wraplength=560, foreground="#555").pack(anchor="w")
        rec = self._row(box, "recipient_file", "file")
        own = self._row(box, "owner_file", "file")

        def add():
            if not self._idle():
                return
            if not self._need(identity_file=identity, recipient_file=rec, owner_file=own):
                return
            try:
                rpw, opw = self._password_for(rec.get()), self._password_for(own.get())
            except ValueError:
                return
            paths = Path(identity.get()), Path(rec.get()), Path(own.get())
            self._run_async(lambda: actions.identity_add_recipient(paths[0], paths[1], rpw, paths[2], opw),
                            self._identity_ok)
        ttk.Button(box, text=self.t("add"), command=add).pack(anchor="e")

        def run(work, fields, *extra):
            """work(identity, values...) off the UI thread, every value read here first: fields
            (required, named for the message) and extra variables (checkboxes)."""
            if self._idle() and self._need(identity_file=identity, **fields):
                values = [Path(identity.get())] + [var.get() for var in (*fields.values(), *extra)]
                self._run_async(lambda: work(*values), self._identity_ok)

        box = ttk.LabelFrame(f, text=self.t("id_set_dev"), padding=6)
        box.pack(fill="x", pady=3)
        dev = self._row(box, "developer_file", "file")
        ttk.Button(box, text=self.t("add"), command=lambda: run(
            lambda ident, d: actions.identity_set_developer(ident, Path(d)),
            {"developer_file": dev})).pack(anchor="e")

        box = ttk.LabelFrame(f, text=self.t("id_remove_recipient"), padding=6)
        box.pack(fill="x", pady=3)
        pub = self._row(box, "public_file", "file")
        ttk.Button(box, text=self.t("remove"), command=lambda: run(
            lambda ident, p: actions.identity_remove_recipient(ident, Path(p)),
            {"public_file": pub})).pack(anchor="e")

        box = ttk.LabelFrame(f, text=self.t("id_remove_dev"), padding=6)
        box.pack(fill="x", pady=3)
        dev_id = self._row(box, "developer_id")
        ttk.Button(box, text=self.t("remove"), command=lambda: run(
            lambda ident, d: actions.identity_remove_developer(ident, d),
            {"developer_id": dev_id})).pack(anchor="e")

        box = ttk.LabelFrame(f, text=self.t("id_min"), padding=6)
        box.pack(fill="x", pady=3)
        pkg = self._row(box, "package_dir", "dir")
        mindown = tk.BooleanVar()
        ttk.Checkbutton(box, text=self.t("opt_allow_downgrade"), variable=mindown).pack(anchor="w")
        ttk.Button(box, text=self.t("run"), command=lambda: run(
            lambda ident, package, downgrade: actions.identity_set_minimum(
                ident, package=Path(package), allow_downgrade=downgrade),
            {"package_dir": pkg}, mindown)).pack(anchor="e")

    def _identity_ok(self, _result):
        messagebox.showinfo(self.t("done"), self.t("done") + "\n\n" + self.t("restart_note"))

    def _tab_rotate(self, f):
        ttk.Label(f, text=self.t("rotate_help"), wraplength=660, foreground="#555").pack(anchor="w", pady=(0, 6))

        box = ttk.LabelFrame(f, text=self.t("new_recovery"), padding=6)
        box.pack(fill="x", pady=3)
        own = self._row(box, "owner_file", "file")

        def new_rec():
            if not self._idle():
                return
            if not self._need(owner_file=own):
                return
            try:
                pw = self._password_for(own.get())
            except ValueError:
                return
            owner_path = Path(own.get())
            self._run_async(lambda: actions.rotate_new_recovery(owner_path, pw, pw is not None),
                            lambda r: messagebox.showinfo(self.t("done"), self.t("done")))
        ttk.Button(box, text=self.t("run"), command=new_rec).pack(anchor="e")

        box = ttk.LabelFrame(f, text=self.t("promote_recovery"), padding=6)
        box.pack(fill="x", pady=3)
        own2 = self._row(box, "owner_file", "file")
        out = self._row(box, "new_owner_file", "savefile")
        out.set("owner-nuevo.enc.json")

        def promote():
            if not self._idle():
                return
            if not self._need(owner_file=own2, new_owner_file=out):
                return
            try:
                pw = self._password_for(own2.get())
                # The new owner file holds fresh private signing keys: always offer to encrypt it,
                # regardless of whether the source was encrypted (ENV-AUD-16). Writing it in plain
                # text requires an explicit, informed confirmation.
                outpw = self._ask_password(Path(out.get()).name, True)
                if outpw is None:
                    return                                      # cancelled
                if outpw == b"":
                    if not messagebox.askyesno(self.t("warning"), self.t("promote_plaintext_warn")):
                        return
                    outpw = None                                # unencrypted, knowingly
            except ValueError:
                return
            owner_path, new_path = Path(own2.get()), Path(out.get())
            self._run_async(lambda: actions.rotate_promote_recovery(
                owner_path, pw, new_path, outpw, outpw is not None),
                lambda r: messagebox.showinfo(self.t("done"), self.t("done")))
        ttk.Button(box, text=self.t("run"), command=promote).pack(anchor="e")

    def _tab_inspect(self, f):
        ttk.Label(f, text=self.t("inspect_help"), wraplength=660, foreground="#555").pack(anchor="w", pady=(0, 6))
        path = self._row(f, "file", "file")
        out = tk.Text(f, height=16, wrap="none")
        out.pack(fill="both", expand=True, pady=6)

        def show():
            if not self._idle():
                return
            if not self._need(file=path):
                return
            import json
            target = Path(path.get())

            def done(data):
                out.delete("1.0", "end")
                out.insert("1.0", data)
            # inspect_path reads (and checks) a whole package or identity file: off the UI thread
            # like Recommend (T-14); an error reaches the user through the queue as before.
            self._run_async(lambda: json.dumps(actions.inspect(target), indent=2), done)
        ttk.Button(f, text=self.t("inspect"), command=show).pack(anchor="e")

    def _tab_verify(self, f):
        ttk.Label(f, text=self.t("verify_help"), wraplength=660, foreground="#555").pack(
            anchor="w", pady=(0, 6))
        pkg = self._row(f, "package_dir", "dir")
        desc = self._row(f, "verify_descriptor", "file")
        out = tk.Text(f, height=16, wrap="word")
        out.pack(fill="both", expand=True, pady=6)

        def show():
            if not self._idle():
                return
            if not self._need(package_dir=pkg, verify_descriptor=desc):
                return
            try:
                pw = self._password_for(desc.get())            # a password only if the owner is encrypted
            except ValueError:
                return
            import json
            package, descriptor = Path(pkg.get()), Path(desc.get())

            def done(report):
                key = "verify_ok" if report["ok"] else "verify_bad"
                out.delete("1.0", "end")
                out.insert("1.0", self.t(key, detail=json.dumps(report, indent=2)))
            # Reads and hashes the whole package off the UI thread (like Inspect/Recommend).
            self._run_async(lambda: actions.verify(package, descriptor, pw), done)
        ttk.Button(f, text=self.t("verify_btn"), command=show).pack(anchor="e")

    def _tab_licence(self, f):
        ttk.Label(f, text=self.t("licence_help"), wraplength=660, foreground="#555").pack(
            anchor="w", pady=(0, 6))
        outbox = tk.Text(f, height=8, wrap="word")     # shared by 'this host' and 'inspect' (packed last)

        box = ttk.LabelFrame(f, text=self.t("lic_issue"), padding=6)
        box.pack(fill="x", pady=3)
        ttk.Label(box, text=self.t("lic_issue_help"), wraplength=560, foreground="#555").pack(anchor="w")
        own = self._row(box, "owner_file", "file")
        out = self._row(box, "licence_out", "savefile")
        out.set("licence.bin")
        days = self._row(box, "lic_days")
        expires = self._row(box, "lic_expires")
        machine = self._row(box, "lic_machine")
        domain = self._row(box, "lic_domain")
        ip = self._row(box, "lic_ip")
        project = self._row(box, "lic_project")
        overwrite = tk.BooleanVar()
        ttk.Checkbutton(box, text=self.t("opt_overwrite"), variable=overwrite).pack(anchor="w")

        def issue():
            if not self._idle():
                return
            if not self._need(owner_file=own, licence_out=out):
                return
            days_val = None
            if days.get().strip():
                try:
                    days_val = int(days.get().strip())
                except ValueError:
                    messagebox.showerror(self.t("error"), self.t("lic_days_not_number"))
                    return
            try:
                pw = self._password_for(own.get())
            except ValueError:
                return
            # Read every Tk variable HERE, on the UI thread, and pass plain values into the worker:
            # Tk is not thread-safe, and a .get() from the worker thread raises "main thread is not in
            # main loop". (The worker does file I/O and signing only — never touches the widgets.)
            owner_path, out_path = Path(own.get()), Path(out.get())
            expires_val = expires.get().strip() or None
            machine_val = machine.get().strip() or None
            domain_val = domain.get().strip() or None
            ip_val = ip.get().strip() or None
            project_val = project.get().strip() or None
            force_val = overwrite.get()

            def work():
                return actions.licence_issue(owner_path, pw, out_path, days=days_val,
                                             expires=expires_val, machine=machine_val,
                                             domain=domain_val, ip=ip_val, project=project_val,
                                             force=force_val)

            def done(info):
                text = self.t("lic_issued", path=info["path"], format=info["format"],
                              expires=info["expires"], machine=info["machine"],
                              domain=info["domain"], ip=info["ip"], project=info["project"])
                if info["warnings"]:
                    messagebox.showwarning(self.t("done"), text + "\n\n" + "\n\n".join(info["warnings"]))
                else:
                    messagebox.showinfo(self.t("done"), text)
            self._run_async(work, done)
        ttk.Button(box, text=self.t("lic_issue_btn"), command=issue).pack(anchor="e")

        box = ttk.LabelFrame(f, text=self.t("lic_ids"), padding=6)
        box.pack(fill="x", pady=3)
        ttk.Label(box, text=self.t("lic_ids_help"), wraplength=560, foreground="#555").pack(anchor="w")
        ids_row = ttk.Frame(box)
        ids_row.pack(anchor="e")

        def show_ids(action):
            if not self._idle():
                return
            import json

            def done(data):
                outbox.delete("1.0", "end")
                outbox.insert("1.0", json.dumps(data, indent=2) if isinstance(data, dict) else str(data))
            # machine_id() may raise off Linux (no machine-id/MAC); the queue surfaces that as an error.
            self._run_async(action, done)
        ttk.Button(ids_row, text=self.t("lic_machine_id_btn"),
                   command=lambda: show_ids(actions.machine_id)).pack(side="left", padx=4)
        ttk.Button(ids_row, text=self.t("lic_host_id_btn"),
                   command=lambda: show_ids(actions.host_id)).pack(side="left", padx=4)

        box = ttk.LabelFrame(f, text=self.t("lic_inspect"), padding=6)
        box.pack(fill="x", pady=3)
        licfile = self._row(box, "licence_file", "file")

        def inspect():
            if not self._idle():
                return
            if not self._need(licence_file=licfile):
                return
            import json
            target = Path(licfile.get())

            def done(data):
                outbox.delete("1.0", "end")
                outbox.insert("1.0", json.dumps(data, indent=2))
            self._run_async(lambda: actions.licence_inspect(target), done)
        ttk.Button(box, text=self.t("lic_inspect_btn"), command=inspect).pack(anchor="e")

        outbox.pack(fill="both", expand=True, pady=6)

    def _tab_recommend(self, f):
        ttk.Label(f, text=self.t("recommend_help"), wraplength=660, foreground="#555").pack(
            anchor="w", pady=(0, 6))
        source = self._row(f, "source", "dir")
        out = tk.Text(f, height=18, wrap="word")
        out.pack(fill="both", expand=True, pady=6)

        def show():
            if not self._idle():
                return
            if not self._need(source=source):
                return
            src = Path(source.get())

            # Analyse OFF the UI thread (ENV-2026-22): recommend() walks the whole tree and ran
            # synchronously on Tk's event loop, freezing the window on a large project. _run_async
            # marshals the result back to the UI thread through the queue, like packing does.
            def work():
                return actions.recommend(src)["report"]

            def done(report):
                out.delete("1.0", "end")
                out.insert("1.0", report)

            self._run_async(work, done, status="working")
        ttk.Button(f, text=self.t("recommend_btn"), command=show).pack(anchor="e")


def _split(text: str) -> list[str]:
    return [p.strip() for p in text.split(",") if p.strip()]


def _absolute_path(value: str) -> str:
    """value as an absolute path (a bare or relative name is taken from the current folder, as the
    file would have been written there anyway), so the user is told exactly where it went."""
    path = Path(value.strip()).expanduser()
    return str(path if path.is_absolute() else Path.cwd() / path)


def _suggest(var, base: str, ext: str):
    """Set var to '<base><ext>' only while it still holds a bare suggestion (no folder chosen),
    so a path the user actually picked is never overwritten."""
    base = base.strip()
    current = var.get()
    if base and "/" not in current and "\\" not in current:
        var.set(base + ext)


def main():
    import sys
    actions.release_bundle_search_paths()   # before starting PHP or PowerShell from the executable
    if "--e2e" in sys.argv:
        # Headless end-to-end (create keys, pack, open) — used to test the frozen executable.
        index = sys.argv.index("--e2e") + 1
        if index >= len(sys.argv) or sys.argv[index].startswith("-"):
            # A plain SystemExit, not an IndexError: a windowed build would otherwise sit on
            # PyInstaller's "unhandled exception" dialog instead of exiting.
            raise SystemExit("usage: envelock-assistant --e2e <workdir>")
        if getattr(sys, "frozen", False):
            _b = Path(getattr(sys, "_MEIPASS")) / "gui"
        else:
            _b = Path(__file__).resolve().parent
        import importlib.util
        _s = importlib.util.spec_from_file_location("_e2e", _b / "_e2e.py")
        _m = importlib.util.module_from_spec(_s)
        _s.loader.exec_module(_m)
        _m.run(sys.argv[index])
        return
    if "--selftest" in sys.argv:
        # Headless check that the (possibly frozen) bundle wires up: encoder import, actions and
        # the window build, without entering the event loop. Prints OK and exits 0.
        app = Assistant()
        if len(app.nb.tabs()) != 10:
            raise SystemExit("selftest failed: unexpected tab count")
        app._switch_language(1)
        app._detector.join(60)            # let the PHP search finish (no half-run process at exit)
        app.destroy()
        print("selftest ok:", actions.new_project(), "| php:", actions.find_php() or "not found")
        return
    Assistant(unlock_store=True).mainloop()


if __name__ == "__main__":
    main()
