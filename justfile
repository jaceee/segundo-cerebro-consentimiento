# Comandos comunes del repo.

# Muestra las recetas
[private]
default:
    @just --list

# Lo que hay que pasar antes de abrir o actualizar un PR
revisar: (probar "todo")

# Sintaxis de los scripts, librerías fijas con su huella y ninguna clave privada, con o sin «todo»
probar alcance="": (_alcance alcance) _node
    node revisar/probar.mjs

_alcance alcance:
    @case {{ quote(alcance) }} in ""|todo) ;; *) echo "Alcance desconocido: solo vale «todo»" >&2; exit 1 ;; esac

_node:
    @command -v node >/dev/null || { echo "Falta node" >&2; exit 2; }
