# Comandos comunes del repo.

# Muestra las recetas
[private]
default:
    @just --list

# Baja gitleaks a .herramientas/
preparar: _python _git
    python3 -I -B revisar/revisar_pr.py secretos --preparar

# Lo que hay que pasar antes de abrir o actualizar un PR; instala antes lo que falte
revisar: preparar (probar "todo") secretos _cabecera

# Sintaxis de los scripts, librerías fijas con su huella y ninguna clave privada, con o sin «todo»
probar alcance="": (_alcance alcance) _node
    node revisar/probar.mjs

# Valida el cuerpo de un PR guardado en un archivo, como el CI (con BASE=<respuesta.json> compara con la base)
[no-cd]
cabecera archivo: _python _git
    @python3 -I -B {{ quote(justfile_directory() / "revisar/revisar_pr.py") }} cabecera {{ quote(archivo) }}

# Busca secretos en todos los commits del PR
[no-cd]
secretos: _python _git
    @python3 -I -B {{ quote(justfile_directory() / "revisar/revisar_pr.py") }} secretos

# En GitHub valida el cuerpo que llega en CUERPO; en una sesión, el de CUERPO_PR=<archivo>
[no-cd]
_cabecera: _python _git
    @if [ -n "${CUERPO_PR:-}" ]; then python3 -I -B {{ quote(justfile_directory() / "revisar/revisar_pr.py") }} cabecera "$CUERPO_PR"; \
    elif [ "${GITHUB_ACTIONS:-}" = true ] && [ -n "${CUERPO+x}" ]; then python3 -I -B {{ quote(justfile_directory() / "revisar/revisar_pr.py") }} ci; \
    else echo "cabecera: no se miró, pasa CUERPO_PR"; fi

_alcance alcance:
    @case {{ quote(alcance) }} in ""|todo) ;; *) echo "Alcance desconocido: solo vale «todo»" >&2; exit 1 ;; esac

_node:
    @command -v node >/dev/null || { echo "Falta node" >&2; exit 2; }

_python:
    @command -v python3 >/dev/null || { echo "Falta python3" >&2; exit 2; }

_git:
    @command -v git >/dev/null || { echo "Falta git" >&2; exit 2; }
