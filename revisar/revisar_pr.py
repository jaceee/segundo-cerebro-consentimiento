#!/usr/bin/env python3
"""Lo mecánico de Revisión sobre un PR: la cabecera contra la base y los secretos a la vista.

El mismo archivo en todos los repos, al lado de lint.sh. Spec: spec:segundo-cerebro-supabase:revision-lo-mecanico-automatico.

  revisar_pr.py cabecera <archivo>   valida un cuerpo de PR en una sesión. Sin BASE=<respuesta.json> imprime el select
                                     para el conector y sale 2; con ella compara como el CI.
  revisar_pr.py ci                   lo mismo en GitHub: el cuerpo llega en CUERPO y pregunta a la función edge.
  revisar_pr.py secretos             busca secretos en todos los commits del PR (gitleaks, siempre con --redact).
  revisar_pr.py secretos --preparar  baja gitleaks a .herramientas/.

Sale 0 (pasa), 1 (algo falla) o 2 (no se pudo comprobar).
"""
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

URL = "https://dbumicxdpoqrzmiyvlbr.supabase.co/functions/v1/pr-comprobar"
AUDIENCIA = "segundo-cerebro-pr-comprobar"

GITLEAKS = "8.24.3"
# (sistema, máquina): (nombre en la release, sha256 del archivo)
PLATAFORMAS = {
    ("linux", "x64"): ("linux_x64.tar.gz", "9991e0b2903da4c8f6122b5c3186448b927a5da4deef1fe45271c3793f4ee29c"),
    ("linux", "arm64"): ("linux_arm64.tar.gz", "5f2edbe1f49f7b920f9e06e90759947d3c5dfc16f752fb93aaafc17e9d14cf07"),
    ("darwin", "x64"): ("darwin_x64.tar.gz", "41c44ae8ad1d6eef57d4526ad0fd67d8129eee9a856f55c2b3b9395fd3d9ec0f"),
    ("darwin", "arm64"): ("darwin_arm64.tar.gz", "b90f13bb8c90ab72083d9b0c842e39dafb82c0e5c3f872f407366b7a58909013"),
    ("windows", "x64"): ("windows_x64.zip", "3f1a35578631dbfe633cc5b49e6c906e55ff14a4bfd7336a10fb27fe33b6dcd2"),
}
# Además de las reglas de fábrica.
REGLAS = r"""[extend]
useDefault = true

[[rules]]
id = "supabase"
description = "Llave de Supabase"
regex = '''\b(?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{20,})'''

[[rules]]
id = "anthropic"
description = "Llave de Anthropic"
regex = '''\bsk-ant-[A-Za-z0-9_-]{20,}'''

[[rules]]
id = "mapbox-secreta"
description = "Token secreto de Mapbox"
regex = '''\bsk\.[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{15,}'''

[[rules]]
id = "voyage"
description = "Llave de Voyage"
regex = '''\bpa-[A-Za-z0-9_-]{40,}'''

[[rules]]
id = "postgres-con-clave"
description = "Cadena de conexión de Postgres con clave"
regex = '''postgres(?:ql)?://[^:\s/@]+:[^@\s$<{\[]{8,}@[A-Za-z0-9.-]+\.[a-z]{2,}'''
"""

SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"
RE_SLUG = re.compile("^" + SLUG + "$")
RE_PASO = re.compile("^paso:" + SLUG + "(?::" + SLUG + ")+$")
RE_ITEM = re.compile("^item:" + SLUG + "(?::" + SLUG + ")+$")
RE_SPRINT = re.compile("^sprint:" + SLUG + "$")  # PR de release (decisión 2044)
RE_NODO = re.compile(r"^nodo:[1-9][0-9]*$")
DEC = r"decision:[0-9]{4,}-" + SLUG
RE_DECISIONES = re.compile("^" + DEC + "(?:, " + DEC + r")*(?: \([^()]*\))?$")
REPO = r"[a-z0-9]+(?:[.-][a-z0-9]+)*"  # el nombre del repo admite punto (jaceee.github.io)
RE_SPEC = re.compile("^(?:spec:" + REPO + ":" + SLUG + r"|nodo:[1-9][0-9]*) huella [0-9a-f]{8}$")
SPEC_NINGUNA = ("ninguna (encargo de Orquestación)", "ninguna (encargo de Orquestacion)")
SPEC_RELEASE = "ninguna (release)"  # solo con Paso: sprint:<slug>
ETIQUETAS = ["Equipo: ", "Paso: ", "Decisiones: ", "Spec: "]
PLANTILLA = [
    "Equipo: <slug>",
    "Paso: <paso:…>, <item:épica:slug> o <sprint:slug> (release)",
    "Decisiones: <decision:nnnn-slug>, <decision:nnnn-slug>   (o: ninguna)",
    "Spec: <spec:repo:tema> huella <8 hex>   (o: ninguna (encargo de Orquestación); en un release: ninguna (release))",
    "Participantes: <slug>, <slug>   (opcional, solo paso mixto)",
]

# Qué hacer con cada error que devuelve la base.
CONSEJOS = {
    "entrada": "la cabecera o specs/ se salen de lo que la base recibe (40 decisiones, 20 participantes, 500 archivos)",
    "equipo": "no existe o no está activo: pon el slug de un equipo vigente",
    "equipo_dueno": "no es el dueño del ítem o del paso: pon el equipo dueño",
    "paso": "esa clave no existe: cópiala completa desde la base",
    "paso_cerrado": "el ítem está descartado: el PR no puede colgar de él",
    "participantes": "no es la lista de participantes del paso: pon esos mismos en la línea Participantes:, sin línea si no es mixto",
    "decision": "esa decisión no existe: pon la clave que devolvió decidir",
    "decision_estado": "está reemplazada o rechazada: cita la vigente",
    "decidio": "su «decidio» o su equipo no tienen una forma válida: quien la registró la corrige en la base",
    "spec": "no existe o no es una spec: pon la clave de una nota con props.clase = 'spec'",
    "huella": "la spec cambió después de esa huella: léela otra vez y pon la vigente",
    "referencia": "cambió o la spec no lo lista: compara con git hash-object y la sección ## Referencias de la spec",
    "referencias_faltan": "archivo(s) que la spec lista para este repo no están en la cabeza del PR: súbelos",
    "spec_item": "la spec es de otro ítem o no dice ítem (vale si sirve a varios)",
}

EN_CI = os.environ.get("GITHUB_ACTIONS") == "true"


class NoSePudo(Exception):
    """Falta algo del entorno o la base no contestó: sale 2."""


def limpio(v, tope=200):
    v = "".join(c if c.isprintable() else " " for c in str(v))
    return v if len(v) <= tope else v[: tope - 3] + "..."


def anotar(nivel, linea):
    """Una línea en el registro; en GitHub, además, como anotación."""
    print(linea)
    if EN_CI:
        escapado = linea.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print("::%s title=Cabecera del PR::%s" % (nivel, escapado))


def resumir(texto):
    ruta = os.environ.get("GITHUB_STEP_SUMMARY")
    if ruta:
        with open(ruta, "a", encoding="utf-8") as f:
            f.write(texto)


def informar(errores, avisos=(), titulo="Cabecera del PR", plantilla=False):
    """errores y avisos son (codigo, mensaje). Devuelve 0 o 1."""
    for codigo, mensaje in avisos:
        anotar("warning", "[%s] %s" % (codigo, mensaje))
    for codigo, mensaje in errores:
        anotar("error", "[%s] %s" % (codigo, mensaje))
    if errores:
        texto = "## %s: con errores\n\n" % titulo
        texto += "".join("- [%s] %s\n" % e for e in errores)
        if plantilla:
            texto += "\nFormato esperado (primeras líneas del cuerpo):\n\n```\n" + "\n".join(PLANTILLA) + "\n```\n"
        resumir(texto)
        print("%s: %d error(es)." % (titulo, len(errores)))
        return 1
    resumir("%s: válido.\n" % titulo)
    return 0


# --- forma de la cabecera (sin la base) ---

def validar_forma(cuerpo):
    """Devuelve (errores, datos). Con errores, datos es None."""
    cuerpo = cuerpo.replace("\r\n", "\n").replace("\r", "\n")
    lineas = [ln.rstrip() for ln in cuerpo.split("\n")]
    errores = []

    def corto(v):
        return limpio(v, 120)

    def error(codigo, mensaje):
        errores.append((codigo, mensaje))

    # 1. vacío
    if not cuerpo.strip():
        error("vacio", "El cuerpo del PR está vacío. Debe empezar con las líneas Equipo:, Paso:, Decisiones: y Spec:.")
        return errores, None

    # 2. preámbulo tolerado: un solo párrafo en negrita (aviso de función central) y,
    # antes o después, el bloque de atribución que pone la herramienta que abre el PR
    atribucion = re.compile(r"^<!-- claude-(?:(?!-->).)*-->$")

    def saltar_atribucion(i):
        while i < len(lineas):
            ln = lineas[i]
            cursiva = ln.startswith("_Requested by ") and ln.endswith("_")
            if ln and not cursiva and not atribucion.match(ln):
                break
            i += 1
        return i

    i = saltar_atribucion(0)
    if i < len(lineas) and lineas[i].startswith("**"):
        while i < len(lineas) and lineas[i]:
            i += 1
        i = saltar_atribucion(i)

    # 3. cuatro líneas consecutivas con la etiqueta exacta
    bloque = lineas[i:i + 4]
    if not (len(bloque) == 4 and all(b.startswith(e) for b, e in zip(bloque, ETIQUETAS, strict=True))):
        for e in ETIQUETAS:
            nombre = e.strip()
            suelta = re.compile(r"^[\s*_>\-]*" + re.escape(nombre))
            if not any(suelta.match(ln) for ln in lineas):
                error("falta", "No aparece la línea «%s». Debe ir entre las cuatro primeras líneas del cuerpo." % nombre)
        if not errores:
            error(
                "orden",
                "Las cuatro líneas Equipo:, Paso:, Decisiones: y Spec: deben ir primero, en ese orden, "
                "consecutivas, sin negrita ni viñeta (antes solo se toleran un párrafo en negrita de aviso de función central "
                "y el bloque de atribución: el comentario <!-- claude-… --> y la línea _Requested by …_).",
            )
        return errores, None

    equipo, paso, decisiones, spec = (b[len(e):] for b, e in zip(bloque, ETIQUETAS, strict=True))

    # 4. equipo
    if not RE_SLUG.match(equipo):
        error("equipo", "Equipo: «%s» no es un slug. Va el slug del equipo en minúscula (por ejemplo nucleo), sin paréntesis ni texto." % corto(equipo))

    # 5. paso
    paso_ok = False
    if RE_NODO.match(paso) or RE_ITEM.match(paso) or RE_SPRINT.match(paso):
        paso_ok = True
    elif RE_PASO.match(paso):
        ultimo = paso.split(":")[-1]
        if re.match(r"^[0-9a-f]+$", ultimo) and (paso.startswith("paso:ambito:") or paso.startswith("paso:suelto:")):
            paso_ok = len(ultimo) == 32
        else:
            paso_ok = True
    if not paso_ok:
        error("paso", "Paso: «%s» no es una clave completa de paso. Va la clave entera de un paso v1 (paso:ambito:<slug>:<md5 de 32>), la de un ítem v2 (item:<épica>:<slug>), nodo:<id> o, en un release, sprint:<slug>, sin paréntesis ni texto." % corto(paso))

    # 6. decisiones
    if decisiones != "ninguna" and not RE_DECISIONES.match(decisiones):
        error("decisiones", "Decisiones: «%s» no es válido. Van las claves completas decision:<nnnn>-<slug> (las que devuelve decidir) separadas por «, » (con un paréntesis final opcional), o «ninguna»." % corto(decisiones))

    # 7. spec
    if RE_SPRINT.match(paso):
        if spec != SPEC_RELEASE:
            error("spec", "Spec: «%s» no es válido en un release (Paso: sprint:<slug>). Va exactamente «ninguna (release)»." % corto(spec))
    elif spec == SPEC_RELEASE:
        error("spec", "Spec: «ninguna (release)» es solo para un release (Paso: sprint:<slug>).")
    elif spec not in SPEC_NINGUNA and not RE_SPEC.match(spec):
        error("spec", "Spec: «%s» no es válido. Va «<spec:repo:tema> huella <8 hex>» o exactamente «ninguna (encargo de Orquestación)», sin texto extra." % corto(spec))

    # 8. participantes (opcional, quinta línea)
    lista = []
    if i + 4 < len(lineas) and lineas[i + 4].startswith("Participantes:"):
        valor = lineas[i + 4][len("Participantes:"):].strip()
        lista = valor.split(", ") if valor else []
        malos = [p for p in lista if not RE_SLUG.match(p)]
        if not lista or malos:
            error("participantes", "Participantes: «%s» no es válido. Va una lista de slugs separados por «, »." % corto(valor))
        else:
            if len(set(lista)) != len(lista):
                error("participantes", "Participantes: «%s» tiene slugs repetidos." % corto(valor))
            if equipo in lista:
                error("participantes", "Participantes: «%s» incluye al dueño (%s); el dueño no va como participante." % (corto(valor), equipo))

    if errores:
        return errores, None
    return [], {
        "equipo": equipo,
        "paso": paso,
        "decisiones": [] if decisiones == "ninguna" else re.findall(DEC, decisiones.split(" (")[0]),
        "spec": dict(zip(("clave", "huella"), spec.split(" huella "), strict=True)) if RE_SPEC.match(spec) else None,
        "participantes": lista,
    }


# --- git ---

def git(*args):
    try:
        r = subprocess.run(["git", "-c", "core.quotepath=off", *args], capture_output=True)
    except OSError as e:
        raise NoSePudo("Falta git") from e
    if r.returncode != 0:
        raise NoSePudo("git %s falló: %s" % (args[0], limpio(r.stderr.decode("utf-8", "replace").strip())))
    return r.stdout.decode("utf-8", "surrogateescape")


def rango():
    """(base, cabeza) de los commits del PR."""
    try:
        if EN_CI and os.environ.get("GITHUB_EVENT_NAME") == "pull_request":
            # El checkout de un pull_request es el commit de mezcla contra la rama de destino.
            return git("rev-parse", "--verify", "HEAD^1").strip(), git("rev-parse", "--verify", "HEAD^2").strip()
        base = "origin/" + (os.environ.get("GITHUB_BASE_REF") or "main")
        return git("merge-base", "HEAD", base).strip(), git("rev-parse", "--verify", "HEAD").strip()
    except NoSePudo as e:
        raise NoSePudo("%s. Falta historia: trae la rama de destino (git fetch origin) o, en CI, usa fetch-depth: 0" % e) from e


def nombre_repo():
    repo = os.environ.get("GITHUB_REPOSITORY")
    if repo:
        return repo
    url = git("remote", "get-url", "origin").strip().rstrip("/").removesuffix(".git")
    partes = re.split(r"[/:]", url)
    if len(partes) < 2:
        raise NoSePudo("no sé qué repo es: revisa el remoto origin")
    return "/".join(partes[-2:])


def entrada_de(datos):
    """Lo que se manda a la base, y los errores que se ven sin ella (specs_ajenas)."""
    entrada = dict(datos, repo=nombre_repo(), specs=[])
    errores = []
    spec = datos["spec"]
    if spec and spec["clave"].startswith("spec:"):
        tema = spec["clave"].split(":")[-1]
        base, cabeza = rango()
        for ruta in git("diff", "--name-only", "--no-renames", "-z", "%s...%s" % (base, cabeza), "--", ":(top)specs").split("\0"):
            if ruta and not ruta.startswith("specs/%s/" % tema):
                errores.append(("specs_ajenas", "%s: el PR toca specs/ de otro tema: quítalo o va en el PR de esa spec" % limpio(ruta)))
        for linea in git("ls-tree", "-r", "-z", "--full-tree", cabeza, "--", "specs/%s/" % tema).split("\0"):
            if linea:
                meta, ruta = linea.split("\t", 1)
                entrada["specs"].append({"ruta": ruta, "blob": meta.split()[2]})
    canonico = json.dumps(entrada, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    entrada["entrada_sha"] = hashlib.sha256(canonico.encode("utf-8", "surrogateescape")).hexdigest()
    return entrada, errores


# --- la respuesta de la base ---

def buscar_respuesta(v, sha):
    """La respuesta de meta.pr_comprobar dentro de lo que se haya guardado del conector."""
    if isinstance(v, str) and v.lstrip()[:1] in ("{", "["):
        try:
            v = json.loads(v)
        except ValueError:
            return None
    if isinstance(v, dict):
        if v.get("entrada_sha") == sha and isinstance(v.get("errores"), list) and isinstance(v.get("ok"), bool):
            return v
        v = list(v.values())
    if isinstance(v, list):
        for x in v:
            r = buscar_respuesta(x, sha)
            if r is not None:
                return r
    return None


def mensajes(lista):
    salida = []
    for e in lista:
        codigo = limpio(e.get("codigo"), 40)
        clave = "referencias_faltan" if codigo == "referencia" and e.get("campo") == "referencias_faltan" else codigo
        valor = e.get("valor")
        consejo = CONSEJOS.get(clave, "revisa ese campo")
        salida.append((codigo, consejo if valor in (None, "") else "%s: %s" % (limpio(valor), consejo)))
    return salida


def concluir(respuesta, locales):
    errores = locales + mensajes(respuesta["errores"])
    if not respuesta["ok"] and not errores:
        raise NoSePudo("la base rechazó el PR sin decir por qué")
    return informar(errores, mensajes(respuesta.get("avisos") or []))


# --- cabecera y ci ---

def leer_forma(cuerpo):
    errores, datos = validar_forma(cuerpo)
    if errores:
        informar(errores, plantilla=True)
    return datos


def cabecera(ruta):
    try:
        with open(ruta, encoding="utf-8", newline="") as f:
            cuerpo = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise NoSePudo("no se puede leer «%s»: %s" % (ruta, e)) from e
    datos = leer_forma(cuerpo)
    if datos is None:
        return 1
    entrada, locales = entrada_de(datos)
    respuesta_en = os.environ.get("BASE") or ""
    # BASE también se usa para un commit (probar_local.sh de supabase): solo cuenta si es un archivo.
    if os.path.isfile(respuesta_en):
        with open(respuesta_en, encoding="utf-8", errors="replace") as f:
            respuesta = buscar_respuesta(f.read(), entrada["entrada_sha"])
        if respuesta is None:
            informar(locales)
            raise NoSePudo("«%s» no es la respuesta de esta cabecera: corre el select de nuevo" % respuesta_en)
        return concluir(respuesta, locales)
    if respuesta_en.endswith(".json"):
        raise NoSePudo("no existe el archivo «%s»" % respuesta_en)
    if locales:
        informar(locales)
    consulta = json.dumps(entrada, ensure_ascii=False, separators=(",", ":")).replace("'", "''")
    print("La forma está bien. Falta comprobar contra la base: corre esto con el conector de Supabase,")
    print("guarda el resultado y repite con BASE=<archivo.json>.")
    print("select meta.pr_comprobar('%s'::jsonb);" % consulta)
    return 1 if locales else 2


class SinRedirigir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def pedir(url, token, cuerpo=None):
    abridor = urllib.request.build_opener(SinRedirigir)
    cabeceras = {"Authorization": "Bearer " + token, "Content-Type": "application/json", "User-Agent": "revisar-pr"}
    with abridor.open(urllib.request.Request(url, data=cuerpo, headers=cabeceras), timeout=20) as r:
        return json.loads(r.read().decode("utf-8"))


def preguntar(entrada):
    """La respuesta de la función edge, o None si todavía no está desplegada (404)."""
    url = URL
    espera = 5
    prueba = os.environ.get("PR_COMPROBAR_URL", "")
    if prueba.startswith("http://127.0.0.1:"):  # solo para las pruebas
        url, espera = prueba, 0
    pide = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    llave = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not pide or not llave:
        raise NoSePudo("no se pudo comprobar: la corrida no tiene token de identidad (id-token: write; un PR de un fork no lo recibe)")
    pide += ("&" if "?" in pide else "?") + "audience=" + AUDIENCIA
    fallo = ""
    for intento in range(3):
        if intento:
            time.sleep(espera)
        que = "el token de GitHub"
        try:
            token = pedir(pide, llave)["value"]
            que = "la función"
            respuesta = buscar_respuesta(pedir(url, token, json.dumps(entrada).encode()), entrada["entrada_sha"])
            if respuesta is not None:
                return respuesta
            fallo = "la respuesta no es la de esta cabecera"
        except urllib.error.HTTPError as e:
            if e.code == 404 and que == "la función":
                return None
            fallo = "%s respondió %d" % (que, e.code)
        except (OSError, ValueError, KeyError, TypeError) as e:
            fallo = "%s no respondió (%s)" % (que, type(e).__name__)
    raise NoSePudo("no se pudo comprobar; vuelve a correr el check (%s)" % fallo)


def ci():
    datos = leer_forma(os.environ.get("CUERPO") or "")
    if datos is None:
        return 1
    entrada, locales = entrada_de(datos)
    try:
        respuesta = preguntar(entrada)
    except NoSePudo:
        informar(locales)
        raise
    if respuesta is None:
        if (os.environ.get("GITHUB_BASE_REF") or "").startswith("sprint/"):
            aviso = ("sin_funcion", "la función pr-comprobar todavía no está en producción: la base no se miró (sale con el release)")
            return informar(locales, [aviso])
        informar(locales)
        raise NoSePudo("no se pudo comprobar: la función pr-comprobar responde 404")
    return concluir(respuesta, locales)


# --- secretos ---

def plataforma():
    maquina = platform.machine().lower()
    maquina = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64"}.get(maquina, maquina)
    return platform.system().lower(), maquina


def raiz_del_script():
    aqui = os.path.dirname(os.path.abspath(__file__))
    return git("-C", aqui, "rev-parse", "--show-toplevel").strip()


def ruta_gitleaks():
    nombre = "gitleaks.exe" if plataforma()[0] == "windows" else "gitleaks"
    return os.path.join(raiz_del_script(), ".herramientas", "gitleaks-" + GITLEAKS, nombre)


def buscar_gitleaks():
    for ruta in (ruta_gitleaks(), shutil.which("gitleaks")):
        if ruta and os.path.isfile(ruta):
            r = subprocess.run([ruta, "version"], capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip() == GITLEAKS:
                return ruta
    return None


def bajar_gitleaks():
    if buscar_gitleaks():
        return
    if plataforma() not in PLATAFORMAS:
        raise NoSePudo("no hay gitleaks fijado para %s %s: instala la %s en el PATH" % (*plataforma(), GITLEAKS))
    paquete, esperado = PLATAFORMAS[plataforma()]
    url = "https://github.com/gitleaks/gitleaks/releases/download/v%s/gitleaks_%s_%s" % (GITLEAKS, GITLEAKS, paquete)
    try:
        with urllib.request.urlopen(url, timeout=120) as r:
            datos = r.read()
    except OSError as e:
        raise NoSePudo("no pude bajar gitleaks (%s)" % type(e).__name__) from e
    if hashlib.sha256(datos).hexdigest() != esperado:
        raise NoSePudo("el sha256 de gitleaks no es el fijado: no se usa")
    destino = ruta_gitleaks()
    miembro = os.path.basename(destino)
    if paquete.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            binario = z.read(miembro)
    else:
        with tarfile.open(fileobj=io.BytesIO(datos), mode="r:gz") as t:
            binario = t.extractfile(miembro).read()
    os.makedirs(os.path.dirname(destino), exist_ok=True)
    with open(destino + ".parcial", "wb") as f:
        f.write(binario)
    os.chmod(destino + ".parcial", 0o755)
    os.replace(destino + ".parcial", destino)


def secretos():
    if EN_CI:
        bajar_gitleaks()
    gitleaks = buscar_gitleaks()
    if not gitleaks:
        raise NoSePudo("falta gitleaks %s: corre just preparar" % GITLEAKS)
    base, cabeza = rango()
    total = int(git("rev-list", "--count", "%s..%s" % (base, cabeza)).strip())
    if total == 0:
        print("secretos: no hay commits que mirar")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        config = os.path.join(tmp, "reglas.toml")
        informe = os.path.join(tmp, "informe.json")
        with open(config, "w", encoding="utf-8") as f:
            f.write(REGLAS)
        # remerge: además de cada commit, lo que se haya escrito a mano al resolver una mezcla.
        r = subprocess.run(
            [gitleaks, "git", "--no-banner", "--redact", "--exit-code", "3", "--config", config,
             "--report-format", "json", "--report-path", informe,
             "--log-opts", "--full-history --diff-merges=remerge %s..%s" % (base, cabeza),
             git("rev-parse", "--show-toplevel").strip()],
            capture_output=True, text=True, errors="replace",
        )
        if r.returncode not in (0, 3) or " ERR " in r.stderr:
            raise NoSePudo("gitleaks no pudo mirar los commits (código %d)" % r.returncode)
        hallazgos = []
        if r.returncode == 3:
            with open(informe, encoding="utf-8") as f:
                hallazgos = json.load(f)
    errores = [
        ("secreto", "%s en %s:%s (commit %s): dalo por filtrado y cámbialo; borrar la línea no basta"
         % (limpio(h.get("RuleID")), limpio(h.get("File")), h.get("StartLine"), str(h.get("Commit"))[:8]))
        for h in hallazgos
    ]
    print("secretos: %d commit(s) revisados" % total)
    return informar(errores, titulo="Secretos a la vista")


def main(args):
    try:
        if len(args) == 2 and args[0] == "cabecera":
            return cabecera(args[1])
        if args == ["ci"]:
            return ci()
        if args == ["secretos"]:
            return secretos()
        if args == ["secretos", "--preparar"]:
            bajar_gitleaks()
            return 0
        print("Uso: revisar_pr.py cabecera <archivo> | ci | secretos [--preparar]", file=sys.stderr)
        return 2
    except NoSePudo as e:
        anotar("error", "[no_comprobado] %s" % e)
        resumir("- [no_comprobado] %s\n" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
