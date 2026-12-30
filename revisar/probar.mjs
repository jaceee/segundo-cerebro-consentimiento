// Comprobaciones de la página: sintaxis de los scripts, librerías externas fijas y con su huella, y ninguna clave privada.
// Sale con 0 si pasa, 1 si algo falla y 2 si falta algo del entorno.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.chdir(join(import.meta.dirname, '..'));

let mal = false;
let falta = false;
const falla = (msg) => { console.error(`MAL   ${msg}`); mal = true; };

const git = spawnSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { encoding: 'utf8' });
if (git.status !== 0) {
  console.error('Falta git o el repositorio de git');
  process.exit(2);
}
const archivos = git.stdout.split('\0').filter((f) => f && existsSync(f));
const paginas = archivos.filter((f) => /\.html?$/i.test(f));
if (!paginas.length) falla('no se encontró ningún .html');

// Comentarios (se saltan), <script> con su contenido y <link>.
const ATRIBUTOS = `((?:[^>"']|"[^"]*"|'[^']*')*)`;
const ETIQUETA = new RegExp(
  `<!--[\\s\\S]*?-->|<(script)\\b${ATRIBUTOS}>([\\s\\S]*?)(?:</script\\s*>|(?![\\s\\S]))|<(link)\\b${ATRIBUTOS}>`,
  'gi',
);
const ATRIBUTO = /([^\s"'=<>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
const atributos = (texto) =>
  Object.fromEntries([...texto.matchAll(ATRIBUTO)].map((m) => [m[1].toLowerCase(), m[2] ?? m[3] ?? m[4] ?? '']));
const esExterna = (url) => /^\s*(https?:)?\/\//i.test(url);

const tmp = mkdtempSync(join(tmpdir(), 'revisar-'));
let numero = 0;
let scripts = 0;
const librerias = [];

function revisarSintaxis(pagina, linea, tipo, codigo) {
  if (/json|importmap/.test(tipo)) {
    try { JSON.parse(codigo); } catch (e) { falla(`${pagina}:${linea}: JSON inválido: ${e.message}`); }
    return;
  }
  if (tipo && !['module', 'text/javascript', 'application/javascript'].includes(tipo)) return;
  const copia = join(tmp, `${numero++}.${tipo === 'module' ? 'mjs' : 'cjs'}`);
  // Líneas vacías delante para que el error señale la línea de la página.
  writeFileSync(copia, '\n'.repeat(linea - 1) + codigo);
  const r = spawnSync(process.execPath, ['--check', copia], { encoding: 'utf8' });
  scripts++;
  if (r.status === 0) console.log(`bien  ${pagina}: script de la línea ${linea}`);
  else falla(`${pagina}: script de la línea ${linea}\n${r.stderr.replaceAll(copia, pagina)}`);
  if (/\b(?:from|import)\s*\(?\s*['"`](?:https?:)?\/\//.test(codigo)) {
    falla(`${pagina}: un import desde una URL no puede llevar integrity; usa <script src> con su huella`);
  }
}

// La huella se calcula sobre el archivo del paquete de npm, que es el que sirve el CDN.
function revisarLibreria(pagina, { url, integrity }) {
  const m = url.match(/^https:\/\/(?:cdn\.jsdelivr\.net\/npm|unpkg\.com)\/((?:@[\w.-]+\/)?[\w.-]+)@(\d+\.\d+\.\d+(?:-[\w.-]+)?)\/([^?#]+)$/);
  if (!m) return falla(`${pagina}: ${url}: sin versión fija (se espera jsdelivr o unpkg con paquete@x.y.z/archivo)`);
  const huellas = (integrity ?? '').trim().split(/\s+/).filter(Boolean);
  if (!huellas.length) return falla(`${pagina}: ${url}: sin integrity`);
  const [, paquete, version, ruta] = m;
  const dir = mkdtempSync(join(tmp, 'paquete-'));
  const npm = spawnSync('npm', ['pack', `${paquete}@${version}`, '--json', '--ignore-scripts', '--pack-destination', dir], { encoding: 'utf8', cwd: dir });
  if (npm.status !== 0) {
    if (/E404|ETARGET/.test(npm.stderr ?? '')) return falla(`${pagina}: ${url}: ${paquete}@${version} no existe en npm`);
    console.error(`Falta npm o el acceso a su registro para comprobar ${paquete}@${version}\n${npm.stderr ?? npm.error?.message}`);
    falta = true;
    return;
  }
  const tgz = join(dir, JSON.parse(npm.stdout)[0].filename);
  const tar = spawnSync('tar', ['-xOzf', tgz, `package/${ruta}`], { maxBuffer: 64 * 1024 * 1024 });
  if (tar.error) { console.error('Falta tar'); falta = true; return; }
  if (tar.status !== 0) return falla(`${pagina}: ${url}: el archivo no está en el paquete de npm`);
  for (const huella of huellas) {
    const algoritmo = huella.split('-')[0];
    if (!['sha256', 'sha384', 'sha512'].includes(algoritmo)) return falla(`${pagina}: ${url}: integrity no válida: ${huella}`);
    const real = `${algoritmo}-${createHash(algoritmo).update(tar.stdout).digest('base64')}`;
    if (real !== huella) return falla(`${pagina}: ${url}: la huella no es la del paquete\n      dice ${huella}\n      es   ${real}`);
  }
  console.log(`bien  ${pagina}: ${paquete}@${version} con su huella`);
}

try {
  for (const pagina of paginas) {
    const html = readFileSync(pagina, 'utf8');
    for (const m of html.matchAll(ETIQUETA)) {
      const etiqueta = (m[1] ?? m[4])?.toLowerCase();
      if (!etiqueta) continue; // comentario
      const a = atributos(m[2] ?? m[5]);
      const linea = html.slice(0, m.index + (m[1] ? 8 + m[2].length : 0)).split('\n').length;
      if (etiqueta === 'link') {
        const carga = /\b(stylesheet|preload|modulepreload)\b/i.test(a.rel ?? '');
        if (carga && esExterna(a.href ?? '')) librerias.push([pagina, { url: a.href.trim(), integrity: a.integrity }]);
      } else if (a.src !== undefined) {
        if (esExterna(a.src)) librerias.push([pagina, { url: a.src.trim(), integrity: a.integrity }]);
      } else {
        revisarSintaxis(pagina, linea, (a.type ?? '').trim().toLowerCase(), m[3] ?? '');
      }
    }
  }
  if (paginas.length && !scripts) falla('no se encontró ningún script dentro de las páginas');
  for (const [pagina, libreria] of librerias) revisarLibreria(pagina, libreria);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

// Claves que no van en el navegador: las secretas de Supabase y los JWT con rol de servicio.
for (const f of archivos) {
  const texto = readFileSync(f, 'utf8');
  if (/sb_secret_[\w-]{4,}/.test(texto)) falla(`${f}: hay una clave sb_secret_`);
  for (const [, carga] of texto.matchAll(/eyJ[\w-]+\.(eyJ[\w-]+)\.[\w-]+/g)) {
    if (Buffer.from(carga, 'base64url').toString().includes('service_role')) falla(`${f}: hay una clave service_role`);
  }
}

process.exitCode = mal ? 1 : falta ? 2 : 0;
