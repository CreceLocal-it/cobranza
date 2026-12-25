#!/usr/bin/env node
/**
 * Pruebas de cifrado y de higiene del tablero.
 * Uso: node scripts/test-crypto.mjs
 */
import { webcrypto } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  ITERACIONES,
  LARGO_IV,
  LARGO_SALT,
  LARGO_TAG,
  cifrarJson,
  descifrarPayload,
  materialClave,
} from './encrypt-data.mjs';

const raiz = join(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(join(raiz, 'index.html'), 'utf8');
const fallos = [];

function assert(cond, mensaje) {
  if (!cond) fallos.push(mensaje);
}

function b64ToBytes(s) {
  return Uint8Array.from(Buffer.from(s, 'base64'));
}

async function descifrarComoElTablero(payload, usuario, pass) {
  const material = new TextEncoder().encode(
    String(usuario).trim().toLowerCase() + ':' + String(pass).trim()
  );
  const base = await webcrypto.subtle.importKey('raw', material, 'PBKDF2', false, ['deriveKey']);
  const key = await webcrypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: b64ToBytes(payload.salt), iterations: payload.iter, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const txt = await webcrypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64ToBytes(payload.iv) },
    key,
    b64ToBytes(payload.ct)
  );
  return new TextDecoder().decode(txt);
}

const usuario = 'Usuario.Demo';
const pass = '  clave-de-prueba  ';
const muestra = {
  meta: { generado: '2026-12-25', fuentes: [] },
  resumen: { cobranza: { mrr_al_dia_usd: 12.5 } },
  cobranza: { metricas: { mrr: { total_usd: 12.5, n: 1 } }, clientes: [] },
};

assert(materialClave(usuario, pass) === 'usuario.demo:clave-de-prueba', 'La clave debe recortar y pasar el usuario a minúsculas');

const payload = cifrarJson(muestra, usuario, pass);
assert(typeof payload.salt === 'string' && typeof payload.iv === 'string' && typeof payload.ct === 'string', 'El payload debe tener salt, iv y ct en base64');
assert(payload.iter === ITERACIONES, 'Las iteraciones deben ser 310000');
assert(Buffer.from(payload.salt, 'base64').length === LARGO_SALT, 'El salt debe medir 16 bytes');
assert(Buffer.from(payload.iv, 'base64').length === LARGO_IV, 'El IV debe medir 12 bytes');
assert(Buffer.from(payload.ct, 'base64').length > LARGO_TAG, 'El ciphertext debe incluir el tag de 16 bytes');

const planoNode = descifrarPayload(payload, usuario, pass);
assert(planoNode === JSON.stringify(muestra), 'El round-trip de Node debe recuperar el JSON original');

let planoWeb;
try {
  planoWeb = await descifrarComoElTablero(payload, usuario, pass);
} catch (err) {
  planoWeb = null;
  fallos.push('WebCrypto no pudo descifrar el payload: ' + (err && err.message ? err.message : err));
}
assert(planoWeb === JSON.stringify(muestra), 'El payload debe ser compatible con WebCrypto del tablero');

let rechazo = false;
try {
  descifrarPayload(payload, usuario, 'otra-clave');
} catch {
  rechazo = true;
}
assert(rechazo, 'Una contraseña incorrecta debe fallar el descifrado');

const tmp = mkdtempSync(join(tmpdir(), 'tablero-kpis-'));
try {
  const entrada = join(tmp, 'kpis.json');
  const salida = join(tmp, 'data.enc.json');
  writeFileSync(entrada, JSON.stringify(muestra, null, 2));

  const sinUsuario = spawnSync(process.execPath, [join(raiz, 'scripts/encrypt-data.mjs'), entrada, salida], {
    encoding: 'utf8',
    env: { ...process.env, COBRANZA_USUARIO: '', TABLERO_PASS: 'x' },
  });
  assert(sinUsuario.status !== 0, 'El script debe fallar si falta COBRANZA_USUARIO');
  assert(/COBRANZA_USUARIO/.test(sinUsuario.stderr), 'El error debe nombrar COBRANZA_USUARIO');

  const sinPass = spawnSync(process.execPath, [join(raiz, 'scripts/encrypt-data.mjs'), entrada, salida], {
    encoding: 'utf8',
    env: { ...process.env, COBRANZA_USUARIO: 'demo', TABLERO_PASS: '' },
  });
  assert(sinPass.status !== 0, 'El script debe fallar si falta TABLERO_PASS');
  assert(/TABLERO_PASS/.test(sinPass.stderr), 'El error debe nombrar TABLERO_PASS');

  const ok = spawnSync(process.execPath, [join(raiz, 'scripts/encrypt-data.mjs'), entrada, salida], {
    encoding: 'utf8',
    env: { ...process.env, COBRANZA_USUARIO: usuario, TABLERO_PASS: pass },
  });
  assert(ok.status === 0, 'El script de cifrado debe terminar bien con credenciales: ' + (ok.stderr || ok.stdout));
  const escrito = JSON.parse(readFileSync(salida, 'utf8'));
  const recuperado = await descifrarComoElTablero(escrito, usuario, pass);
  assert(JSON.stringify(JSON.parse(recuperado)) === JSON.stringify(muestra), 'El archivo generado por el script debe descifrarse con WebCrypto');
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

assert(/<meta\s+name="robots"\s+content="noindex,\s*nofollow">/.test(html), 'index.html debe incluir noindex, nofollow');
assert(html.includes("fetch('./data.enc.json?t=' + Date.now(), { cache: 'no-store' })") || html.includes('fetch("./data.enc.json?t=" + Date.now(), { cache: "no-store" })') || /fetch\(\s*['"]\.\/data\.enc\.json\?t=['"]\s*\+\s*Date\.now\(\)/.test(html), 'index.html debe leer data.enc.json sin caché');
assert(html.includes('AES-GCM'), 'index.html debe usar AES-GCM');
assert(html.includes('PBKDF2'), 'index.html debe usar PBKDF2');
assert(html.includes('310000') || html.includes('payload.iter'), 'index.html debe respetar las iteraciones del payload');
assert(html.includes("pass.trim()") || html.includes('pass.trim()'), 'index.html debe recortar la contraseña');
assert(html.includes('Usuario o contraseña incorrectos'), 'index.html debe mostrar el mensaje de credenciales incorrectas');
const marcaCorta = ['G', 'H', 'L'].join('');
const marcaLarga = ['Go', 'High', 'Level'].join('');
assert(!new RegExp('\\b' + marcaCorta + '\\b').test(html), 'index.html no debe mencionar la marca prohibida corta');
assert(!new RegExp(marcaLarga, 'i').test(html), 'index.html no debe mencionar la marca prohibida larga');
assert(!/COBRANZA_USUARIO\s*[:=]\s*['"][^'"]+['"]/.test(html), 'index.html no debe incluir un usuario real');
assert(!/TABLERO_PASS\s*[:=]\s*['"][^'"]+['"]/.test(html), 'index.html no debe incluir una contraseña real');
assert(!/"ct"\s*:\s*"[A-Za-z0-9+/=]{80,}"/.test(html), 'index.html no debe embeber un payload cifrado con datos');

for (const archivo of ['index.html', 'README.md', 'scripts/encrypt-data.mjs', 'scripts/test-crypto.mjs']) {
  const texto = readFileSync(join(raiz, archivo), 'utf8');
  assert(!texto.toLowerCase().includes(marcaLarga.toLowerCase()), `${archivo} no debe mencionar la marca prohibida larga`);
  assert(!new RegExp('\\b' + marcaCorta + '\\b').test(texto), `${archivo} no debe mencionar la marca prohibida corta`);
}

if (fallos.length) {
  console.error('Fallaron ' + fallos.length + ' comprobaciones:');
  for (const f of fallos) console.error(' - ' + f);
  process.exit(1);
}

console.log('OK: cifrado, compatibilidad WebCrypto e higiene del tablero');
