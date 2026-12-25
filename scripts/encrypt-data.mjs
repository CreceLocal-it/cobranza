#!/usr/bin/env node
/**
 * Cifra un JSON de KPIs para el tablero.
 * Uso: node scripts/encrypt-data.mjs <input.json> [output.enc.json]
 *
 * Variables de entorno:
 *   COBRANZA_USUARIO  usuario de acceso
 *   TABLERO_PASS      contraseña de acceso
 */
import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const ITERACIONES = 310000;
export const LARGO_CLAVE = 32;
export const LARGO_SALT = 16;
export const LARGO_IV = 12;
export const LARGO_TAG = 16;

export function materialClave(usuario, pass) {
  return `${String(usuario ?? '').trim().toLowerCase()}:${String(pass ?? '').trim()}`;
}

export function derivarClave(usuario, pass, salt, iteraciones = ITERACIONES) {
  return pbkdf2Sync(materialClave(usuario, pass), salt, iteraciones, LARGO_CLAVE, 'sha256');
}

export function cifrarJson(datos, usuario, pass, opciones = {}) {
  const iter = opciones.iter ?? ITERACIONES;
  const salt = opciones.salt ?? randomBytes(LARGO_SALT);
  const iv = opciones.iv ?? randomBytes(LARGO_IV);
  const clave = derivarClave(usuario, pass, salt, iter);
  const plano = Buffer.from(typeof datos === 'string' ? datos : JSON.stringify(datos), 'utf8');
  const cipher = createCipheriv('aes-256-gcm', clave, iv);
  const ciphertext = Buffer.concat([cipher.update(plano), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    salt: Buffer.from(salt).toString('base64'),
    iv: Buffer.from(iv).toString('base64'),
    iter,
    ct: Buffer.concat([ciphertext, tag]).toString('base64'),
  };
}

export function descifrarPayload(payload, usuario, pass) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Payload cifrado inválido');
  }
  const salt = Buffer.from(payload.salt, 'base64');
  const iv = Buffer.from(payload.iv, 'base64');
  const packed = Buffer.from(payload.ct, 'base64');
  const iter = Number(payload.iter ?? ITERACIONES);
  if (salt.length !== LARGO_SALT) throw new Error('Salt inválido');
  if (iv.length !== LARGO_IV) throw new Error('IV inválido');
  if (packed.length <= LARGO_TAG) throw new Error('Ciphertext inválido');
  const clave = derivarClave(usuario, pass, salt, iter);
  const tag = packed.subarray(packed.length - LARGO_TAG);
  const ciphertext = packed.subarray(0, packed.length - LARGO_TAG);
  const decipher = createDecipheriv('aes-256-gcm', clave, iv);
  decipher.setAuthTag(tag);
  const plano = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plano.toString('utf8');
}

function exigirEnv(nombre) {
  const valor = process.env[nombre];
  if (valor == null || String(valor).trim() === '') {
    throw new Error(`Falta la variable de entorno ${nombre}`);
  }
  return valor;
}

function uso() {
  return 'Uso: node scripts/encrypt-data.mjs <input.json> [output.enc.json]';
}

export function cifrarArchivo(entrada, salida, usuario, pass) {
  const crudo = readFileSync(entrada, 'utf8');
  let datos;
  try {
    datos = JSON.parse(crudo);
  } catch {
    throw new Error(`El archivo ${entrada} no es JSON válido`);
  }
  const payload = cifrarJson(datos, usuario, pass);
  const roundTrip = descifrarPayload(payload, usuario, pass);
  const original = JSON.stringify(datos);
  if (roundTrip !== original && roundTrip !== crudo.trim()) {
    const reparsed = JSON.parse(roundTrip);
    if (JSON.stringify(reparsed) !== original) {
      throw new Error('Falló la verificación round-trip del cifrado');
    }
  }
  writeFileSync(salida, JSON.stringify(payload) + '\n', 'utf8');
  return payload;
}

function main(argv) {
  const entrada = argv[2];
  const salida = argv[3] || 'data.enc.json';
  if (!entrada) {
    console.error(uso());
    process.exit(1);
  }
  try {
    const usuario = exigirEnv('COBRANZA_USUARIO');
    const pass = exigirEnv('TABLERO_PASS');
    cifrarArchivo(resolve(entrada), resolve(salida), usuario, pass);
    console.log(`Cifrado listo: ${salida}`);
  } catch (err) {
    console.error(err.message || err);
    process.exit(1);
  }
}

const invocado = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;
if (invocado) main(process.argv);
