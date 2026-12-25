# Tablero unificado de KPIs · CreceLocal

Tablero interno publicado en GitHub Pages: [https://crecelocal-it.github.io/cobranza/](https://crecelocal-it.github.io/cobranza/).

El repositorio es público. Los números viven cifrados en `data.enc.json`. El HTML no incluye datos reales ni secretos. El acceso pide usuario y contraseña; el descifrado ocurre en el navegador.

## Pestañas

1. **Resumen**: MRR al día, MRR en riesgo, ingresos y EBIT del mes, consultas semanales, informes enviados, SEO, onboarding, tareas atrasadas, alertas priorizadas y frescura de fuentes (`meta.fuentes`, `meta.datos_desactualizados`, `meta.inconsistencias`).
2. **Cobranza**: MRR al día, desglose por Stripe, Mercado Pago y transferencia, MRR en riesgo, churn, permanencia, deudores, candidatas a baja, vencimientos próximos, transferencias sin identificar, clientes filtrables por estado e inconsistencias con `clientes-cobro.md`.
3. **Finanzas**: serie mensual de ingresos, gastos, EBIT y margen (febrero a diciembre), altas y bajas del mes, y pendientes de Mercury a confirmar.
4. **Performance y SEO**: evolución semanal de informes, Google Ads (gasto, consultas, costo por consulta y cuentas) y radar SEO (Search Console, GA4, clientes sin dominio y alertas).
5. **Onboarding**: registros por estado (`creado`, `existente`, `revisar`, `demo`), primeras reservas del mes y casos para revisar.
6. **Prospección**: tandas en frío (contactados vs. sin contactar) y detalle por tanda y zona.
7. **Ventas**: conversaciones esperando respuesta (7 días), contactos para reactivar (60 días), seguimientos pendientes y revisión de ganadas.
8. **Soporte**: tareas atrasadas abiertas por responsable (Mateo, Manu, Tomo, Sin responsable), urgentes y respuestas a clientes.

Si el JSON descifrado tiene la forma legada de solo cobranza, el tablero abre esa pestaña y no se rompe.

## Cifrado

- Algoritmo: AES-256-GCM.
- Clave: PBKDF2-SHA256, 310.000 iteraciones, 32 bytes.
- Material: `usuario.trim().toLowerCase() + ':' + pass.trim()`.
- Payload: `{ "salt": "<base64 16B>", "iv": "<base64 12B>", "iter": 310000, "ct": "<base64 ciphertext+16B tag>" }`.

Al entrar, el tablero lee `./data.enc.json?t=<ahora>` sin caché. Si ese archivo no está y existiera un `PAYLOAD` embebido, usa ese respaldo.

## Cómo actualizar `data.enc.json`

1. Armá el JSON consolidado de KPIs fuera de este repositorio. No subas el JSON en claro.
2. Definí las variables de entorno `COBRANZA_USUARIO` y `TABLERO_PASS`.
3. Cifrá el snapshot:

```bash
node scripts/encrypt-data.mjs /ruta/al/kpis.json data.enc.json
```

4. Verificá el cifrado:

```bash
node scripts/test-crypto.mjs
```

5. Publicá solo `data.enc.json` (el payload cifrado) junto con el tablero. El script verifica el round-trip antes de escribir el archivo.

Para una actualización automática, el pipeline tiene que generar el JSON consolidado, cifrarlo con esas variables y reemplazar `data.enc.json`. El HTML no cambia en cada snapshot.

## Archivos

- `index.html`: login, descifrado y tablero.
- `data.enc.json`: snapshot cifrado (no se versiona en este cambio; se genera antes de publicar).
- `scripts/encrypt-data.mjs`: cifrado sin dependencias.
- `scripts/test-crypto.mjs`: round-trip, compatibilidad con WebCrypto e higiene del HTML.
- `robots.txt`: `Disallow: /`.
