# ADR-003: Firma JWT (HS256 en laboratorio vs. arquitectura asimétrica con JWKS en producción)

* **Estado:** Aceptado (actualizado en cierre Semanas 3–4 — emisión dev segregada a `cmd/devtoken`)
* **Fecha:** 2026-12-31
* **Afecta a:** Repo 1 (`aegispay-api`) y futura arquitectura de identidad

---

## Contexto

En las Semanas 1–4, `aegispay-api` implementa autenticación Bearer JWT usando **`HS256`** (HMAC-SHA256 simétrico) con una clave compartida de mínimo 32 bytes (`AEGISPAY_JWT_SECRET` / `AEGISPAY_JWT_SECRET_FILE`).

Desde el punto de vista de seguridad arquitectónica, **`HS256` tiene una limitación estructural en producción**: cualquier servicio que posee la clave para **verificar** un token también posee la capacidad criptográfica de **emitir/forjar** tokens válidos para cualquier comercio (`merchant_id`), rompiendo el principio de mínimo privilegio entre el emisor de identidad (*Authorization Server / IdP*) y el servidor de recursos (`aegispay-api`).

---

## Decisión

1. **Alcance consciente en laboratorio (Semanas 1–4):**
   * Mantener **HS256** estrictamente endurecido (`WithValidMethods(["HS256"])`, `exp` obligatorio, validación de `iss`, `aud`, `sub == merchant_id` y rechazo de `SYSTEM`).
   * **Segregar la emisión de JWTs de desarrollo fuera del binario de producción:** `cmd/api` no expone ningún flag de emisión de tokens; la emisión local/DAST reside exclusivamente en el binario independiente **`cmd/devtoken`** (TTL por defecto 15 min), ausente de la imagen Distroless de producción (verificado en CI confirmando que `aegispay-api:ci --issue-dev-token` falla con código distinto de cero).
2. **Arquitectura objetivo para producción (o extensión tras Fase 4):**
   * Separar la emisión de tokens en un **Identity Provider externo** (ej. **Microsoft Entra ID** o un servicio emisor dedicado).
   * Migrar la firma a **criptografía asimétrica (`EdDSA` o `RS256`)** donde solo el emisor custodia la clave privada (respaldada en Azure Key Vault HSM/KMS) y `aegispay-api` verifica únicamente mediante clave pública distribuida por **JWKS** con rotación por `kid`.
   * Mantener `aegispay-api` sin acceso a claves privadas de firma ni capacidad alguna de emitir tokens en producción.

---

## Consecuencias

* **Positivas:** Reduce superficie en la imagen de producción (sin comandos de emisión ni secretos embebidos), permite pruebas DAST autenticadas seguras con OWASP ZAP (que recibe solo un JWT efímero emitido por `cmd/devtoken`, nunca la clave de firma) y evita ocultar la limitación criptográfica de `HS256` frente a `EdDSA`/`RS256`.
* **Compromiso:** Mientras dure la etapa de laboratorio sin IdP externo, el proceso que verifica tokens (`cmd/api`) sigue recibiendo la clave simétrica `HS256` por archivo/entorno; la separación criptográfica completa se documenta como evolución directa sobre Microsoft Entra ID + JWKS.
