# ADR-003: Firma JWT (HS256 en laboratorio vs. arquitectura asimétrica con JWKS en producción)

* **Estado:** Aceptado
* **Fecha:** 2026-12-29
* **Afecta a:** Repo 1 (`aegispay-api`) y futura arquitectura de identidad

---

## Contexto

En la Semana 1–2, `aegispay-api` implementa autenticación Bearer JWT usando **`HS256`** (HMAC-SHA256 simétrico) con una clave compartida de mínimo 32 bytes (`AEGISPAY_JWT_SECRET` / `AEGISPAY_JWT_SECRET_FILE`).

Desde el punto de vista de seguridad arquitectónica, **`HS256` tiene una limitación estructural en producción**: cualquier servicio que posee la clave para **verificar** un token también posee la capacidad criptográfica de **emitir/forjar** tokens válidos para cualquier comercio (`merchant_id`), rompiendo el principio de mínimo privilegio entre el emisor de identidad (*Authorization Server / IdP*) y el servidor de recursos (`aegispay-api`).

---

## Decisión

1. **Alcance consciente en Semana 1–2 (laboratorio):** Mantener **HS256** estrictamente endurecido (`WithValidMethods(["HS256"])`, `exp` obligatorio, validación de `iss`, `aud`, `sub == merchant_id` y rechazo de `SYSTEM`) junto con un flag explícito de desarrollo (`--issue-dev-token`, TTL 15 min) para no sobredimensionar un IdP externo antes de construir la plataforma Kubernetes y Azure.
2. **Arquitectura objetivo para producción (o extensión tras Fase 4):**
   * Separar la emisión de tokens en un **Identity Provider externo** (ej. **Microsoft Entra ID** o un servicio emisor dedicado).
   * Migrar la firma a **criptografía asimétrica (`EdDSA` o `RS256`)** donde solo el emisor custodia la clave privada (respaldada en Azure Key Vault HSM/KMS) y `aegispay-api` verifica únicamente mediante clave pública distribuida por **JWKS** con rotación por `kid`.
   * Mantener `aegispay-api` sin capacidad alguna de emitir tokens en producción.

---

## Consecuencias

* **Positivas:** Permite centrar las Semanas 1–16 en el núcleo DevSecOps/Platform/Cloud Security sin ocultar la limitación real de HS256 ni prometer algoritmos (`EdDSA`) que aún no están implementados en código.
* **Compromiso:** En el laboratorio actual el binario mantiene `--issue-dev-token` exclusivamente para pruebas locales y nunca emite ni registra tokens durante el arranque normal del servidor HTTP.
