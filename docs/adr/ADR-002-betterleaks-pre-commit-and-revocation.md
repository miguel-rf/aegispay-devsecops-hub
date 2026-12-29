# ADR-002: Prevención de fuga de secretos con Betterleaks, pre-commit y runbook de revocación

* **Estado:** Aceptado
* **Fecha:** 2026-12-29
* **Afecta a:** Repo 1 (`aegispay-api`), Repo 2 (`aegispay-golden-pipelines`) y entorno Codespaces

---

## Contexto

Detectar un secreto únicamente cuando se abre una Pull Request en CI/CD es demasiado tarde: en un repositorio público (y a menudo también en repositorios internos con mirrors o logs), en el momento en que ocurre el `git push` la credencial debe considerarse **comprometida**.

Además, en marzo de 2026 Zachary Rice (creador original de **Gitleaks**) lanzó **Betterleaks** como sucesor en Go puro sin dependencias CGO, sustituyendo el filtrado clásico por entropía de Shannon por análisis de eficiencia de tokens BPE (`cl100k_base`) y añadiendo validación mediante CEL y detección recursiva de codificaciones (base64/hex/url).

---

## Decisión

1. **Herramienta estándar:** Adoptar **Betterleaks** (compatible con la estructura de reglas de Gitleaks) tanto en local/Codespaces como en CI/CD.
2. **Defensa en dos capas (antes y después del push):**
   * **Capa 1 (Preventiva local):** Hook `pre-commit` instalado automáticamente en el `.devcontainer` de Codespaces que escanea el *diff staged* antes de permitir el commit.
   * **Capa 2 (Detectiva en CI/CD):** Job obligatorio en Repo 2 que ejecuta Betterleaks sobre la PR y falla en modo *fail-closed* (bloqueando el merge).
3. **Procedimiento operativo obligatorio:** Mantener un runbook explícito (`docs/runbooks/secret-leak-revocation.md`) que establece la regla innegociable ante una fuga: **revocar y rotar la credencial primero**, auditar posibles usos maliciosos en logs (Entra ID / Cloud / BD), y solo después purgar el historial Git.

---

## Consecuencias

* **Positivas:** Reduce drásticamente la probabilidad de filtrar credenciales al remoto, utiliza una herramienta mantenida activamente en 2026 y minimiza falsos positivos frente a heurísticas antiguas de entropía.
* **Riesgo residual:** Un desarrollador puede saltarse el hook local con `git commit --no-verify`; por eso la capa de CI/CD en Repo 2 sigue siendo obligatoria y no negociable.
