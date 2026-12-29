# ADR-002: Prevención de fuga de secretos con Betterleaks v2, hook único y runbook de revocación

* **Estado:** Aceptado (revisión v1.2 — diciembre 2026)
* **Fecha:** 2026-12-29
* **Afecta a:** Repo 1 (`aegispay-api`), Repo 2 (`aegispay-golden-pipelines`) y Repo 5 (`aegispay-sec-engine`)

---

## Contexto

Detectar una credencial únicamente en CI/CD tras un `git push` llega tarde: una clave expuesta en un repositorio remoto debe asumirse comprometida. Por ello necesitamos una capa preventiva local antes del commit y una capa obligatoria *fail-closed* en CI.

En marzo de 2026 Zachary Rice (autor original de **Gitleaks**) publicó **Betterleaks** en Go puro sin CGO. Al auditar **Betterleaks v2.0.3** en detalle conviene reflejar fielmente cómo funciona realmente esta versión:

1. **Motor de reglas v2:** utiliza expresiones **Expr** (no CEL) y mantiene filtrado por entropía en la gran mayoría de sus reglas por defecto (complementado con mejoras de tokenización y detección recursiva de codificaciones).
2. **Esquema de configuración estricto:** Betterleaks v2.0.3 **rechaza claves de nivel superior desconocidas** (por ejemplo `[allowlist]` provoca un error fatal de configuración) y requiere pasar `--config` explícitamente.
3. **Separación explícita de códigos de salida (escáner vs. wrapper hook):**
   * **Códigos internos de `betterleaks` con `--exit-code 10`:** `0` = limpio, **`10`** = secreto detectado, **`1`** (u otro distinto de 0/10) = error de configuración o ejecución. Sin `--exit-code 10`, Betterleaks v2.0.3 devuelve `1` tanto ante un secreto como ante un fallo fatal de configuración.
   * **Códigos del wrapper `scripts/git-hooks/pre-commit`:** traduce la salida del escáner a códigos de hook claros: **`0`** = commit limpio, **`1`** = secreto bloqueado en cambios en *staging*, **`2`** = error operativo/de configuración (`betterleaks` ausente, `git diff --cached` fallido o configuración inválida — siempre *fail-closed*).
4. **Formato de salida:** Betterleaks v2 **no exporta SARIF nativo**; produce salida JSON estructurada. Esto impacta directamente a los Repos 2 y 5, que consumirán su reporte **JSON** (de forma análoga a Trivy JSON) y, si se desea publicación en GitHub Code Scanning, lo convertirán a SARIF mediante un adaptador ligero en Repo 5.

---

## Decisión

1. **Herramienta y versión fijada:** Utilizar **`github.com/betterleaks/betterleaks/v2@v2.0.3`** validando siempre la configuración con `betterleaks config check --config .betterleaks.toml`.
2. **Configuración limpia sin excluir ficheros completos de test:** `.betterleaks.toml` parte únicamente de `[extend]` con `useDefault = true`. Excluir archivos enteros como `jwt_test.go` crearía un punto ciego si se pegara accidentalmente una clave real; cualquier falso positivo demostrado se gestiona de forma quirúrgica mediante pragmas en línea (`# betterleaks:allow`) exclusivamente en líneas de prueba locales/CI efímeras.
3. **Un único mecanismo de hook local:** Usar `git config core.hooksPath scripts/git-hooks` apuntando al script `scripts/git-hooks/pre-commit` (eliminando `.pre-commit-config.yaml` para evitar incompatibilidad con `core.hooksPath`). El hook inspecciona `PIPESTATUS` de `git diff --cached | betterleaks stdin --git-diff --redact --exit-code 10` y ejecuta `go vet ./...` cuando hay ficheros `.go` en *staging*.
4. **Verificación continua en CI (rango completo de commits + auto-test real del hook):** El workflow CI (`shell: bash`, `set -euo pipefail`) ejecuta:
   * `betterleaks config check --config .betterleaks.toml`
   * `betterleaks fs . --config .betterleaks.toml --redact --exit-code 10`
   * Escaneo de todo el rango de commits de la PR o push mediante `betterleaks git . --revision="$BASE..$HEAD" --config .betterleaks.toml --redact --exit-code 10` (cubriendo commits intermedios que se añadieran y revirtieran dentro del mismo push/PR).
   * Ejecución directa del script real `scripts/git-hooks/pre-commit` en un repositorio Git temporal aislado verificando sus tres salidas: secreto sintético (`exit 1`), configuración inválida (`exit 2`) y staging limpio (`exit 0`).
5. **Runbook operativo:** El procedimiento completo de respuesta y revocación vive en `aegispay-api/docs/runbooks/secret-leak-revocation.md`.

---

## Consecuencias

* **Positivas:** Cero falsos bloqueos por esquemas incompatibles, visibilidad inmediata de errores de configuración, cobertura de commits intermedios y prueba continua del propio script `pre-commit` en CI.
* **Riesgo residual:** Un desarrollador puede saltarse el hook local con `--no-verify`; por eso el escaneo en CI sobre árbol y rango completo de commits es obligatorio y bloqueante.
