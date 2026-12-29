# ADR-002: Prevención de fuga de secretos con Betterleaks v2, hook único y runbook de revocación

* **Estado:** Aceptado (revisión v1.1 — diciembre 2026)
* **Fecha:** 2026-12-29
* **Afecta a:** Repo 1 (`aegispay-api`), Repo 2 (`aegispay-golden-pipelines`) y Repo 5 (`aegispay-sec-engine`)

---

## Contexto

Detectar una credencial únicamente en CI/CD tras un `git push` llega tarde: una clave expuesta en un repositorio remoto debe asumirse comprometida. Por ello necesitamos una capa preventiva local antes del commit y una capa obligatoria *fail-closed* en CI.

En marzo de 2026 Zachary Rice (autor original de **Gitleaks**) publicó **Betterleaks** en Go puro sin CGO. Al auditar **Betterleaks v2.0.3** en detalle conviene reflejar fielmente cómo funciona realmente esta versión:

1. **Motor de reglas v2:** utiliza expresiones **Expr** (no CEL) y mantiene filtrado por entropía en la gran mayoría de sus reglas por defecto (complementado con mejoras de tokenización y detección recursiva de codificaciones).
2. **Esquema de configuración estricto:** Betterleaks v2.0.3 **rechaza claves de nivel superior desconocidas** (por ejemplo `[allowlist]` provoca un error fatal de configuración) y requiere pasar `--config` explícitamente.
3. **Separación explícita de códigos de salida (`--exit-code 10`):** Verificado empíricamente en CI que en Betterleaks v2.0.3 tanto un hallazgo como un error fatal de configuración salen con código `1` por defecto. Pasar `--exit-code 10` separa de forma inequívoca `0` (limpio), `10` (secreto detectado) y `1` / otros (error operativo o de configuración).
4. **Formato de salida:** Betterleaks v2 **no exporta SARIF nativo**; produce salida JSON estructurada. Esto impacta directamente a los Repos 2 y 5, que consumirán su reporte **JSON** (de forma análoga a Trivy JSON) y, si se desea publicación en GitHub Code Scanning, lo convertirán a SARIF mediante un adaptador ligero en Repo 5.

---

## Decisión

1. **Herramienta y versión fijada:** Utilizar **`github.com/betterleaks/betterleaks/v2@v2.0.3`** validando siempre la configuración con `betterleaks config check --config .betterleaks.toml`.
2. **Configuración limpia sin excluir ficheros completos de test:** `.betterleaks.toml` parte únicamente de `[extend]` con `useDefault = true`. Excluir archivos enteros como `jwt_test.go` crearía un punto ciego si se pegara accidentalmente una clave real; cualquier falso positivo demostrado se gestiona de forma quirúrgica mediante pragmas o huellas específicas.
3. **Un único mecanismo de hook local:** Usar `git config core.hooksPath scripts/git-hooks` apuntando al script `scripts/git-hooks/pre-commit` (eliminando `.pre-commit-config.yaml` para evitar incompatibilidad con `core.hooksPath`). El hook usa `--exit-code 10` y distingue explícitamente los códigos de salida de `git diff` y de `betterleaks` (`0` limpio, `10` secreto, otro distinto de `0` = error de configuración/ejecución en modo *fail-closed*) y ejecuta `go vet ./...` sobre cambios Go.
4. **Verificación continua en CI y runbook:** El CI ejecuta `betterleaks config check`, `betterleaks fs .`, `stdin --git-diff` y dos auto-tests deterministas (un marcador sintético que debe devolver `10` y una config inválida que debe devolver `1`). El procedimiento de respuesta está en `aegispay-api/docs/runbooks/secret-leak-revocation.md`.

---

## Consecuencias

* **Positivas:** Cero falsos bloqueos por esquemas incompatibles, visibilidad inmediata de errores de configuración y compatibilidad clara con la ingestión JSON de Repo 5.
* **Riesgo residual:** Un desarrollador puede saltarse el hook local con `--no-verify`; por eso el escaneo en CI es obligatorio y bloqueante.
