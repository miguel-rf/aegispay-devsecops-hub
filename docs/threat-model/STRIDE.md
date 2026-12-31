# Threat Model (STRIDE) — Ecosistema AegisPay

**Versión:** 1.5 (Cierre definitivo Semanas 3–4 — `sec-engine v0.1.2` + `golden-pipelines v0.1.3` + `aegispay-api` verificados en `main`)  
**Metodología:** STRIDE (*Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege*) + OWASP API Security Top 10 / OWASP CI/CD Top 10.

---

## 1. Activos críticos a proteger

| ID | Activo | Impacto si se compromete |
| :---: | :--- | :--- |
| **A1** | **Integridad del ledger financiero** (cuentas, débitos/créditos, pagos) | Doble cobro, saldos inconsistentes, manipulación contable, incidente grave DORA. |
| **A2** | **Identidad y aislamiento por comercio (`merchant_id`)** | Acceso o movimiento sobre cuentas/pagos ajenos (BOLA/IDOR — OWASP API1:2023). |
| **A3** | **Cadena de suministro de software** (código, workflows CI/CD, imágenes, `aegispay-cli`/SDK) | Ejecución de código malicioso en producción o distribución troyanizada (CRA). |
| **A4** | **Credenciales y secretos** (JWT signing key, credenciales BD, acceso Azure/GitHub) | Acceso persistente no autorizado a datos, infraestructura o repositorios. |
| **A5** | **Plano de control Cloud y Kubernetes** (Azure VNet/NSG/Key Vault, clúster K8s) | Exposición pública de datos, escape de contenedores, movimiento lateral. |
| **A6** | **Disponibilidad y recuperabilidad de datos** | Interrupción del servicio de pagos y pérdida de registros contables (DORA Art. 12). |

---

## 2. Fronteras de confianza

### 2.1 Estado actual implementado (Semanas 1–4 · Codespaces / CI)

```mermaid
flowchart LR
    DEV["Desarrollador / Codespace\nhook pre-commit Betterleaks v2 + go vet"] -->|git push / PR| CI["CI + Golden Gate v0.1.3 (push/PR/semanal)\nzizmor 0 · actionlint · Betterleaks --no-allow-signatures\nSemgrep taint + comm -23 · GOWORK=off govulncheck\nTrivy JSON · sec-engine v0.1.2 · ZAP Auth + Payments DAST"]
    CLI["aegispay-cli + pkg/sdk (Go)\nHTTPS salvo loopback + sin redirects + exit 3 incierto"] -->|HTTP loopback lab + Bearer JWT HS256| API["aegispay-api (distroless debian13 nonroot)\nAnti-BOLA + Idempotencia + Fairness R/W + Logging"]
    API -->|Red bridge interna Compose / 127.0.0.1 CI\nRol minimo aegispay_app - Excepcion lab sslmode=disable| PG["PostgreSQL 17 (@sha256 en CI)\nMigraciones versionadas + FKs compuestas + RLS + Trigger P0002"]
```

> **Excepción de laboratorio documentada:** En Docker Compose local se usa `sslmode=disable` sobre la **red bridge privada de Docker Compose** (con PostgreSQL expuesto en el host únicamente en `127.0.0.1:5432` y en `127.0.0.1:5433` para `docker-compose.test.yml`), y en GitHub Actions sobre `127.0.0.1:5432` del job efímero. El cifrado TLS obligatorio (`sslmode=verify-full`) entre la API y PostgreSQL se activa en el despliegue de plataforma/cloud (Semanas 7–12).

### 2.2 Arquitectura objetivo completa (Semanas 5–16 · Planificada)

```mermaid
flowchart TB
    EXT["Entorno no confiable\nInternet / Comercios / Repos externos GitHub"]

    subgraph TB1["Frontera 1: Estacion de desarrollo"]
        DEV["Dev / Codespace\npre-commit Betterleaks v2"]
    end

    subgraph TB2["Frontera 2: Cadena de suministro CI/CD"]
        CI["GitHub Actions + harden-runner + zizmor\nSemgrep taint / govulncheck / Trivy image+binary / Cosign / actions/attest"]
    end

    subgraph TB3["Frontera 3: Plataforma Cloud & Kubernetes (Objetivo)"]
        ADM["Kyverno 1.20+\nImageValidatingPolicy"]
        API["aegispay-api (distroless)\nJWT + Anti-BOLA + Idempotencia"]
        VAULT["OpenBao/Vault\nCredenciales dinamicas por Pod"]
        PG["PostgreSQL (TLS)\nLedger ACID + FKs compuestas + RLS"]
        FALCO["Falco eBPF\nDeteccion runtime"]
    end

    EXT -->|HTTPS + JWT| API
    DEV -->|git push| CI
    CI -->|Imagen firmada + PR GitHub App 1h| ADM
    ADM --> API
    VAULT -.->|Credencial efimera| API
    API -->|TLS + NetworkPolicy 5432| PG
    FALCO -.-> API
```

---

## 3. Matriz de amenazas STRIDE y estado real de mitigación

| ID | Categoría | Escenario de amenaza concreto | Activo | Estado | Control de mitigación en AegisPay | Repo | Verificación concreta |
| :---: | :--- | :--- | :---: | :---: | :--- | :---: | :--- |
| **T-01** | **Spoofing** *(Confused Deputy)* | Un tercero invoca nuestro *reusable workflow* público (Repo 2) desde su propio repo y obtiene una firma Cosign con el `subject` del Repo 2. | A3 | 📋 Planificado (Sem. 7–8) | `ImageValidatingPolicy` de Kyverno 1.20 valida repositorio y rama de origen (`githubWorkflowRepository`/`githubWorkflowRef` en 1.20.0; migración a `sourceRepositoryURI`/`sourceRepositoryRef` cuando 1.20.1 salga de RC). | R2, R4 | Test #1 |
| **T-02** | **Spoofing** | Uso de JWT con `alg=none`, `HS512`, secreto débil, caducado, sin `exp`, `iss`/`aud` erróneos, `sub != merchant_id` o identidad reservada `SYSTEM`. | A2 | ✅ Implementado | Validación estricta **HS256** en `internal/auth/jwt.go` + reserva de `SYSTEM`. Emisión de JWTs de desarrollo segregada a `cmd/devtoken` (fuera de la imagen de producción). Firma asimétrica (EdDSA/RS256 + JWKS) documentada como evolución en [ADR-003](../adr/ADR-003-jwt-signing-and-issuer-boundary.md). | R1 | `TestVerifyRejectsInvalidAlgorithmsAndClaims`, `TestRejectsReservedSystemMerchant`, CI `--issue-dev-token` check |
| **T-03** | **Tampering** | Doble cobro ante reintentos concurrentes o tras pérdida de respuesta (`504`), carrera por saldo con claves distintas, descuadre contable o mutación de asientos. | A1 | ✅ Implementado (capa API/BD/CLI) | `--idempotency-key` obligatoria + CLI devuelve **`exit 3`** ante resultado incierto (`5xx`/`408`/`429`/red/truncado), `pg_advisory_xact_lock` + `UNIQUE (merchant_id, idempotency_key)`, bloqueo `FOR UPDATE` ordenado, migraciones versionadas actualizables v0/v1 con *backfill* (`schema_migrations`), trigger diferido con **`SQLSTATE P0002`** en `INSERT`/`UPDATE`/`DELETE` por `(transaction_id, currency)` y `ReconcileLedger` de 6 invariantes en snapshot `REPEATABLE READ READ ONLY` (`--reconcile-only`). | R1 | `ConcurrentIdempotentRetriesChargeOnce`, `DeferredTriggerEnforcesDoubleEntryWithCustomSQLSTATEP0002`, `PostgresReconcileLedgerDetectsAllSixCorruptionModes`, `LegacyV0AndV1VolumesUpgradeAndReconcileCleanly`, `TestSDKToPostgresEndToEnd`, `TestCLIPayExitCodesFor504Retry409AndUsage` |
| **T-04** | **Tampering** | Modificación manual en el portal de Azure (*drift*) abriendo puerto 22/3389 o haciendo público un Storage Account. | A5 | 📋 Planificado (Sem. 11–12) | Preventivo: **Azure Policy `Deny`**. Reactivo: **Event Grid → Azure Function Python idempotente**. | R3 | Tests `pytest` + demo Azure |
| **T-05** | **Tampering** | Compromiso de una GitHub Action, imagen de escáner o contenedor de servicio en CI que altera el build o exfiltra tokens. | A3, A4 | 🟡 Parcial (PR Gate + self-audit cross-repo listos; bases `Dockerfile`, `actions/attest`/Cosign en Sem. 5–6) | Actions fijadas por **SHA de 40 caracteres** (validado en `sec_engine_ref`/`rules_ref`), imágenes de servicio y escáneres de CI fijadas por **`@sha256:`** (`postgres:17-alpine`, `semgrep:1.190.0 --network=none`, `zaproxy:2.17.1 -silent`), `permissions: {}` + `contents: read`, `persist-credentials: false`, `cache: false`, `check-latest: true`, **`step-security/harden-runner v2.24.1`**, **`actionlint v1.7.12`** y **`zizmor v1.34.0 --persona=auditor`** (binario verificado por SHA-256, **`0` hallazgos**) en **Repos 1, 2 y 5**, consumido por SHA inmutable (`f158fcf6`, `v0.1.3`). | R1, R2, R5 | Repo 5 `#52949018780` · Repo 2 `#52949374213` · Repo 1 `#52949954138` |
| **T-06** | **Repudiation** | Un servicio comprometido (`aegispay_app`) intenta alterar titular/divisa de cuentas, modificar `SYSTEM_TREASURY`, inyectar asientos sin pago o borrar auditoría. | A1, A5 | 🟡 Parcial (BD y logs implementados; SIEM/Loki en Sem. 9–10) | **Defensa en profundidad PostgreSQL:** `aegispay_app` solo tiene `SELECT, UPDATE (balance_cents)` en `accounts` (sin `INSERT` ni cambio de `merchant_id`/`currency`/`account_type`), **RLS** bloquea cambios sobre `SYSTEM_TREASURY` e inserciones de `ledger_entries` sin pago coincidente, y carece de `UPDATE`/`DELETE`/`TRUNCATE` sobre `payments`, `ledger_entries`, `audit_events` y `funding_transactions` (verificado con `SQLSTATE 42501`). Logging `slog` en `401`, `404`, `409` y `429` (DORA RTS 2024/1774 Art. 12). | R1, R4 | `AppRoleColumnGrantsAndRLSBlockAllTamperingWith42501`, `TestHTTPPaymentFlowIdempotencyAndAntiBOLA` |
| **T-07** | **Information Disclosure** *(BOLA/IDOR)* | Acceso a pagos/cuentas/auditoría ajenos, débito/abono a cuentas de otro comercio o abono al UUID predecible de `SYSTEM_TREASURY`. | A2 | ✅ Implementado | Consulta `FOR UPDATE` filtrada por `merchant_id` y `account_type <> 'SYSTEM_TREASURY'` + **claves ajenas compuestas** `(account_id, merchant_id)` y `(account_id, currency)` en PostgreSQL (`SQLSTATE 23503`) + respuesta uniforme `404`. | R1 | `TenantOwnershipAndTreasuryRejection`, `CompositeForeignKeysEnforceBothSourceAndDestinationWith23503`, `TestHTTPPaymentFlowIdempotencyAndAntiBOLA` |
| **T-08** | **Information Disclosure** | Fuga de secretos en Git (incluyendo commits intermedios), contexto Docker, argumentos `ps`, informes ZAP, logs de supresiones, redirecciones HTTP con `Authorization` o tránsito en claro. | A4 | 🟡 Parcial (local/CI/SDK/DAST listos; OIDC Azure y GitHub App en Sem. 5–12) | Hook local **Betterleaks v2.0.3** (auto-probado en CI: `1` secreto / `2` error), `--no-allow-signatures` + `.aegispay/betterleaks.ignore` (huella de valor SHA-256), ingesta dual `fs.json` + `git.json` en `sec-engine` con coherencia `exit_code=10`, `.dockerignore`, eliminación de `--token` en CLI, `cmd/devtoken` fuera de imagen, saneado del JWT hacia `/tmp/zap-sanitized/` verificado antes de subir artefactos, logs de supresiones sin líneas crudas, HTTPS obligatorio fuera de loopback y **bloqueo de redirecciones HTTP** en `pkg/sdk` sin mutar el `*http.Client` del llamador. | R1, R2, R3 | CI `security-and-container`, `TestSDKEnforcesHTTPSURLHygieneAndBlocksRedirects` |
| **T-09** | **Information Disclosure** | Movimiento lateral o exfiltración desde PostgreSQL/API hacia internet. | A1, A4 | 📋 Planificado (Sem. 7–10) | `NetworkPolicy` `Default Deny` sobre **Cilium/Calico** + **Vault Agent Injector** (`revokeOnShutdown: true` + TTL corto; recarga de credenciales en caliente planificada en Sem. 9–10). | R4 | Test #3 y Test #6 |
| **T-10** | **Denial of Service** | Payloads enormes, un comercio ruidoso saturando escrituras o lecturas (`/v1/audit-events`), bloqueos largos en PostgreSQL, caracteres de control / `limit > 200` o pérdida total de BD. | A6 | 🟡 Parcial (HTTP/BD/fairness implementados; K8s/backups en Sem. 7–10) | `http.Server` timeouts, `MaxBytesReader` (1 MiB → `413`), **buckets independientes de concurrencia lectura/escritura por comercio en `requireAuth`** (`4` writes + `4` reads; un pico de lecturas nunca bloquea pagos ni degrada otros comercios ni `/readyz`, devolviendo `429 Retry-After`), deadline unificado de 8 s, `lock_timeout` (3 s) + `statement_timeout` (5 s) mapeando `55P03`/`57014`/`53300` a `503 Retry-After`, rechazo de `limit > 200` y caracteres de control (`400`). Límites K8s y backup/restauración (DORA Art. 12) en Sem. 7–10. | R1, R4 | `TestPerMerchantFairnessLimiterAnd503Contention`, `LockTimeoutReturnsSQLSTATE55P03InsteadOfHanging`, Test #7 |
| **T-11** | **Elevation of Privilege** | Contenedor `privileged`, usuario `root`, shell disponible, binario dev en producción o escape de contenedor. | A5 | 🟡 Parcial (contenedor listo; Kyverno/Falco en Sem. 7–10) | Imagen **`gcr.io/distroless/static-debian13:nonroot`** (asertado `User=nonroot:nonroot` en CI, sin shell, sin `devtoken`, `read_only`, `cap_drop: ALL`). Kyverno `ValidatingPolicy` y **Falco eBPF** (con pod canario) en Sem. 7–10. | R1, R4 | CI `docker build` + Test #2 y Test #4 |
| **T-12** | **Seguimiento de exposición en cadena de suministro** *(Gestión de vulnerabilidades)* | Una librería de la app, la imagen compilada o la plataforma (ArgoCD/Grafana/Vault/Trivy) publica una vulnerabilidad, o entra código vulnerable en una PR. | A3, A5 | 🟡 Parcial (`gate` v0.1.2 + Semgrep taint + Trivy JSON + `govulncheck` + ZAP Auth+Payments DAST activos; imagen por digest y Code Scanning en Sem. 5–6; `watch`/`assess` en Sem. 13–14) | **ASPM Golden Gate `v0.1.3`** activo en PRs, `main` y `schedule` semanal (`Betterleaks v2 --no-allow-signatures` + `Semgrep` 6 reglas *taint mode* offline `--disable-nosem` con cobertura `comm -23` + `GOWORK=off govulncheck` SARIF + `Trivy` JSON `ignore-unfixed: false` → **`aegispay-sec-engine gate v0.1.2`**, deduplicación en 2 fases, OSV por paquete + `partial`, KEV-first *fail-closed*, conformidad `12/12` + bloqueo real `go1.27.0` stdlib) + **OWASP ZAP 2.17.1 Auth DAST** (`114 PASS / 0 FAIL`, `zap_payments_created=1`, `idem_409_logged=105`, `auth_401_logged=0`, `/readyz` `200`). **Pendiente (Semana 5):** escanear la imagen construida por `@sha256:` con Trivy + `govulncheck -mode=binary` antes de firmarla, y subir `gate.sarif` a GitHub Code Scanning con retención > 14 días. | R1, R2, R4, R5 | Repo 5 `#52949018780` · Repo 1 `#52949954766` · Test #8 |
| **T-13** | **Tampering / Elevation of Privilege** *(Poisoned Pipeline Execution — OWASP CICD-SEC-4)* | Una PR intenta evadir controles de seguridad modificando `.aegispay/*`, añadiendo supresiones inline (`betterleaks:allow`, `nosemgrep`, `trivy:ignore`, `tfsec:ignore`), ocultando código con `.semgrepignore`/`go.work`/`build/`/`test/` o editando el workflow invocador `.github/workflows/devsecops-golden-gate.yml`. | A3, A4 | 🟡 Parcial (guardrails y evasiones de escáneres bloqueados nativamente; *Required Workflows Ruleset* limitado por cuenta personal GitHub) | `go-service-pr-gate.yml` `v0.1.3` carga `.aegispay/sec-policy.json` (obligatoria), `.betterleaks.toml`, `.semgrepignore` y *baseline* siempre desde **`PR_BASE_SHA`**, elimina `.semgrepignore` anidados, desactiva marcas inline en Betterleaks (`--no-allow-signatures`) y Semgrep (`--disable-nosem --max-target-bytes=0` + `comm -23`), ejecuta `GOWORK=off govulncheck` y bloquea anotaciones `trivy:`/`tfsec:` vía `git diff --text` sin exponer líneas en logs. Las PRs **estrictamente de gobernanza** (`exceptions.json`/`vex.openvex.json`/`betterleaks.ignore`) se evalúan con aviso explícito para evitar bloqueos muertos ante nuevos CVEs en `main`. Los cambios en `.github/*` emiten un aviso propio que pide revisión manual. **Riesgo residual aceptado en laboratorio:** en cuentas personales de GitHub (sin Organization *Required Workflows Rulesets*), editar el workflow invocador dentro de la propia PR solo se mitiga mediante revisión humana y los 5 checks obligatorios en `main` (`enforce_admins: true`). | R1, R2 | Repo 2 `#52949374213` · Repo 1 PR `#7` · [ADR-005](../adr/ADR-005-golden-pipelines-hardening-and-self-audit.md) |

---

## 4. Exclusiones conscientes del alcance de laboratorio

* No se procesan tarjetas reales ni PANs (solo cuentas ficticias y datos sintéticos).
* No se implementa redundancia multirregión activa-activa en Azure para controlar costes del laboratorio; la resiliencia DORA Art. 12 se acreditará mediante backup, destrucción controlada, restauración con `ReconcileLedger` y medición real de RTO/RPO.
* Al ser repositorios individuales de un solo autor, `main` tiene protección activa con **`enforce_admins: true`** y checks obligatorios (**5 checks en `aegispay-api`**, **1 en `aegispay-golden-pipelines`**, **2 en `aegispay-sec-engine`**; incluso el propietario entra vía PR); las únicas limitaciones organizativas respecto a RTS 2024/1774 Art. 17 y OWASP CICD-SEC-4 son la ausencia de una segunda persona revisora independiente y de *Organization Required Workflows Rulesets*.
