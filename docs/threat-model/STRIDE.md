# Threat Model (STRIDE) — Ecosistema AegisPay

**Versión:** 1.1 (Cierre Semana 1–2 — Distinción explícita entre estado implementado y estado objetivo)  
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

### 2.1 Estado actual implementado (Semanas 1–2 · Codespaces / CI)

```mermaid
flowchart LR
    DEV["Desarrollador / Codespace\nhook pre-commit Betterleaks v2 + go vet"] -->|git push| CI["CI minimo GitHub Actions\ngofmt / vet / -race / PG17 / govulncheck / Betterleaks / Docker"]
    CLI["aegispay-cli + pkg/sdk (Go)\nHTTPS salvo loopback + --idempotency-key obligatoria"] -->|HTTP loopback lab + Bearer JWT HS256| API["aegispay-api (distroless debian13 nonroot)\nAnti-BOLA + Idempotencia + Logging seguridad"]
    API -->|Rol minimo aegispay_app - Excepcion local sslmode=disable| PG["PostgreSQL 17\nFKs compuestas + Trigger diferido + audit_events sin UPDATE/DELETE"]
```

> **Excepción de laboratorio documentada:** En Docker Compose local y en el contenedor de servicio de CI se usa `sslmode=disable` sobre la red interna de loopback. El cifrado TLS obligatorio entre la API y PostgreSQL se activa en el despliegue de plataforma/cloud (Semanas 7–12).

### 2.2 Arquitectura objetivo completa (Semanas 3–16 · Planificada)

```mermaid
flowchart TB
    EXT["Entorno no confiable\nInternet / Comercios / Repos externos GitHub"]

    subgraph TB1["Frontera 1: Estacion de desarrollo"]
        DEV["Dev / Codespace\npre-commit Betterleaks v2"]
    end

    subgraph TB2["Frontera 2: Cadena de suministro CI/CD"]
        CI["GitHub Actions + harden-runner\nSemgrep / govulncheck / Trivy / Cosign / actions/attest"]
    end

    subgraph TB3["Frontera 3: Plataforma Cloud & Kubernetes (Objetivo)"]
        ADM["Kyverno 1.20+\nImageValidatingPolicy"]
        API["aegispay-api (distroless)\nJWT + Anti-BOLA + Idempotencia"]
        VAULT["OpenBao/Vault\nCredenciales dinamicas por Pod"]
        PG["PostgreSQL (TLS)\nLedger ACID + FKs compuestas"]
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
| **T-02** | **Spoofing** | Uso de JWT con `alg=none`, `HS512`, secreto débil, caducado, sin `exp`, `iss`/`aud` erróneos, `sub != merchant_id` o identidad reservada `SYSTEM`. | A2 | ✅ Implementado | Validación estricta **HS256** en `internal/auth/jwt.go` + reserva de `SYSTEM`. Firma asimétrica (EdDSA/RS256 + JWKS) documentada como evolución en [ADR-003](../adr/ADR-003-jwt-signing-and-issuer-boundary.md). | R1 | `TestVerifyRejectsInvalidAlgorithmsAndClaims`, `TestRejectsReservedSystemMerchant` |
| **T-03** | **Tampering** | Doble cobro ante reintentos concurrentes o tras pérdida de respuesta, carrera por saldo con claves distintas o descuadre contable. | A1 | ✅ Implementado (capa API/BD) | `--idempotency-key` obligatoria en CLI/SDK/API, `pg_advisory_xact_lock` + `UNIQUE (merchant_id, idempotency_key)`, bloqueo `FOR UPDATE` ordenado, trigger diferido por `(transaction_id, currency)` y `ReconcileLedger`. *(El detector `-race` valida memoria Go; la integridad transaccional se acredita en PostgreSQL 17).* | R1 | `ConcurrentIdempotentRetriesChargeOnce`, `ConcurrentDistinctKeysRespectBalance`, `DeferredTriggerBlocksUnbalancedLedgerTransaction`, `TestSDKToPostgresEndToEnd` |
| **T-04** | **Tampering** | Modificación manual en el portal de Azure (*drift*) abriendo puerto 22/3389 o haciendo público un Storage Account. | A5 | 📋 Planificado (Sem. 11–12) | Preventivo: **Azure Policy `Deny`**. Reactivo: **Event Grid → Azure Function Python idempotente**. | R3 | Tests `pytest` + demo Azure |
| **T-05** | **Tampering** | Compromiso de una GitHub Action de terceros que altera el build o exfiltra tokens. | A3, A4 | 🟡 Parcial (CI SHA-pinned en R1; `harden-runner` en R2) | Actions fijadas por **SHA de 40 caracteres**, `permissions: { contents: read }` en R1; `harden-runner` y `actions/attest` en Repo 2 (Sem. 3–6). | R1, R2 | `.github/workflows/ci.yml` + Repo 2 |
| **T-06** | **Repudiation** | Un comercio o servicio comprometido intenta borrar o alterar pagos, asientos o eventos de auditoría, o los ataques no dejan rastro. | A1, A5 | 🟡 Parcial (BD y logs implementados; SIEM/Loki en Sem. 9–10) | **Trazabilidad transaccional:** `aegispay_app` carece de `UPDATE`/`DELETE`/`TRUNCATE` sobre `audit_events`, `payments` y `ledger_entries` (un administrador DBA aún mantiene control de migración). Logging estructurado `slog` en `401`, `404` y `409` (DORA RTS 2024/1774 Art. 12). | R1, R4 | `AppRoleCannotMutateOrDeleteAuditPaymentsOrLedger`, `TestHTTPPaymentFlowIdempotencyAndAntiBOLA` |
| **T-07** | **Information Disclosure** *(BOLA/IDOR)* | Acceso a pagos ajenos, débito/abono a cuentas de otro comercio o abono al UUID predecible de `SYSTEM_TREASURY`. | A2 | ✅ Implementado | Consulta `FOR UPDATE` filtrada por `merchant_id` y `account_type <> 'SYSTEM_TREASURY'` + **claves ajenas compuestas** `(account_id, merchant_id)` en PostgreSQL + respuesta uniforme `404`. | R1 | `TenantOwnershipAndTreasuryRejection`, `CompositeForeignKeyBlocksCrossTenantInsertAtDBLayer`, `TestHTTPPaymentFlowIdempotencyAndAntiBOLA` |
| **T-08** | **Information Disclosure** | Fuga de secretos en Git, contexto Docker, argumentos `ps` o tránsito en claro HTTP. | A4 | 🟡 Parcial (local/CI/SDK listos; OIDC Azure y GitHub App en Sem. 5–12) | Hook local **Betterleaks v2.0.3** (fail-closed en código 1 y 2), `.dockerignore`, eliminación de `--token` en CLI, HTTPS obligatorio en SDK fuera de loopback y runbook de revocación. *(Nota: la GitHub App futura usa tokens de instalación efímeros de 1 h, pero mantiene una clave privada persistente custodiada).* | R1, R2, R3 | CI `security-and-container`, `TestSDKEnforcesHTTPSOutsideLoopback` |
| **T-09** | **Information Disclosure** | Movimiento lateral o exfiltración desde PostgreSQL/API hacia internet. | A1, A4 | 📋 Planificado (Sem. 7–10) | `NetworkPolicy` `Default Deny` sobre **Cilium/Calico** + **Vault Agent Injector** (`revokeOnShutdown: true` + TTL corto; requiere recarga de credenciales en caliente planificada para Sem. 9–10). | R4 | Test #3 y Test #6 |
| **T-10** | **Denial of Service** | Payloads enormes, bloqueos largos en PostgreSQL, OOM en listado de auditoría o pérdida total de BD. | A6 | 🟡 Parcial (HTTP/BD/paginación implementados; K8s/backups en Sem. 7–10) | `http.Server` timeouts, `MaxBytesReader` (1 MiB → `413`), timeouts de contexto HTTP + `lock_timeout` (3 s) y `statement_timeout` (5 s) en `pgxpool`, paginación acotada (`max 200`) en `/v1/audit-events`. Límites K8s y backup/restauración (DORA Art. 12) en Sem. 7–10. | R1, R4 | `AuditEventsPaginationAndMetadataIsolation`, `TestHTTPPaymentFlowIdempotencyAndAntiBOLA`, Test #7 |
| **T-11** | **Elevation of Privilege** | Contenedor `privileged`, usuario `root`, shell disponible o escape de contenedor. | A5 | 🟡 Parcial (contenedor listo; Kyverno/Falco en Sem. 7–10) | Imagen **`gcr.io/distroless/static-debian13:nonroot`** (UID 65532, sin shell, `read_only`, `cap_drop: ALL`). Kyverno `ValidatingPolicy` y **Falco eBPF** (con pod canario) en Sem. 7–10. | R1, R4 | CI `docker build` + Test #2 y Test #4 |
| **T-12** | **Seguimiento de exposición en cadena de suministro** *(Gestión de vulnerabilidades)* | Una librería de la app o de la plataforma (ArgoCD/Grafana/Vault/Trivy) publica una vulnerabilidad tras el despliegue. | A3, A5 | 🟡 Parcial (`govulncheck` en CI R1; `watch`/`assess` en Sem. 13–14) | `govulncheck` obligatorio en CI (0 CVEs alcanzables en Sem. 1–2). A futuro: `CronJob` en K8s ejecutando `aegispay-sec-engine watch` vía OSV → corroboración de alias/afectación → KEV/EPSS, seguido de evaluación `assess` y revisión humana `report` (DORA/CRA). | R1, R4, R5 | CI `govulncheck` + Fixtures + Test #8 |

---

## 4. Exclusiones conscientes del alcance de laboratorio

* No se procesan tarjetas reales ni PANs (solo cuentas ficticias y datos sintéticos).
* No se implementa redundancia multirregión activa-activa en Azure para controlar costes del laboratorio; la resiliencia DORA Art. 12 se acreditará mediante backup, destrucción controlada, restauración con `ReconcileLedger` y medición real de RTO/RPO.
