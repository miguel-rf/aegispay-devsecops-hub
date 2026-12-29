# Threat Model (STRIDE) — Ecosistema AegisPay

**Versión:** 1.0 (Semana 1 — Base viva, actualizable en cada fase)  
**Metodología:** STRIDE (*Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege*) + OWASP API Security Top 10 / OWASP CI/CD Top 10.

---

## 1. Activos críticos a proteger

| ID | Activo | Impacto si se compromete |
| :---: | :--- | :--- |
| **A1** | **Integridad del ledger financiero** (cuentas, débitos/créditos, pagos) | Doble cobro, saldos inconsistentes, fraude financiero, incidente grave DORA. |
| **A2** | **Identidad y aislamiento por comercio (`merchant_id`)** | Un comercio lee o ejecuta pagos de otro comercio (BOLA/IDOR — OWASP API1:2023). |
| **A3** | **Cadena de suministro de software** (código, workflows CI/CD, imágenes, `aegispay-cli`) | Ejecución de código malicioso en producción o distribución troyanizada a clientes (CRA). |
| **A4** | **Credenciales y secretos** (JWT signing key, credenciales BD, acceso Azure/GitHub) | Acceso persistente no autorizado a datos, infraestructura o repositorios. |
| **A5** | **Plano de control Cloud y Kubernetes** (Azure VNet/NSG/Key Vault, clúster K8s) | Exposición pública de datos, escape de contenedores, movimiento lateral. |
| **A6** | **Disponibilidad y recuperabilidad de datos** | Interrupción del servicio de pagos y pérdida de registros contables (DORA Art. 12). |

---

## 2. Fronteras de confianza (*Trust Boundaries*)

```mermaid
flowchart TB
    EXT["Entorno no confiable\nInternet / Comercios / Repos externos GitHub"]

    subgraph TB1["Frontera 1: Estacion de desarrollo"]
        DEV["Dev / Codespace\npre-commit Betterleaks"]
    end

    subgraph TB2["Frontera 2: Cadena de suministro CI/CD"]
        CI["GitHub Actions + harden-runner\nSemgrep / govulncheck / Trivy / Cosign / attest"]
    end

    subgraph TB3["Frontera 3: Plataforma Cloud & Kubernetes"]
        ADM["Kyverno 1.20.1+\nAdmission Control Fulcio v2"]
        API["aegispay-api (distroless)\nJWT + Anti-BOLA + Idempotencia"]
        VAULT["OpenBao/Vault\nCredenciales dinamicas por Pod"]
        PG["PostgreSQL\nLedger ACID + Audit Events"]
        FALCO["Falco eBPF\nDeteccion runtime"]
    end

    EXT -->|HTTPS + JWT| API
    DEV -->|git push| CI
    CI -->|Imagen firmada + PR GitOps App| ADM
    ADM --> API
    VAULT -.->|Credencial efimera| API
    API -->|TLS / NetworkPolicy 5432| PG
    FALCO -.-> API
```

---

## 3. Matriz de amenazas STRIDE y controles de mitigación

| ID | Categoría STRIDE | Escenario de amenaza concreto | Activo | Control de mitigación en AegisPay | Repo | Verificación |
| :---: | :--- | :--- | :---: | :--- | :---: | :--- |
| **T-01** | **Spoofing** *(Confused Deputy)* | Un atacante invoca nuestro *reusable workflow* público (Repo 2) desde su propio repo malicioso y obtiene una firma Cosign con el `subject` del Repo 2. | A3 | `ImageValidatingPolicy` de Kyverno 1.20.1+ valida **extensiones Fulcio v2** (`sourceRepositoryURI` y `sourceRepositoryRef`), no solo el signer workflow. | R2, R4 | Test #1 |
| **T-02** | **Spoofing** | Uso de un JWT firmado con algoritmo `none`, secreto débil o suplantación de otro comercio. | A2 | Validación estricta de algoritmo permitido (`HS256`/`EdDSA`), expiración, `iss`/`aud` y extracción de `merchant_id` exclusivamente desde el claim verificado. | R1 | Tests unitarios `auth` |
| **T-03** | **Tampering** | Manipulación de pagos o cobros duplicados por fallo de red tras confirmar en BD (*retry storm*). | A1 | `Idempotency-Key` única por comercio + transacción ACID + validación de hash de petición + importes `int64` en céntimos + invariante de doble partida (`SUM == 0`). | R1 | Test #5 (`go test -race`) |
| **T-04** | **Tampering** | Modificación manual en el portal de Azure (*drift*) abriendo puerto 22/3389 o haciendo público un Storage Account. | A5 | Capa preventiva **Azure Policy `Deny`** (Storage público / regiones) + Capa reactiva **Event Grid → Azure Function Python idempotente** (NSG drift). | R3 | Tests `pytest` + demo Azure |
| **T-05** | **Tampering** | Compromiso de una GitHub Action de terceros que modifica el build o exfiltra tokens durante el pipeline. | A3, A4 | Todas las Actions fijadas por **SHA de 40 caracteres**, `permissions: {}` por defecto y **StepSecurity `harden-runner`** controlando egress. | R2 | Auditoría CI + OpenSSF Scorecard |
| **T-06** | **Repudiation** | Un comercio o administrador niega haber ejecutado un pago o modificado un recurso crítico. | A1, A5 | Tabla append-only `audit_events` en PostgreSQL (actor, acción, recurso, `idempotency_key`, timestamp UTC) + Azure Activity Logs + logs en Loki. | R1, R3, R4 | Tests `ledger` + Grafana/Loki |
| **T-07** | **Information Disclosure** *(BOLA/IDOR)* | El Comercio A solicita `GET /v1/payments/{id}` usando un UUID perteneciente al Comercio B. | A2 | Toda consulta filtra obligatoriamente por `merchant_id` del token autenticado (devolviendo `404` sin filtrar existencia) + regla custom Semgrep. | R1, R2 | Test `TestPaymentBOLA` |
| **T-08** | **Information Disclosure** | Fuga accidental de una clave privada o secreto en un commit o imagen Docker. | A4 | Hook local `pre-commit` con **Betterleaks** (frena antes del push) + escaneo en PR + runbook de revocación + cero claves estáticas en CI (Entra ID OIDC y GitHub App 1h). | R1, R2, R3 | Demo leak + runbook |
| **T-09** | **Information Disclosure** | Compromiso de un pod de BD o API que intenta exfiltrar datos hacia un servidor C2 en internet. | A1, A4 | `NetworkPolicy` `Default Deny` (Ingress + Egress) ejecutada realmente sobre **Cilium/Calico** (no `kindnet`) + credenciales dinámicas por pod vía **Vault Agent Injector** (`revokeOnShutdown: true` + TTL corto). | R4 | Test #3 y Test #6 |
| **T-10** | **Denial of Service** | Peticiones masivas con payloads enormes, timeouts infinitos o pérdida total de la base de datos. | A6 | Límites estrictos en `http.Server` (`ReadHeaderTimeout`, `MaxBytesReader`, timeouts de contexto), límites CPU/RAM en K8s, y backup/restauración automatizada de PostgreSQL (DORA Art. 12). | R1, R4 | Test #7 (RTO/RPO medidos) |
| **T-11** | **Elevation of Privilege** | Despliegue de un contenedor `privileged`, corriendo como `root` o montando `hostPath` para escapar al nodo. | A5 | Imagen `distroless/static:nonroot` sin shell + Kyverno `ValidatingPolicy` (CEL Restricted) + **Falco (eBPF)** detectando anomalías en runtime (validado mediante pod canario). | R1, R4 | Test #2 y Test #4 |
| **T-12** | **Supply Chain Blindspot** | Una librería de la app o de la plataforma (ArgoCD/Grafana/Vault/Trivy) entra en CISA KEV meses después del despliegue. | A3, A5 | `CronJob` en K8s (monitorizado externamente) ejecutando `aegispay-sec-engine watch` vía **OSV → alias/related → KEV/EPSS**, seguido de flujo `assess` y `report` (DORA/CRA) con revisión humana. | R4, R5 | Fixtures + Test #8 |

---

## 4. Exclusiones conscientes del alcance de laboratorio

* No se procesan tarjetas reales ni PANs (fuera de alcance PCI-DSS real; solo cuentas ficticias sintéticas).
* No se simula redundancia multirregión activa-activa en Azure para mantener el coste del laboratorio controlado; la resiliencia DORA Art. 12 se valida mediante backup, destrucción simulada, restauración y verificación de invariantes contables.
