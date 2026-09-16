# Flujo de solicitudes de gastos — quién hace qué

Documento de referencia para el prototipo (PoC). Se usan **nombres de usuario** en pantalla (Submitted By, Assigned Reviewer, Reviewed By).  
Umbral de escalamiento a finanzas: **USD 1 000**.  
Datos de demostración: `python scripts/seed_demo_data.py --fresh`

## Personas del sistema

| Rol | Nombre de usuario | Uso en el flujo |
|-----|-------------------|----------------|
| Empleado | **Clayton** | Envía el escenario A (USD 500, Operaciones) |
| Empleado | **Employee** | Envía los escenarios B y C (Marketing) |
| Jefe de línea | **Solomon** | Revisor asignado y aprobador final de Clayton |
| Jefe de línea | **Line** | Revisor asignado de Employee; escala o rechaza |
| Gerente de finanzas | **Doesntmatter** | Aprobación final del escenario B (≥ USD 1 000) |
| Administrador | **Solomon Panganai** | Organización, auditoría, configuración (no aprueba gastos) |

Los empleados (**Clayton**, **Employee**) inician sesión sin MFA.  
**Solomon**, **Line**, **Doesntmatter** y **Solomon Panganai** usan código MFA por correo.

---

## Campos visibles en «Expense Details»

| Campo en pantalla | Escenario A | Escenario B | Escenario C |
|-------------------|-------------|-------------|-------------|
| **Submitted By** | Clayton | Employee | Employee |
| **Assigned Reviewer** | Solomon (Line Manager) | Line (Line Manager) | Line (Line Manager) |
| **Reviewed By** | Solomon (Line Manager) | Doesntmatter (Finance Manager) | Line (Line Manager) |
| **Status** | Approved | Approved | Rejected |
| **Amount** | USD 500.00 | USD 1 500.00 | USD 800.00 |
| **Project** | Operations — Client Visits | Marketing — Events & Campaigns | Marketing — Events & Campaigns |

**Figuras de la tesis:** 4.11 (A), 4.12 (B), 4.13 (C) — capturas en `docs/images/figure-4-11-scenario-a.png`, etc.

---

## Flujo general

```mermaid
flowchart LR
    subgraph empleado [Empleado]
        E1[Clayton o Employee<br/>crea solicitud]
        E2[Estado: pendiente]
    end
    subgraph jefe [Jefe de línea]
        L1[Solomon o Line<br/>revisa]
        L2{Monto}
    end
    subgraph finanzas [Finanzas]
        F1[Doesntmatter<br/>aprobación final]
    end
    E1 --> E2 --> L1 --> L2
    L2 -->|&lt; USD 1 000 aprobar| A[aprobado]
    L2 -->|rechazar| R[rechazado]
    L2 -->|≥ USD 1 000 aprobar| F1 --> A
```

**Asignación:** Clayton → Solomon (Operations); Employee → Line (Marketing).

---

## Escenario A — Figura 4.11

**Título:** *PoC Scenario A — client visit supplies*

| Paso | Usuario | Acción |
|------|---------|--------|
| 1 | **Clayton** | Envía USD 500 (29 may 2026) |
| 2 | **Solomon** | MFA → Aprueba (aprobación final, sin finanzas) |

**Comentarios en pantalla:** «Approved by Solomon (line manager). Final approval — no finance escalation.»

```
Clayton ──envía──► [pendiente] ──aprueba──► Solomon ──► APPROVED
```

---

## Escenario B — Figura 4.12

**Título:** *PoC Scenario B — conference travel*

| Paso | Usuario | Acción |
|------|---------|--------|
| 1 | **Employee** | Envía USD 1 500 |
| 2 | **Line** | MFA → Aprueba (escala a finanzas; sigue pendiente para FM) |
| 3 | **Doesntmatter** | MFA → Aprueba (estado final approved) |

**Comentarios:** Line escaló; **Reviewed By** = Doesntmatter (Finance Manager).

```
Employee ──envía──► Line ──escala──► Doesntmatter ──► APPROVED
```

---

## Escenario C — Figura 4.13

**Título:** *PoC Scenario C — unsupported software licence*

| Paso | Usuario | Acción |
|------|---------|--------|
| 1 | **Employee** | Envía USD 800 |
| 2 | **Line** | MFA → Rechaza con comentario |

**Comentarios:** «Rejected by Line (line manager): unsupported software licence.»

```
Employee ──envía──► Line ──rechaza──► REJECTED
```

---

## Resumen — tres escenarios

| Escenario | Monto | Enviado por | Revisado por | Estado |
|-----------|-------|-------------|--------------|--------|
| A | USD 500 | Clayton | Solomon | approved |
| B | USD 1 500 | Employee | Line → Doesntmatter | approved |
| C | USD 800 | Employee | Line | rejected |

---

## Solicitudes adicionales (pendientes)

| Título | Enviado por | Revisor asignado | Estado |
|--------|-------------|------------------|--------|
| Clayton — printer toner (pending) | Clayton | Solomon | pending |
| Employee — team lunch (pending) | Employee | Line | pending |

---

## Roles y permisos

| Rol | Usuario | Puede |
|-----|---------|--------|
| Empleado | Clayton, Employee | Crear; ver propias; **editar** solo si pending |
| Jefe de línea | Solomon, Line | Aprobar, escalar (≥ umbral), rechazar |
| Finanzas | Doesntmatter | Aprobación final tras escalamiento |
| Administrador | Solomon Panganai | Usuarios, organización, auditoría — **no** aprueba gastos |

---

## Regenerar documentación

```powershell
python scripts\seed_demo_data.py --fresh
python scripts\generate_chapters_4_6_docx.py
```

- Guía en inglés: [EXPENSE_SCENARIO_GUIDE.md](EXPENSE_SCENARIO_GUIDE.md)
- Cuentas: [README.md](README.md)
