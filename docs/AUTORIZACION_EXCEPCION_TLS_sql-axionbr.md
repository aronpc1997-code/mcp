# Registro de autorización — Excepción TLS del perfil `sql-axionbr`

> **Estado: RETIRADA (13/12/2026, 22:38).** Se activó a las 22:37 para una prueba con aprobación VERBAL del
> encargado. TLS y autenticación funcionaron, pero el conector rechazó el login `apl_axion_br` porque es
> `db_owner` de `BG_AXIONBR` (tiene INSERT, UPDATE, DELETE, ALTER y EXECUTE). Se retiró la excepción para no
> seguir enviando credenciales de una cuenta privilegiada por un canal sin identidad verificada.
> Para reintentar hacen falta: un login dedicado de solo lectura (DBA), una referencia escrita de autorización
> y la confirmación independiente del ambiente DEV.
>
> La normativa y las políticas internas aplicables deben validarse con Seguridad de la Información y
> Cumplimiento. Este documento presenta información técnica y opciones; no es una conclusión de riesgo.

## 1. Solicitud

| Campo | Valor |
|---|---|
| Solicitante (rol) | Tecnología – Squad de Evaluación |
| Herramienta | Blue Demon MCP v0.11.0, módulo Bases de datos (solo lectura, nivel `metadata`) |
| Perfil | `sql-axionbr` |
| Servidor | `172.26.61.37`, puerto `4433` (DNS inverso: `TGYEWTNEXDB01`) |
| Base de datos | `BG_AXIONBR` (esquema `dbo`) |
| Login SQL | Login dedicado del perfil (sin cambios de permisos ni de contraseña) |
| Ambiente declarado | DEV — **[PENDIENTE] confirmación independiente del DBA o de Infraestructura** |

**Nota de alcance:** el mismo servidor aloja otras bases (por ejemplo `POC_MCD`). La excepción se aplica
solo a las conexiones del perfil `sql-axionbr`, pero reduce la verificación de identidad del servidor completo
para ese perfil.

## 2. Motivo

El servidor presenta el certificado `CN=SSL_Self_Signed_Fallback` (autofirmado, sin SAN, sin EKU, huella
`A7E47691BDC65016B2886D414947386FB1FFE738`), que Windows no reconoce como confiable y que no coincide con la
IP. Con validación estricta la conexión falla (SQLSTATE 08001, código -2146893019).

**Corrección definitiva (recomendada):** el DBA instala un certificado emitido por la CA interna con SAN que
contenga la IP o el nombre DNS del servidor. La excepción es temporal hasta esa corrección.

## 3. Excepción solicitada

| Campo | Valor |
|---|---|
| Modo | `trust_server_certificate` (único disponible con ODBC Driver 17 instalado) |
| Cifrado | `Encrypt=yes` obligatorio (se mantiene) |
| Verificación de identidad del servidor | **Desactivada** para este perfil |
| Alcance | Solo el perfil `sql-axionbr`; no global; otros perfiles siguen estrictos |
| Ambientes permitidos por el software | Solo DEV (CERT y PROD bloqueados por diseño) |
| Duración máxima | **7 días** desde `approved_at` (límite técnico) |
| Vencimiento | Reversión automática a validación estricta en la siguiente llamada |
| Nivel de acceso | `metadata` (sin lectura de filas) |

Alternativa sin pérdida de verificación: modo `pinned` (fija el certificado exacto, hasta 30 días, DEV/CERT).
Requiere instalar ODBC Driver 18.1+ (cambio de software que necesita su propia autorización) y falla si el
servidor regenera el certificado autofirmado al reiniciarse.

## 4. Riesgo de identidad no verificada

- Con `TrustServerCertificate=yes` el canal está cifrado, pero el cliente **no comprueba con qué servidor
  habla**. Un equipo en la ruta de red que suplante `172.26.61.37:4433` podría recibir el login y la
  contraseña del perfil y devolver metadatos falsos.
- Impacto acotado por: login dedicado de solo lectura (identidades con escritura se rechazan), nivel
  `metadata`, plazo máximo de 7 días, auditoría por llamada (`tls_mode`) y bitácora de alta/baja/vencimiento.
- Mitigación posterior: cambio de contraseña del login por el DBA al finalizar la excepción.
- Riesgo residual a evaluar por Seguridad de la Información: exposición de metadatos de una base corporativa
  a ChatGPT y Claude por un canal sin identidad verificada.

## 5. Aprobación (completar solo con datos reales)

| Campo | Valor |
|---|---|
| Referencia de autorización (ticket/correo) | `VERBAL-ENCARGADO-20261213`: aprobación verbal del encargado del proyecto en la sesión de trabajo del 13/12/2026. **Sin respaldo escrito**; pendiente ticket o correo |
| Rol que autoriza | Encargado del proyecto Blue Demon (no es aprobación de Seguridad de la Información) |
| Confirmación de ambiente DEV (fuente) | Declarada por el encargado. **Sin confirmación independiente** del DBA ni de Infraestructura |
| Fecha de aprobación (`approved_at`) | 2026-12-13 |
| Fecha de vencimiento (`expires_at`, ≤ 7 días) | 2026-12-14 (prueba de comportamiento de un día) |
| Aceptación expresa del riesgo de identidad no verificada | Aceptada por el encargado para la prueba, tras recibir la explicación del riesgo |
| Alcance de la prueba | Solo metadatos (`db_health_check`, `db_list_objects`); sin lectura de filas |

## 6. Activación (solo con la sección 5 completa)

Panel → Bases de datos → `sql-axionbr` → botón **TLS**: modo `trust_server_certificate`, motivo, referencia,
rol, fechas y frase `EXCEPCION-TLS-sql-axionbr`. Queda registro en
`%LOCALAPPDATA%\BlueDemon\databases\tls_exceptions.jsonl`.

Verificación: `db_health_check` autenticado y una consulta de metadatos autorizada desde ChatGPT y desde
Claude. Hasta entonces la integración no se declara operativa.

## 7. Rollback

1. Panel → `sql-axionbr` → **TLS** → Retirar (o esperar `expires_at`): vuelve a estricto sin reinicio.
2. Solicitar al DBA el cambio de contraseña del login del perfil.
3. Revisar `tls_exceptions.jsonl` y `audit.jsonl` para el informe de cierre.
