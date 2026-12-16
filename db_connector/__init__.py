"""Blue Demon Database Connector: perfiles de bases de datos administrados desde el panel y consultas controladas.

Capas:
- profiles.py: perfiles de conexión (sin secretos), validación estricta y fail-closed.
- secrets.py: contraseñas en el Administrador de credenciales de Windows (espacio BlueDemon-DB, separado del MCP).
- query.py: consultas estructuradas (sin SQL en texto) y validación de consultas registradas; formato de resultados.
- adapters/: adaptadores por motor (SQL Server reutiliza sql_metadata.py sin modificarlo).
- service.py: reglas de perfil, niveles, límites y auditoría; lo usan las herramientas db_* de server.py.

Nada de esto se registra en el MCP sin BD_ENABLE_DATABASES=1. La conexión SQL existente (sql_policy.json,
herramientas sql_*) no se usa ni se modifica.
"""
DB_ENV = "BD_ENABLE_DATABASES"
