"""Pruebas del módulo de metadatos SQL con una conexión ODBC simulada (sin red ni SQL Server real)."""
import asyncio
import json
import os
import re
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

import azure_devops as azdo
import server as server_module
import sql_metadata as sqlm
from mcp import Client

SERVER = {"alias": "buro-dev", "server": "sqlsintetico01.ejemplo.local\\INST1", "databases": ("BG_BURO_RESP",),
          "schemas": ("dbo", "buro"), "environment": "desarrollo"}
POLICY = sqlm.SqlPolicy({"buro-dev": SERVER}, tools=sqlm.TOOLS, jobs_enabled=True)
DATE = datetime(2025, 1, 2, 3, 4, 5)
SP_TEXT = """CREATE PROCEDURE dbo.buro_consulta_datos_inf_p @p_identificacion varchar(13), @p_resultado int OUTPUT
AS
BEGIN
  SET NOCOUNT ON; SET XACT_ABORT ON;
  -- comentario: UPDATE dbo.NoEsReal SET x = 1
  DECLARE @pwd varchar(20) = 'x'; -- password = SuperSecreta123
  BEGIN TRY
    BEGIN TRAN
      INSERT INTO dbo.buro_log (fecha) VALUES (GETDATE());
      UPDATE b SET b.estado = 'P' FROM dbo.buro_deudor b WITH (NOLOCK) WHERE b.id = 1;
      UPDATE dbo.buro_control SET estado = 'X';
      DELETE FROM #tmp_resultados;
      MERGE INTO dbo.buro_score AS t USING dbo.buro_stage AS s ON t.id = s.id WHEN MATCHED THEN UPDATE SET t.v = s.v;
      SELECT d.* FROM dbo.buro_deudor d JOIN BG_OTRA.dbo.clientes c ON c.id = d.id;
      EXEC dbo.BURO_ControlProcesosArchivos @p = 1;
      DECLARE @sql nvarchar(max) = N'SELECT * FROM dbo.dinamica';
      EXEC sp_executesql @sql;
    COMMIT TRAN
  END TRY
  BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRAN;
    THROW;
  END CATCH
END"""


def tag(sql):
    m = re.match(r"/\* q:(\w+) \*/", sql)
    return m.group(1) if m else None


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rows = []

    def execute(self, sql, *params):
        self.conn.executed.append((sql, params))
        if self.conn.error_on and tag(sql) in self.conn.error_on:
            raise self.conn.error_on[tag(sql)]
        handler = self.conn.responses.get(tag(sql))
        if handler is None:
            raise AssertionError(f"Consulta inesperada: {sql[:60]}")
        self.rows = handler(params) if callable(handler) else handler

    def fetchmany(self, n):
        return self.rows[:n]

    def close(self):
        pass


class FakeConnection:
    def __init__(self, responses, error_on=None):
        self.responses = responses
        self.error_on = error_on or {}
        self.executed = []
        self.closed = False
        self.rolled_back = False
        self.timeout = None

    def cursor(self):
        return FakeCursor(self)

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


class FakeOdbcError(Exception):
    """Imita pyodbc.Error: args = (SQLSTATE, mensaje del driver)."""


def objects(*rows):
    """rows: (id, schema, name, type, encrypted)"""
    def handler(params):
        name = params[0]
        return [(i, s, n, t, DATE, DATE, enc) for i, s, n, t, enc in rows if n.casefold() == name.casefold()
                and t in params[1:] and s in params[1:]]
    return handler


def base_responses(**overrides):
    responses = {
        "privileges": [(0, 0, 0, 0, 0, 0, 0, 0, 0, 1)],
        "server": [("15.0.4000.5", "Developer Edition (64-bit)", "BG_BURO_RESP", "READ_WRITE")],
        "encryption": [("TRUE", "KERBEROS")],
        "databases": [("BG_BURO_RESP", "ONLINE", 1)],
        "schemas": [("buro", 3), ("dbo", 120)],
        "resolve": objects((10, "dbo", "buro_consulta_datos_inf_p", "P", 0), (11, "dbo", "sp_cifrado", "P", 1),
                           (12, "dbo", "sp_sin_permiso", "P", 0), (13, "dbo", "duplicado", "P", 0),
                           (14, "buro", "duplicado", "P", 0), (20, "dbo", "buro_deudor", "U", 0),
                           (30, "dbo", "v_buro", "V", 0), (40, "dbo", "fn_score", "FN", 0),
                           (50, "otro", "fuera_de_politica", "P", 0)),
        "definition": lambda p: [({10: SP_TEXT, 30: "CREATE VIEW dbo.v_buro AS SELECT 1 AS x",
                                   40: "CREATE FUNCTION dbo.fn_score() RETURNS int AS BEGIN RETURN 1 END"}.get(p[0]),)],
        "parameters": [(1, "@p_identificacion", "varchar", "varchar", 13, 0, 0, 0, 0, 1, 0, 0),
                       (2, "@p_resultado", "int", "int", 4, 10, 0, 1, 0, 1, 0, 0),
                       (3, "@p_nombre", "nvarchar", "nvarchar", -1, 0, 0, 0, 0, 1, 0, 0),
                       (4, "@p_monto", "decimal", "decimal", 9, 18, 2, 0, 0, 1, 0, 0),
                       (5, "@p_lista", "tt_ids", "tt_ids", -1, 0, 0, 0, 1, 1, 1, 1)],
        "dependencies": [(None, None, "dbo", "buro_log", 21, "OBJECT_OR_COLUMN", 0, 0, "U"),
                         (None, None, "dbo", "buro_deudor", 20, "OBJECT_OR_COLUMN", 0, 0, "U"),
                         (None, None, "dbo", "BURO_ControlProcesosArchivos", 15, "OBJECT_OR_COLUMN", 0, 0, "P"),
                         (None, "BG_OTRA", "dbo", "clientes", None, "OBJECT_OR_COLUMN", 0, 0, None),
                         ("LNK_HOST", "DBX", "dbo", "score", None, "OBJECT_OR_COLUMN", 0, 0, None),
                         (None, None, None, "tabla_x", None, "OBJECT_OR_COLUMN", 1, 0, None)],
        "referenced_by": [("dbo", "pr_buro_control_generacion", "P")],
        "list_objects": lambda p: [("dbo", f"buro_sp_{i}", "P", DATE, DATE, 3) for i in range(3)][p[-2]:p[-2] + p[-1]],
        "columns": [(1, "id", "int", 4, 10, 0, 0, 1, 0, None, None),
                    (2, "identificacion", "varchar", 13, 0, 0, 0, 0, 0, None, "Modern_Spanish_CI_AS"),
                    (3, "estado", "char", 1, 0, 0, 1, 0, 0, "('P')", "Modern_Spanish_CI_AS")],
        "indexes": [("PK_buro_deudor", "CLUSTERED", 1, 1, 0, 1, 0, "id", None),
                    ("IX_ident", "NONCLUSTERED", 0, 0, 0, 1, 0, "identificacion", None),
                    ("IX_ident", "NONCLUSTERED", 0, 0, 0, 0, 1, "estado", None)],
        "foreign_keys": [("FK_deudor_ctrl", "estado", "dbo", "buro_control", "estado", "NO_ACTION", "NO_ACTION", 0)],
        "checks": [("CK_estado", "([estado]='P' OR [estado]='X')", 0)],
        "jobs": [("BURO carga diaria", 1, 1, "Paso 1", "TSQL", "BG_BURO_RESP")],
    }
    responses.update(overrides)
    return responses


class Harness:
    def __init__(self, responses=None, error_on=None, connect_error=None, policy=POLICY):
        self.connections = []
        self.strings = []
        self.audit_dir = Path(tempfile.mkdtemp())

        def connect(conn_str, timeout):
            self.strings.append(conn_str)
            if connect_error:
                raise connect_error
            conn = FakeConnection(responses or base_responses(), error_on)
            self.connections.append(conn)
            return conn
        self.client = sqlm.SqlMetadataClient(policy, connect=connect, driver="ODBC Driver 17 for SQL Server",
                                             audit_dir=self.audit_dir)

    def audit(self):
        f = self.audit_dir / "audit.jsonl"
        return [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines()] if f.exists() else []


class ConnectionTests(unittest.TestCase):
    def test_health_check_and_secure_connection_string(self):
        h = Harness()
        result = h.client.health_check()
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["least_privilege"])
        cs = h.strings[0]
        for part in ("Encrypt=yes", "TrustServerCertificate=no", "ApplicationIntent=ReadOnly", "Trusted_Connection=yes",
                     "DATABASE={BG_BURO_RESP}", "SERVER={sqlsintetico01.ejemplo.local\\INST1}"):
            self.assertIn(part, cs)
        conn = h.connections[0]
        self.assertTrue(conn.closed and conn.rolled_back)
        self.assertEqual(conn.timeout, POLICY.query_timeout)
        self.assertEqual(h.audit()[-1]["outcome"], "ok")

    def test_sql_login_credentials_missing(self):
        policy = sqlm.SqlPolicy({"buro-dev": SERVER}, authentication="sql_login")
        client = sqlm.SqlMetadataClient(policy, connect=lambda *a: FakeConnection(base_responses()), driver="d")
        with self.assertRaises(azdo.ConfigurationError) as ctx:
            client.health_check()
        self.assertIn(sqlm.SQL_PASSWORD_ENV, str(ctx.exception))

    def test_sql_login_password_not_in_errors_or_repr(self):
        secret = "Sintetic0-NoReal!"
        policy = sqlm.SqlPolicy({"buro-dev": SERVER}, authentication="sql_login")
        client = sqlm.SqlMetadataClient(policy, connect=lambda *a: (_ for _ in ()).throw(
            FakeOdbcError("28000", f"[28000] Login failed for user 'u'. (18456) PWD={secret}")), driver="d",
            credentials={"user": "u", "password": secret})
        with self.assertRaises(azdo.AuthenticationError) as ctx:
            client.health_check()
        self.assertNotIn(secret, str(ctx.exception))
        self.assertNotIn(secret, repr(client))

    def test_driver_errors_are_mapped_without_driver_text(self):
        cases = [(FakeOdbcError("28000", "Login failed for user 'BGGRUPO\\x'. (18456)"), azdo.AuthenticationError),
                 (FakeOdbcError("HYT00", "Query timeout expired (0)"), sqlm.SqlTimeoutError),
                 (FakeOdbcError("08001", "Named Pipes Provider: Could not open a connection (53)"), azdo.UpstreamError),
                 (FakeOdbcError("08001", "SSL Provider: The certificate chain was issued by an authority that is not "
                                         "trusted (-2146893019)"), azdo.UpstreamError),
                 (FakeOdbcError("42000", "The SELECT permission was denied (229)"), azdo.AuthorizationError),
                 (FakeOdbcError("42S02", "Invalid object name (208)"), azdo.UpstreamError),
                 (RuntimeError("otra cosa"), azdo.UpstreamError)]
        for err, exc in cases:
            h = Harness(connect_error=err)
            with self.assertRaises(exc, msg=err.args) as ctx:
                h.client.health_check()
            self.assertNotIn("BGGRUPO", str(ctx.exception))
            self.assertNotIn("Named Pipes", str(ctx.exception))
        self.assertIn("TLS", str(sqlm.map_driver_error(cases[3][0])))
        self.assertIn("no se desactiva", str(sqlm.map_driver_error(cases[3][0])).lower())

    def test_query_timeout_closes_connection(self):
        h = Harness(error_on={"definition": FakeOdbcError("HYT00", "Query timeout expired")})
        with self.assertRaises(sqlm.SqlTimeoutError):
            h.client.get_stored_procedure("buro_consulta_datos_inf_p")
        self.assertTrue(h.connections[0].closed)
        self.assertEqual(h.audit()[-1]["error_kind"], "timeout")

    def test_privileged_identity_refused(self):
        for row in [(1, 0, 0, 0, 0, 0, 0, 0, 0, 1), (0, 1, 0, 0, 0, 0, 0, 0, 0, 1), (0, 0, 1, 0, 0, 0, 0, 0, 0, 1),
                    (0, 0, 0, 0, 1, 0, 0, 0, 0, 1)]:
            h = Harness(base_responses(privileges=[row]))
            with self.assertRaises(azdo.AuthorizationError, msg=row):
                h.client.get_stored_procedure("buro_consulta_datos_inf_p")
            self.assertEqual([tag(s) for s, _ in h.connections[0].executed], ["privileges"])

    def test_privileged_identity_allowed_only_if_policy_says_so(self):
        policy = sqlm.SqlPolicy({"buro-dev": SERVER}, refuse_privileged_identity=False)
        h = Harness(base_responses(privileges=[(0, 1, 0, 0, 0, 0, 0, 0, 1, 1)]), policy=policy)
        result = h.client.health_check()
        self.assertFalse(result["least_privilege"])
        self.assertTrue(result["warnings"])


class AuthorizationTests(unittest.TestCase):
    def test_unauthorized_server_database_schema(self):
        h = Harness()
        with self.assertRaises(azdo.NotFoundError):
            h.client.get_stored_procedure("buro_consulta_datos_inf_p", server="otro")
        with self.assertRaises(azdo.NotFoundError):
            h.client.get_stored_procedure("buro_consulta_datos_inf_p", database="master")
        with self.assertRaises(azdo.NotFoundError):
            h.client.get_stored_procedure("buro_consulta_datos_inf_p", schema="sys")
        with self.assertRaises(azdo.NotFoundError):
            h.client.get_stored_procedure("otro.fuera_de_politica")
        self.assertEqual(h.connections, [])  # rechazado antes de conectar salvo el último (catálogo)

    def test_no_servers_configured(self):
        client = sqlm.SqlMetadataClient(sqlm.SqlPolicy({}), connect=lambda *a: None, driver="d")
        with self.assertRaises(azdo.ConfigurationError):
            client.health_check()

    def test_object_outside_policy_schema_not_found(self):
        h = Harness()
        with self.assertRaises(azdo.NotFoundError):
            h.client.get_stored_procedure("fuera_de_politica")
        sql, params = h.connections[0].executed[-1]
        self.assertEqual(tag(sql), "resolve")
        self.assertEqual(params[0], "fuera_de_politica")
        self.assertNotIn("otro", params)

    def test_injection_attempts_rejected_before_sql(self):
        h = Harness()
        for bad in ("x'; DROP TABLE t; --", "a.b.c", "srv.db.dbo.sp", "x]; EXEC('y')", "", "  ", "a/*b*/", None):
            with self.assertRaises(azdo.InvalidParameterError, msg=bad):
                h.client.get_stored_procedure(bad)
        for bad in ("%", "x'--", "a[b]"):
            with self.assertRaises(azdo.InvalidParameterError, msg=bad):
                h.client.list_stored_procedures(contains=bad)
        self.assertEqual(h.connections, [])

    def test_only_fixed_catalog_queries_are_sent(self):
        for sql in ("SELECT * FROM dbo.buro_deudor", "EXEC dbo.buro_consulta_datos_inf_p", "DELETE FROM x",
                    "/* q:definition */ SELECT OBJECT_DEFINITION(?); DROP TABLE x",
                    "/* q:privileges */ UPDATE x SET y = 1"):
            with self.assertRaises(azdo.ConfigurationError, msg=sql):
                sqlm.assert_catalog_query(sql)
        for q in (sqlm.Q_DEFINITION, sqlm.Q_LIST_OBJECTS.format(types="?, ?", schemas="?"), sqlm.Q_DATABASES.format("?")):
            sqlm.assert_catalog_query(q)

    def test_tool_disabled_by_policy(self):
        policy = sqlm.SqlPolicy({"buro-dev": SERVER}, tools=("sql_health_check",))
        h = Harness(policy=policy)
        with self.assertRaises(azdo.InvalidParameterError):
            h.client.get_stored_procedure("buro_consulta_datos_inf_p")

    def test_all_parameters_are_bound(self):
        h = Harness()
        h.client.list_stored_procedures(contains="buro_", top=2)
        sql, params = h.connections[0].executed[-1]
        self.assertNotIn("buro", sql)
        self.assertIn("%buro\\_%", params)


class ObjectTests(unittest.TestCase):
    def test_get_stored_procedure_redacts_secrets(self):
        result = Harness().client.get_stored_procedure("dbo.buro_consulta_datos_inf_p")
        self.assertEqual((result["schema"], result["name"], result["type_desc"]), ("dbo", "buro_consulta_datos_inf_p",
                                                                                  "procedure"))
        self.assertTrue(result["definition_available"])
        self.assertNotIn("SuperSecreta123", result["definition"])
        self.assertGreater(result["redactions"], 0)
        self.assertEqual(result["modified"], "2025-01-02T03:04:05+00:00")
        self.assertNotIn("object_id", result)

    def test_bracketed_and_case_insensitive_names(self):
        result = Harness().client.get_stored_procedure("[dbo].[BURO_CONSULTA_DATOS_INF_P]")
        self.assertEqual(result["name"], "buro_consulta_datos_inf_p")

    def test_missing_object(self):
        with self.assertRaises(azdo.NotFoundError):
            Harness().client.get_stored_procedure("no_existe")

    def test_ambiguous_name_requires_schema(self):
        h = Harness()
        with self.assertRaises(azdo.InvalidParameterError):
            h.client.get_stored_procedure("duplicado")
        self.assertEqual(h.client.get_stored_procedure("buro.duplicado")["schema"], "buro")

    def test_encrypted_and_no_permission_definitions(self):
        h = Harness()
        enc = h.client.get_stored_procedure("sp_cifrado")
        self.assertFalse(enc["definition_available"])
        self.assertIn("cifrada", enc["warnings"][0])
        noperm = h.client.get_stored_procedure("sp_sin_permiso")
        self.assertIn("VIEW DEFINITION", noperm["warnings"][0])

    def test_definition_size_limit(self):
        policy = sqlm.SqlPolicy({"buro-dev": SERVER}, max_definition_chars=1000)
        h = Harness(base_responses(definition=[("X" * 5000,)]), policy=policy)
        result = h.client.get_stored_procedure("buro_consulta_datos_inf_p")
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["definition"]), 1000)
        self.assertEqual(result["length_chars"], 5000)

    def test_parameters(self):
        result = Harness().client.get_sp_parameters("buro_consulta_datos_inf_p")
        p = {x["name"]: x for x in result["parameters"]}
        self.assertEqual(p["@p_identificacion"]["length"], 13)
        self.assertEqual(p["@p_resultado"]["direction"], "output")
        self.assertEqual(p["@p_nombre"]["length"], "max")
        self.assertEqual((p["@p_monto"]["precision"], p["@p_monto"]["scale"]), (18, 2))
        self.assertTrue(p["@p_lista"]["table_valued"] and p["@p_lista"]["readonly"])
        self.assertEqual([x["position"] for x in result["parameters"]], [1, 2, 3, 4, 5])
        self.assertNotIn("default", p["@p_identificacion"])

    def test_dependencies_classified(self):
        result = Harness().client.get_sp_dependencies("buro_consulta_datos_inf_p")
        self.assertEqual({d["name"] for d in result["resolved"]}, {"buro_log", "buro_deudor", "BURO_ControlProcesosArchivos"})
        self.assertEqual(result["cross_database"][0]["database"], "BG_OTRA")
        self.assertEqual(result["linked_server"][0]["server"], "LNK_HOST")
        self.assertEqual(result["unresolved"][0]["status"], "depende_del_llamador")
        self.assertEqual(result["referenced_by"][0]["name"], "pr_buro_control_generacion")
        self.assertTrue(result["dynamic_sql"])

    def test_table_schema_without_rows(self):
        h = Harness()
        result = h.client.get_table_schema("buro_deudor")
        self.assertEqual(result["primary_key"], ["id"])
        self.assertTrue(result["columns"][0]["identity"])
        ix = next(i for i in result["indexes"] if i["name"] == "IX_ident")
        self.assertEqual((ix["columns"], ix["included_columns"]), (["identificacion"], ["estado"]))
        self.assertEqual(result["foreign_keys"][0]["references"], "dbo.buro_control")
        self.assertEqual(result["check_constraints"][0]["name"], "CK_estado")
        executed = " ".join(sql for sql, _ in h.connections[0].executed)
        self.assertNotIn("buro_deudor", executed)  # el nombre va como parámetro, nunca como SELECT a la tabla

    def test_views_functions_and_listing(self):
        h = Harness()
        self.assertIn("CREATE VIEW", h.client.get_view_definition("v_buro")["definition"])
        self.assertIn("CREATE FUNCTION", h.client.get_function_definition("fn_score")["definition"])
        with self.assertRaises(azdo.NotFoundError):  # un SP no es una vista
            h.client.get_view_definition("buro_consulta_datos_inf_p")
        page = h.client.list_stored_procedures(top=2)
        self.assertEqual((len(page["items"]), page["total"], page["next_skip"]), (2, 3, 2))
        self.assertIsNone(h.client.list_stored_procedures(top=2, skip=2)["next_skip"])
        with self.assertRaises(azdo.InvalidParameterError):
            h.client.list_stored_procedures(top=10_000)

    def test_list_databases_and_schemas(self):
        h = Harness()
        dbs = h.client.list_databases()
        self.assertEqual(dbs["servers"][0]["databases"][0], {"name": "BG_BURO_RESP", "exists": True, "state": "ONLINE",
                                                             "has_access": True})
        self.assertEqual([s["name"] for s in h.client.list_schemas()["schemas"]], ["buro", "dbo"])

    def test_list_databases_reports_connection_failure(self):
        h = Harness(connect_error=FakeOdbcError("08001", "network error"))
        result = h.client.list_databases()
        self.assertIn("[upstream]", result["servers"][0]["error"])

    def test_related_jobs_metadata_only(self):
        h = Harness()
        result = h.client.get_related_jobs("BURO_ACTUALIZA_SCORECARD")
        self.assertEqual(result["jobs"][0]["job"], "BURO carga diaria")
        self.assertNotIn("command", json.dumps(result))
        self.assertIn("DATABASE={msdb}", h.strings[-1])

    def test_jobs_disabled_by_default(self):
        policy = sqlm.SqlPolicy({"buro-dev": SERVER})
        with self.assertRaises(azdo.InvalidParameterError):
            Harness(policy=policy).client.get_related_jobs("x")


class AnalysisTests(unittest.TestCase):
    def test_static_analysis(self):
        a = sqlm.analyze_sql(SP_TEXT)
        ops = {(o["operation"], o["target"]) for o in a["operations"]}
        for expected in (("INSERT", "dbo.buro_log"), ("UPDATE", "dbo.buro_control"), ("DELETE", "#tmp_resultados"),
                         ("MERGE", "dbo.buro_score"), ("SELECT", "dbo.buro_deudor"), ("SELECT", "BG_OTRA.dbo.clientes")):
            self.assertIn(expected, ops)
        self.assertNotIn(("UPDATE", "dbo.NoEsReal"), ops)  # dentro de un comentario
        self.assertNotIn(("SELECT", "dbo.dinamica"), ops)  # dentro de un literal (SQL dinámico)
        self.assertEqual(a["calls"], ["dbo.BURO_ControlProcesosArchivos"])
        self.assertTrue(a["dynamic_sql"])
        self.assertEqual(a["dynamic_sql_fragments"], 1)
        self.assertEqual((a["transactions"]["begin"], a["transactions"]["commit"], a["transactions"]["rollback"]), (1, 1, 1))
        self.assertTrue(a["transactions"]["xact_abort_on"])
        self.assertTrue(a["error_handling"]["try_catch"])
        self.assertEqual(a["error_handling"]["throw"], 1)
        cross = next(o for o in a["operations"] if o["target"] == "BG_OTRA.dbo.clientes")
        self.assertTrue(cross["cross_database"])

    def test_exec_string_is_dynamic(self):
        self.assertTrue(sqlm.analyze_sql("EXEC('SELECT 1')")["dynamic_sql"])
        self.assertTrue(sqlm.analyze_sql("DECLARE @s nvarchar(100); EXEC (@s)")["dynamic_sql"])
        self.assertFalse(sqlm.analyze_sql("EXEC dbo.otro_sp @a = 1")["dynamic_sql"])

    def test_analyze_sp_contrasts_with_catalog(self):
        result = Harness().client.analyze_sp("buro_consulta_datos_inf_p")
        log = next(o for o in result["operations"] if o["target"] == "dbo.buro_log")
        self.assertEqual(log["evidence"], "sintáctica + dependencia declarada")
        ctrl = next(o for o in result["operations"] if o["target"] == "dbo.buro_control")
        self.assertIn("solo sintáctica", ctrl["evidence"])
        self.assertIn("incompleto", result["disclaimer"])

    def test_analyze_without_definition(self):
        with self.assertRaises(azdo.AuthorizationError):
            Harness().client.analyze_sp("sp_cifrado")


class PolicyTests(unittest.TestCase):
    def load(self, data):
        path = Path(tempfile.mkdtemp()) / "sql_policy.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return sqlm.SqlPolicy.load(path)

    def test_shipped_policy_only_buro_resp_and_no_jobs(self):
        policy = sqlm.SqlPolicy.load()
        self.assertEqual(list(policy.servers), ["buro-resp"])
        entry = policy.servers["buro-resp"]
        self.assertEqual((entry["databases"], entry["schemas"]), (("BG_BURO_RESP",), ("dbo",)))
        self.assertNotIn("sql_get_related_jobs", policy.tools)
        self.assertTrue(policy.refuse_privileged_identity)

    def test_invalid_policies_fail_closed(self):
        server = {"alias": "a", "server": "host", "databases": ["BG_BURO_RESP"], "schemas": ["dbo"]}
        base = {"read_only": True, "servers": [server]}
        for bad in ({}, {**base, "read_only": False}, {**base, "trust_server_certificate": True},
                    {**base, "encrypt": False}, {**base, "authentication": "anonymous"},
                    {**base, "enabled_tools": ["sql_execute"]},
                    {**base, "servers": [{**server, "server": "host;Trusted_Connection=no"}]},
                    {**base, "servers": [{**server, "databases": ["*"]}]},
                    {**base, "servers": [{**server, "schemas": []}]},
                    {**base, "servers": [{**server, "alias": "MAYUS"}]}, {**base, "servers": [server, server]},
                    {**base, "limits": {"query_timeout_seconds": 0}}, []):
            with self.assertRaises(azdo.ConfigurationError, msg=bad):
                self.load(bad)

    def test_jobs_tool_requires_explicit_enable(self):
        server = {"alias": "a", "server": "host", "databases": ["BG_BURO_RESP"]}
        p = self.load({"read_only": True, "servers": [server], "enabled_tools": ["sql_get_related_jobs"]})
        self.assertNotIn("sql_get_related_jobs", p.tools)
        p = self.load({"read_only": True, "servers": [server], "enabled_tools": ["sql_get_related_jobs"],
                       "sql_agent_jobs": {"enabled": True}})
        self.assertIn("sql_get_related_jobs", p.tools)


class ServerTests(unittest.TestCase):
    def call(self, srv, name, args):
        async def go():
            async with Client(srv) as c:
                tools = {t.name: t for t in (await c.list_tools()).tools}
                result = await c.call_tool(name, args) if name else None
                return tools, result
        return asyncio.run(go())

    def test_sql_disabled_by_default(self):
        tools, _ = self.call(server_module.build_server(), None, {})
        self.assertFalse([t for t in tools if t.startswith("sql_")])

    def test_sql_tools_registered_read_only_and_working(self):
        h = Harness()
        with mock.patch.object(sqlm.SqlPolicy, "load", return_value=POLICY):
            srv = server_module.build_server(enable_sql=True, sql_client_provider=lambda: h.client)
        tools, result = self.call(srv, "sql_get_stored_procedure", {"name": "buro_consulta_datos_inf_p"})
        self.assertEqual({t for t in tools if t.startswith("sql_")}, set(sqlm.TOOLS))
        for name in sqlm.TOOLS:
            self.assertTrue(tools[name].annotations.read_only_hint, name)
        self.assertFalse(any(n in tools for n in ("sql_execute", "sql_query", "sql_run")))
        self.assertFalse(result.is_error)
        self.assertEqual(json.loads(result.content[0].text)["name"], "buro_consulta_datos_inf_p")
        # Las herramientas existentes siguen registradas.
        self.assertTrue({"health_check", "list_repositories", "list_files"} <= set(tools))

    def test_shipped_policy_registers_tools_without_jobs(self):
        tools, health = self.call(server_module.build_server(enable_sql=True), "health_check", {})
        self.assertIn("sql_get_stored_procedure", tools)
        self.assertNotIn("sql_get_related_jobs", tools)
        self.assertTrue(json.loads(health.content[0].text)["sql_enabled"])


if __name__ == "__main__":
    unittest.main()
