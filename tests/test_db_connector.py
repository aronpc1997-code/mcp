"""Blue Demon Database Connector: perfiles, consultas controladas, adaptador SQL Server simulado, servicio, herramientas
MCP y sección del panel. Sin red ni servidores reales: las conexiones son simuladas y los datos son sintéticos."""
import base64
import hashlib
import json
import shutil
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import server as server_module
from azure_devops import (AuthorizationError, ConfigurationError, InvalidParameterError, NotFoundError,
                          RateLimitError, UpstreamError)
from control_center import databases as dbadmin
from db_connector import profiles as prof, query as dbq, secrets as sec
from db_connector.adapters.sqlserver import SqlServerAdapter, TlsError, classify_tls
from db_connector.service import DatabaseService
from tests.test_control_center import HttpCase
from tests.test_server import WRITE_WORDS, call, list_tool_names, payload, run

PASSWORD = "Sintetica 123!"  # con espacio: las contraseñas SQL pueden tenerlos
DRIVER17 = "ODBC Driver 17 for SQL Server"
DRIVER18 = "ODBC Driver 18 for SQL Server"


def base_profile(**over):
    p = {"id": "dev-demo", "name": "Demo DEV", "environment": "DEV", "host": "sqldev.ejemplo.local", "port": 1433,
         "databases": ["DemoDB"], "schemas": ["dbo"], "authentication": "sql_login", "user": "bd_lector",
         "enabled": True, "tiers": ["metadata", "named_queries", "structured_query"], "objects": ["dbo.Productos"],
         "named_queries": [{"name": "productos_por_categoria", "description": "Productos de una categoría",
                            "sql": "SELECT TOP (50) Codigo, Descripcion FROM dbo.Productos WHERE Categoria = ?",
                            "params": [{"name": "categoria", "type": "string"}]}]}
    p.update(over)
    return p


# --------------------------------------------------------------------- perfiles

class ProfileValidationTests(unittest.TestCase):
    def test_valid_profile_is_normalized(self):
        p = prof.validate_profile(base_profile())
        self.assertEqual(p["engine"], "sqlserver")
        self.assertEqual(p["limits"]["max_rows"], 50)
        self.assertEqual(prof.server_string(p), "sqldev.ejemplo.local,1433")
        self.assertEqual(p["named_queries"][0]["database"], "DemoDB")

    def test_tls_cannot_be_disabled_and_secrets_not_accepted(self):
        for extra in ({"trust_server_certificate": True}, {"encrypt": False}, {"password": "x"},
                      {"tls": {"trust_server_certificate": True}}, {"server_certificate": "c:/x.cer"},
                      {"connection_string": "Server=x"}):
            with self.assertRaises(ConfigurationError, msg=extra):
                prof.validate_profile(base_profile(**extra))

    def test_explicit_scope_and_known_keys(self):
        bad = [{"databases": ["*"]}, {"databases": []}, {"schemas": ["db*"]}, {"unknown": 1}, {"id": "Mayus"},
               {"environment": "QA"}, {"host": "sql;drop"}, {"port": 70000}, {"authentication": "sql_login", "user": None},
               {"objects": ["otro.Tabla"]}, {"objects": []}, {"tiers": ["named_queries"]}, {"engine": "oracle"},
               {"limits": {"max_rows": 5000}}, {"limits": {"x": 1}}]
        for over in bad:
            with self.assertRaises(ConfigurationError, msg=over):
                prof.validate_profile(base_profile(**over))

    def test_prod_is_metadata_only(self):
        with self.assertRaises(ConfigurationError):
            prof.validate_profile(base_profile(environment="PROD"))
        p = prof.validate_profile(base_profile(environment="PROD", tiers=["metadata"]))
        self.assertEqual(p["tiers"], ["metadata"])

    def test_windows_integrated_drops_user(self):
        p = prof.validate_profile(base_profile(authentication="windows_integrated", user="x"))
        self.assertIsNone(p["user"])

    def test_named_query_text_rules(self):
        bad_sql = ["DELETE FROM dbo.Productos WHERE Id = ?", "SELECT 1; DROP TABLE x", "EXEC dbo.sp_x ?",
                   "SELECT * INTO #t FROM dbo.Productos WHERE a = ?", "UPDATE dbo.Productos SET a = ?",
                   "SELECT * FROM OPENROWSET('x') WHERE a = ?", "DECLARE @a int SELECT ?",
                   "SELECT * FROM dbo.Productos", "WITH x AS (SELECT 1 a) DELETE FROM x WHERE a = ?"]
        for sql in bad_sql:
            q = [{"name": "q", "sql": sql, "params": [{"name": "a", "type": "int"}]}]
            with self.assertRaises(ConfigurationError, msg=sql):
                prof.validate_profile(base_profile(named_queries=q))
        ok = [{"name": "q", "sql": "-- comentario; con punto y coma\nSELECT 'texto; ?' AS t, a FROM dbo.Productos WHERE a = ?;",
               "params": [{"name": "a", "type": "int"}]}]
        prof.validate_profile(base_profile(named_queries=ok))

    def test_document_and_resolution(self):
        doc = prof.validate_document({"version": 1, "default_profile": "dev-demo", "profiles": [
            base_profile(), base_profile(id="cert-demo", environment="CERT", enabled=False)]})
        p, db = prof.resolve(doc, None, None)
        self.assertEqual((p["id"], db), ("dev-demo", "DemoDB"))
        with self.assertRaises(NotFoundError):
            prof.resolve(doc, "cert-demo", None)
        self.assertEqual(prof.resolve(doc, "cert-demo", None, allow_disabled=True)[0]["id"], "cert-demo")
        with self.assertRaises(NotFoundError):
            prof.resolve(doc, "dev-demo", "OtraBase")
        with self.assertRaises(ConfigurationError):
            prof.validate_document({"profiles": [base_profile(), base_profile()]})
        with self.assertRaises(ConfigurationError):
            prof.validate_document({"default_profile": "nada", "profiles": []})

    def test_load_missing_and_invalid_file(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        self.assertEqual(prof.load_document(tmp / "no.json")["profiles"], {})
        (tmp / "bad.json").write_text("{", encoding="utf-8")
        with self.assertRaises(ConfigurationError):
            prof.load_document(tmp / "bad.json")

    def test_public_view_hides_connection_details(self):
        view = prof.public_profile(prof.validate_profile(base_profile()))
        text = json.dumps(view)
        for hidden in ("sqldev.ejemplo.local", "bd_lector", "SELECT", "1433"):
            self.assertNotIn(hidden, text)
        self.assertEqual(view["named_queries"][0]["params"], [{"name": "categoria", "type": "string"}])


# --------------------------------------------------------------------- consultas

CATALOG_COLS = [{"name": "Codigo", "type": "varchar"}, {"name": "Descripcion", "type": "nvarchar"},
                {"name": "Precio", "type": "decimal"}, {"name": "Cedula_Cliente", "type": "varchar"},
                {"name": "Foto", "type": "varbinary"}, {"name": "Interna", "type": "int"},
                {"name": "Clasificada", "type": "int"}]


class StructuredQueryTests(unittest.TestCase):
    def setUp(self):
        self.catalog = dbq.eligible_columns(CATALOG_COLS, ["Interna"], ["Clasificada"])

    def test_eligibility_reasons(self):
        reasons = {c["name"]: c["reason"] for c in self.catalog.values()}
        self.assertIsNone(reasons["Codigo"])
        self.assertIn("personal", reasons["Cedula_Cliente"])
        self.assertIn("varbinary", reasons["Foto"])
        self.assertIn("perfil", reasons["Interna"])
        self.assertIn("clasificada", reasons["Clasificada"])

    def test_builds_parameterized_select(self):
        sql, params, cols = dbq.build_structured("dbo", "Productos", self.catalog, {
            "columns": ["codigo", "Precio"],
            "filters": [{"column": "Precio", "op": "between", "values": [1, 5]},
                        {"column": "Descripcion", "op": "starts_with", "value": "50%_a"},
                        {"column": "Codigo", "op": "in", "values": ["A", "B"]},
                        {"column": "Precio", "op": "is_not_null"}],
            "order_by": [{"column": "Precio", "direction": "desc"}, "Codigo"]}, 20)
        self.assertEqual(sql, "/* bd:structured */ SELECT TOP (?) [Codigo], [Precio] FROM [dbo].[Productos] WHERE "
                              "[Precio] BETWEEN ? AND ? AND [Descripcion] LIKE ? ESCAPE '\\' AND [Codigo] IN (?, ?) "
                              "AND [Precio] IS NOT NULL ORDER BY [Precio] DESC, [Codigo] ASC")
        self.assertEqual(params, [20, 1, 5, "50\\%\\_a%", "A", "B"])
        self.assertEqual(cols, ["Codigo", "Precio"])

    def test_default_columns_skip_sensitive(self):
        _, _, cols = dbq.build_structured("dbo", "Productos", self.catalog, {}, 5)
        self.assertEqual(cols, ["Codigo", "Descripcion", "Precio"])

    def test_rejects_injection_and_sensitive_columns(self):
        bad = [{"columns": ["Codigo]; DROP TABLE x --"]}, {"columns": ["Cedula_Cliente"]},
               {"filters": [{"column": "Cedula_Cliente", "value": "0000000000"}]},
               {"filters": [{"column": "Codigo", "op": "; DROP", "value": 1}]},
               {"filters": [{"column": "Codigo", "value": {"x": 1}}]},
               {"filters": [{"column": "Codigo", "op": "in", "values": list(range(60))}]},
               {"order_by": [{"column": "Codigo", "direction": "asc; DROP"}]},
               {"filters": [{"column": "Codigo", "value": "a", "sql": "1=1"}]},
               {"columns": "Codigo"}]
        for request in bad:
            with self.assertRaises(InvalidParameterError, msg=request):
                dbq.build_structured("dbo", "Productos", self.catalog, request, 5)

    def test_param_coercion(self):
        defs = [{"name": "n", "type": "int"}, {"name": "d", "type": "date"}, {"name": "s", "type": "string", "max_length": 5},
                {"name": "m", "type": "decimal"}, {"name": "b", "type": "bool"}]
        values = dbq.coerce_params(defs, {"n": "12", "d": "2026-01-31", "s": "abc", "m": 1.5, "b": True})
        self.assertEqual(values[0], 12)
        self.assertEqual(values[3], Decimal("1.5"))
        for bad in ({"n": "1 OR 1=1", "d": "2026-01-31", "s": "a", "m": 1, "b": True},
                    {"n": 1, "d": "x", "s": "a", "m": 1, "b": True},
                    {"n": 1, "d": "2026-01-01", "s": "demasiado", "m": 1, "b": True},
                    {"n": 1, "d": "2026-01-01", "s": "a", "m": 1, "b": True, "extra": 1},
                    {"n": 1}):
            with self.assertRaises(InvalidParameterError, msg=bad):
                dbq.coerce_params(defs, bad)

    def test_result_formatting_masks_and_limits(self):
        rows = [("persona@ejemplo.com", "0912345678", datetime(2026, 1, 2), Decimal("1.50"), b"\x00", "x" * 80)] * 3
        out = dbq.format_rows(["a", "b", "c", "d", "e", "f"], rows, 2, 60, 256, hidden_columns=["d"])
        self.assertEqual(out["row_count"], 2)
        self.assertTrue(out["truncated"])
        first = out["rows"][0]
        self.assertEqual(first[:4], [dbq.HIDDEN, dbq.HIDDEN, "2026-01-02T00:00:00", dbq.HIDDEN])
        self.assertEqual(first[4], "[binario omitido]")
        self.assertTrue(first[5].endswith("…"))
        self.assertGreater(out["masked_values"], 0)
        big = dbq.format_rows(["a"], [("y" * 3000,)] * 200, 200, 4000, 16)
        self.assertLess(big["row_count"], 200)
        self.assertTrue(big["truncated"])


# ---------------------------------------------------------------- adaptador simulado

class FakeCursor:
    def __init__(self, conn):
        self.conn, self.description, self._rows = conn, None, []

    def execute(self, sql, *params):
        self.conn.executed.append((sql, params))
        if self.conn.fail_on and self.conn.fail_on in sql:
            raise Exception("08001", "[Microsoft][ODBC Driver] texto interno con Server=secreto (10060)")
        cols, rows = self.conn.responder(sql, params)
        self.description = [(c,) for c in cols] if cols is not None else None
        self._rows = rows

    def fetchmany(self, n):
        return self._rows[:n]

    def close(self):
        pass


class FakeConn:
    def __init__(self, responder, fail_on=None):
        self.responder, self.fail_on = responder, fail_on
        self.executed, self.rolled_back, self.closed, self.timeout = [], False, False, None

    def cursor(self):
        return FakeCursor(self)

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


def responder(write_capable=False, classified=()):
    def respond(sql, params):
        if "q:privileges" in sql:
            return ["p"] * 10, [(0, 0, 1 if write_capable else 0, 0, 0, 0, 0, 0, 0, 1)]
        if sql.startswith("SET LOCK_TIMEOUT"):
            return None, []
        if "q:resolve" in sql:
            return ["id", "s", "n", "t", "c", "m", "e"], [(77, "dbo", "Productos", "U", None, None, 0)]
        if "q:columns" in sql:
            return ["x"] * 11, [(i, c["name"], c["type"], 0, 0, 0, 1, 0, 0, None, None) for i, c in enumerate(CATALOG_COLS)]
        if "bd:classification_check" in sql:
            return ["x"], [(1,)]
        if "bd:classified" in sql:
            return ["name"], [(c,) for c in classified]
        if "bd:structured" in sql:
            return ["Codigo", "Precio"], [("A1", Decimal("2.50")), ("A2", Decimal("3.00"))]
        if "q:server" in sql:
            return ["v", "e", "d", "u"], [("16.0.1000", "Developer", "DemoDB", "READ_WRITE")]
        if any(tag in sql for tag in ("q:indexes", "q:foreign_keys", "q:checks")):
            return ["x"], []
        if "q:encryption" in sql:
            return ["e", "a"], [("TRUE", "SQL")]
        return ["Codigo", "Descripcion"], [("A1", "Producto sintético")]
    return respond


class AdapterTests(unittest.TestCase):
    def make(self, driver=DRIVER17, **over):
        self.conns, self.strings = [], []
        resp = over.pop("responder", responder())
        fail_on = over.pop("fail_on", None)

        def connect(conn_str, timeout):
            self.strings.append(conn_str)
            conn = FakeConn(resp, fail_on)
            self.conns.append(conn)
            return conn
        return SqlServerAdapter(prof.validate_profile(base_profile(**over)), PASSWORD, driver=driver, connect=connect)

    def test_connection_string_keeps_tls_validation(self):
        cs = self.make().connection_string("DemoDB")
        for part in ("Encrypt=yes", "TrustServerCertificate=no", "ApplicationIntent=ReadOnly", "APP=BlueDemon-DB",
                     "SERVER={sqldev.ejemplo.local,1433}"):
            self.assertIn(part, cs)
        self.assertNotIn("MCP-LOCAL-AZUREBG", cs)
        self.assertNotIn("HostNameInCertificate", cs)
        self.assertNotIn(PASSWORD, repr(self.make()))

    def test_host_name_in_certificate_requires_driver18(self):
        with self.assertRaises(ConfigurationError):
            self.make(tls={"host_name_in_certificate": "sqldev.ejemplo.local"})
        a = self.make(driver=DRIVER18, host="10.0.0.5", tls={"host_name_in_certificate": "sqldev.ejemplo.local"})
        cs = a.connection_string("DemoDB")
        self.assertIn("HostNameInCertificate={sqldev.ejemplo.local}", cs)
        self.assertIn("TrustServerCertificate=no", cs)

    def test_structured_session_checks_identity_and_rolls_back(self):
        a = self.make()
        out = a.structured("DemoDB", "dbo", "Productos", {"columns": ["Codigo", "Precio"]}, 10)
        self.assertEqual(out["rows"], [("A1", Decimal("2.50")), ("A2", Decimal("3.00"))])
        conn = self.conns[-1]
        self.assertTrue(conn.rolled_back and conn.closed)
        sqls = [s for s, _ in conn.executed]
        self.assertIn("q:privileges", sqls[0])
        self.assertEqual(sqls[1], "SET LOCK_TIMEOUT 5000")
        self.assertEqual(conn.timeout, 20)
        self.assertIn("Cedula_Cliente", [e["column"] for e in out["excluded_columns"]])

    def test_classified_columns_are_excluded(self):
        a = self.make(responder=responder(classified=["Precio"]))
        with self.assertRaises(InvalidParameterError):
            a.structured("DemoDB", "dbo", "Productos", {"columns": ["Precio"]}, 10)

    def test_write_capable_identity_is_refused(self):
        a = self.make(responder=responder(write_capable=True))
        with self.assertRaises(AuthorizationError):
            a.named("DemoDB", "SELECT 1", [], 10)
        self.assertTrue(self.conns[-1].rolled_back)
        self.assertFalse(any("SELECT 1" == s for s, _ in self.conns[-1].executed))

    def test_driver_errors_do_not_leak_text(self):
        a = self.make(fail_on="bd:structured")
        with self.assertRaises(UpstreamError) as ctx:
            a.structured("DemoDB", "dbo", "Productos", {}, 10)
        self.assertNotIn("secreto", str(ctx.exception))
        self.assertIn("08001", str(ctx.exception))

    def test_metadata_reuses_sql_metadata_with_profile_scope(self):
        a = self.make()
        result = a.metadata().health_check("dev-demo", "DemoDB")
        self.assertEqual(result["environment"], "DEV")
        self.assertIn("APP=BlueDemon-DB", self.strings[-1])
        with self.assertRaises(NotFoundError):
            a.metadata().health_check("dev-demo", "OtraBase")


def odbc_error(detail):
    # Forma de los errores de pyodbc: (SQLSTATE, texto). El texto incluye datos que nunca deben salir.
    return Exception("08001", f"[08001] [Microsoft][ODBC Driver 17 for SQL Server]SSL Provider: {detail} "
                              "Server=servidor-sintetico;PWD=secreto-sintetico (SQLDriverConnect)")


class TlsClassificationTests(unittest.TestCase):
    CASES = {
        "untrusted": "The certificate chain was issued by an authority that is not trusted.\r\n (-2146893019)",
        "name": "The target principal name is incorrect.\r\n (-2146893022)",
        "expired": "The received certificate has expired.\r\n (-2146893016)",
    }

    def test_causes_are_identified_without_driver_text(self):
        expected = {"untrusted": "no es de confianza", "name": "no coincide", "expired": "vencido"}
        for cause, detail in self.CASES.items():
            err = classify_tls(odbc_error(detail))
            self.assertEqual(err.tls_cause, cause)
            self.assertIn(expected[cause], str(err))
            self.assertIn("SQLSTATE 08001", str(err))
            for leaked in ("SSL Provider", "servidor-sintetico", "secreto-sintetico", "Microsoft"):
                self.assertNotIn(leaked, str(err))

    def test_spanish_text_without_code(self):
        err = classify_tls(Exception("08001", "Proveedor de SSL: La cadena de certificación fue emitida por una "
                                              "entidad en la que no se confía... no es de confianza"))
        self.assertEqual(err.tls_cause, "untrusted")

    def test_non_tls_errors_are_not_classified(self):
        self.assertIsNone(classify_tls(Exception("08001", "TCP Provider: timeout (10060)")))
        self.assertIsNone(classify_tls(Exception("28000", "Login failed for user (18456)")))

    def adapter(self, error):
        def connect(conn_str, timeout):
            self.assertIn("Encrypt=yes", conn_str)
            self.assertIn("TrustServerCertificate=no", conn_str)
            raise error
        return SqlServerAdapter(prof.validate_profile(base_profile(host="10.0.0.5", port=4433)), PASSWORD,
                                driver=DRIVER17, connect=connect)

    def test_metadata_and_data_paths_report_the_cause(self):
        a = self.adapter(odbc_error(self.CASES["untrusted"]))
        with self.assertRaises(TlsError) as ctx:
            a.metadata().health_check("dev-demo", "DemoDB")
        self.assertEqual(ctx.exception.tls_cause, "untrusted")
        self.assertEqual(ctx.exception.kind, "upstream")
        with self.assertRaises(TlsError):
            a.named("DemoDB", "SELECT 1", [], 5)

    def test_other_connection_errors_keep_previous_mapping(self):
        a = self.adapter(Exception("08001", "TCP Provider: No connection could be made (10061)"))
        with self.assertRaises(UpstreamError) as ctx:
            a.metadata().health_check("dev-demo", "DemoDB")
        self.assertNotIsInstance(ctx.exception, TlsError)
        self.assertIn("No se pudo conectar", str(ctx.exception))

    def test_unknown_tls_cause_still_fails_closed(self):
        err = classify_tls(odbc_error("An existing connection was forcibly closed (10054)"))
        self.assertEqual(err.tls_cause, "unknown")
        self.assertIn("no se desactiva", str(err))


# ------------------------------------------------------------ excepción TLS

TODAY = date.today()


def tls_exc(mode="trust_server_certificate", days=5, start=0, **over):
    e = {"mode": mode, "reason": "Certificado autofirmado del laboratorio; pendiente CA interna",
         "approval_reference": "LAB-0001", "approved_by_role": "Seguridad de la Informacion",
         "approved_at": (TODAY + timedelta(days=start)).isoformat(),
         "expires_at": (TODAY + timedelta(days=start + days)).isoformat()}
    e.update(over)
    return e


def self_signed_der(cn="SSL_Self_Signed_Fallback"):
    from cryptography import x509 as cx
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (cx.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


class TlsExceptionValidationTests(unittest.TestCase):
    def test_default_is_strict(self):
        p = prof.validate_profile(base_profile())
        self.assertIsNone(p["tls"]["exception"])
        self.assertIsNone(prof.active_tls_exception(p))

    def test_trust_mode_only_dev_and_seven_days(self):
        p = prof.validate_profile(base_profile(tls={"exception": tls_exc(days=7)}))
        self.assertEqual(p["tls"]["exception"]["mode"], "trust_server_certificate")
        bad = [base_profile(tls={"exception": tls_exc(days=8)}),
               base_profile(environment="CERT", tls={"exception": tls_exc()}),
               base_profile(environment="PROD", tiers=["metadata"], objects=[], named_queries=[],
                            tls={"exception": tls_exc()}),
               base_profile(environment="PROD", tiers=["metadata"], objects=[], named_queries=[],
                            tls={"exception": tls_exc("pinned", pinned_sha256="a" * 64)})]
        for raw in bad:
            with self.assertRaises(ConfigurationError):
                prof.validate_profile(raw)

    def test_authorization_fields_are_mandatory(self):
        for over in ({"approval_reference": ""}, {"approved_by_role": None}, {"reason": "corto"},
                     {"approved_at": "14/12/2026"}, {"expires_at": None}, {"mode": "off"}, {"extra": 1},
                     {"pinned_sha256": "a" * 64}):
            with self.assertRaises(ConfigurationError, msg=over):
                prof.validate_profile(base_profile(tls={"exception": tls_exc(**over)}))
        expires_before = tls_exc(approved_at=TODAY.isoformat(), expires_at=(TODAY - timedelta(days=1)).isoformat())
        with self.assertRaises(ConfigurationError):
            prof.validate_profile(base_profile(tls={"exception": expires_before}))

    def test_pinned_requires_hash_and_allows_cert_30_days(self):
        with self.assertRaises(ConfigurationError):
            prof.validate_profile(base_profile(tls={"exception": tls_exc("pinned")}))
        p = prof.validate_profile(base_profile(environment="CERT",
                                               tls={"exception": tls_exc("pinned", days=30, pinned_sha256="AB" * 32)}))
        self.assertEqual(p["tls"]["exception"]["pinned_sha256"], "ab" * 32)
        with self.assertRaises(ConfigurationError):
            prof.validate_profile(base_profile(tls={"exception": tls_exc("pinned", days=31, pinned_sha256="a" * 64)}))

    def test_loose_disabling_keys_still_rejected(self):
        for raw in (base_profile(trust_server_certificate=True),
                    base_profile(tls={"exception": tls_exc(), "trust_server_certificate": True}),
                    base_profile(tls={"exception": {**tls_exc(), "encrypt": False}})):
            with self.assertRaises(ConfigurationError):
                prof.validate_profile(raw)

    def test_expiry_reverts_to_strict(self):
        p = prof.validate_profile(base_profile(tls={"exception": tls_exc(days=3)}))
        self.assertIsNotNone(prof.active_tls_exception(p, TODAY + timedelta(days=3)))
        self.assertIsNone(prof.active_tls_exception(p, TODAY + timedelta(days=4)))
        public = prof.public_profile(p)["tls_exception"]
        self.assertTrue(public["active"])
        self.assertIn("NO se verifica", public["warning"])


class TlsExceptionAdapterTests(unittest.TestCase):
    def make(self, driver=DRIVER17, today=None, pin_dir=None, **over):
        return SqlServerAdapter(prof.validate_profile(base_profile(**over)), PASSWORD, driver=driver,
                                connect=lambda cs, t: FakeConn(responder()), pin_dir=pin_dir, today=today)

    def test_strict_by_default_and_trust_only_for_its_profile(self):
        strict = self.make(id="dev-otro")
        trusted = self.make(tls={"exception": tls_exc()})
        self.assertEqual(strict.tls_mode, "strict")
        self.assertIn("TrustServerCertificate=no", strict.connection_string("DemoDB"))
        cs = trusted.connection_string("DemoDB")
        self.assertEqual(trusted.tls_mode, "trust_server_certificate")
        self.assertIn("TrustServerCertificate=yes", cs)
        self.assertNotIn("TrustServerCertificate=no", cs)
        self.assertIn("Encrypt=yes", cs)
        self.assertIn("TrustServerCertificate=no", strict.connection_string("DemoDB"))  # sin herencia

    def test_expired_exception_is_strict(self):
        a = self.make(tls={"exception": tls_exc(days=2)}, today=TODAY + timedelta(days=5))
        self.assertEqual(a.tls_mode, "strict")
        self.assertTrue(a.tls_exception_expired)
        self.assertIn("TrustServerCertificate=no", a.connection_string("DemoDB"))

    def test_pinned_needs_driver18_and_matching_file(self):
        der = self_signed_der()
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        sha = hashlib.sha256(der).hexdigest()
        tls = {"exception": tls_exc("pinned", pinned_sha256=sha)}
        with self.assertRaises(ConfigurationError):
            self.make(tls=tls, pin_dir=tmp)  # driver 17
        with self.assertRaises(ConfigurationError):
            self.make(driver=DRIVER18, tls=tls, pin_dir=tmp)  # falta el archivo
        (tmp / "dev-demo.cer").write_bytes(der + b"x")
        with self.assertRaises(ConfigurationError):
            self.make(driver=DRIVER18, tls=tls, pin_dir=tmp)  # hash distinto
        (tmp / "dev-demo.cer").write_bytes(der)
        cs = self.make(driver=DRIVER18, tls=tls, pin_dir=tmp).connection_string("DemoDB")
        self.assertIn(f"ServerCertificate={{{tmp / 'dev-demo.cer'}}}", cs)
        self.assertIn("Encrypt=yes", cs)
        self.assertIn("TrustServerCertificate=no", cs)


# ------------------------------------------------------------------- servicio

class ServiceCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = self.tmp / "profiles.json"
        self.write([base_profile(), base_profile(id="cert-demo", environment="CERT", enabled=False),
                    base_profile(id="prod-demo", environment="PROD", tiers=["metadata"], objects=[])])
        self.store = sec.MemorySecretStore({"dev-demo": PASSWORD})
        self.adapters = []
        self.conn_strings = []
        self.today = None

        def factory(p, password):
            self.assertEqual(password, PASSWORD if p["id"] == "dev-demo" else password)
            conns = []

            def connect(cs, t):
                self.conn_strings.append((p["id"], cs))
                conn = FakeConn(responder())
                conns.append(conn)
                return conn
            a = SqlServerAdapter(p, password, driver=DRIVER17, connect=connect, today=self.today)
            self.adapters.append(a)
            return a
        self.svc = DatabaseService(self.path, self.store, factory, audit_dir=self.tmp)

    def write(self, profiles, default="dev-demo"):
        self.path.write_text(json.dumps({"version": 1, "default_profile": default, "profiles": profiles}),
                             encoding="utf-8")

    def audit(self):
        return [json.loads(x) for x in (self.tmp / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


class ServiceTests(ServiceCase):
    def test_list_profiles_only_enabled(self):
        out = self.svc.list_profiles()
        self.assertEqual([p["profile"] for p in out["profiles"]], ["dev-demo", "prod-demo"])
        self.assertNotIn("sqldev", json.dumps(out))

    def test_structured_query_and_audit_without_values(self):
        out = self.svc.query("Productos", ["Codigo", "Precio"],
                             [{"column": "Codigo", "op": "eq", "value": "VALOR-SINTETICO"}], top=5)
        self.assertEqual(out["rows"], [["A1", "2.50"], ["A2", "3.00"]])
        self.assertEqual(out["object"], "dbo.Productos")
        record = self.audit()[-1]
        self.assertEqual((record["tool"], record["outcome"], record["profile"], record["rows"]),
                         ("db_query", "ok", "dev-demo", 2))
        text = (self.tmp / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("VALOR-SINTETICO", text)
        self.assertNotIn(PASSWORD, text)

    def test_query_limits_scope(self):
        with self.assertRaises(NotFoundError):
            self.svc.query("Clientes")
        with self.assertRaises(InvalidParameterError):
            self.svc.query("Productos", top=500)
        with self.assertRaises(NotFoundError):
            self.svc.query("Productos", profile="cert-demo")
        with self.assertRaises(InvalidParameterError):  # PROD: sin nivel de datos
            self.svc.query("Productos", profile="prod-demo")
        self.assertEqual(self.audit()[-1]["outcome"], "error")

    def test_named_query(self):
        out = self.svc.named_query("productos_por_categoria", {"categoria": "Ferretería"})
        self.assertEqual(out["columns"], ["Codigo", "Descripcion"])
        self.assertEqual(out["query"], "productos_por_categoria")
        with self.assertRaises(NotFoundError):
            self.svc.named_query("no_existe")
        with self.assertRaises(InvalidParameterError):
            self.svc.named_query("productos_por_categoria", {"categoria": 1})

    def test_missing_password_and_rate_limit(self):
        self.store.values.clear()
        with self.assertRaises(ConfigurationError):
            self.svc.health_check()
        self.store.values["dev-demo"] = PASSWORD
        self.write([base_profile(limits={"queries_per_minute": 2})])
        self.svc.health_check()
        self.svc.health_check()
        with self.assertRaises(RateLimitError):
            self.svc.health_check()

    def test_invalid_file_fails_closed(self):
        self.path.write_text(json.dumps({"profiles": [base_profile(trust_server_certificate=True)]}), encoding="utf-8")
        with self.assertRaises(ConfigurationError):
            self.svc.list_profiles()

    def test_describe_table_marks_queryable_columns(self):
        out = self.svc.describe_table("Productos")
        flags = {c["name"]: c["queryable"] for c in out["columns"]}
        self.assertTrue(flags["Codigo"])
        self.assertFalse(flags["Cedula_Cliente"])


# --------------------------------------------------------------- herramientas MCP

DB_TOOLS = {"db_list_profiles", "db_health_check", "db_list_objects", "db_describe_table", "db_get_definition",
            "db_named_query", "db_query"}


class ServerToolTests(ServiceCase):
    def test_flag_off_registers_nothing(self):
        tools = run(list_tool_names(server_module.build_server()))
        self.assertFalse(DB_TOOLS & set(tools))
        result = payload(run(call(server_module.build_server(), "health_check")))
        self.assertFalse(result["databases_enabled"])

    def test_flag_on_registers_read_only_tools(self):
        srv = server_module.build_server(enable_databases=True, db_service_provider=lambda: self.svc)
        tools = run(list_tool_names(srv))
        self.assertTrue(DB_TOOLS <= set(tools))
        for name in DB_TOOLS:
            tool = tools[name]
            self.assertTrue(tool.annotations.read_only_hint, name)
            self.assertFalse(tool.annotations.destructive_hint, name)
            self.assertFalse(any(w in name for w in WRITE_WORDS), name)
            props = set(tool.input_schema.get("properties", {}))
            self.assertFalse({"sql", "query", "command", "connection_string", "password", "server", "host"} & props, name)
        out = payload(run(call(srv, "db_list_profiles")))
        self.assertEqual(out["default_profile"], "dev-demo")
        out = payload(run(call(srv, "db_query", {"object": "dbo.Productos", "top": 2})))
        self.assertEqual(out["row_count"], 2)
        bad = run(call(srv, "db_query", {"object": "dbo.Clientes"}))
        self.assertTrue(bad.is_error)
        self.assertIn("[not_found]", bad.content[0].text)


class TlsExceptionServiceTests(ServiceCase):
    def setUp(self):
        super().setUp()
        self.store.values["dev-otro"] = PASSWORD
        self.write([base_profile(tls={"exception": tls_exc(days=2)}), base_profile(id="dev-otro")])

    def test_exception_applies_only_to_its_profile_and_is_audited(self):
        out = self.svc.health_check()
        self.assertEqual(out["tls_mode"], "trust_server_certificate")
        self.assertIn("EXCEPCIÓN", out["certificate_validation"])
        self.assertTrue(out["tls_exception"]["active"])
        other = self.svc.health_check(profile="dev-otro")
        self.assertEqual(other["tls_mode"], "strict")
        self.assertNotIn("tls_exception", other)
        modes = {pid: cs for pid, cs in self.conn_strings}
        self.assertIn("TrustServerCertificate=yes", modes["dev-demo"])
        self.assertIn("TrustServerCertificate=no", modes["dev-otro"])
        self.assertTrue(all("Encrypt=yes" in cs for _, cs in self.conn_strings))
        self.assertEqual([r["tls_mode"] for r in self.audit()], ["trust_server_certificate", "strict"])
        listed = {p["profile"]: p["tls_exception"] for p in self.svc.list_profiles()["profiles"]}
        self.assertIsNone(listed["dev-otro"])
        self.assertEqual(listed["dev-demo"]["mode"], "trust_server_certificate")
        self.assertNotIn(PASSWORD, (self.tmp / "audit.jsonl").read_text(encoding="utf-8"))

    def test_read_only_controls_still_apply(self):
        with self.assertRaises(NotFoundError):
            self.svc.query("Clientes")
        out = self.svc.describe_table("Productos")
        self.assertFalse({c["name"]: c["queryable"] for c in out["columns"]}["Cedula_Cliente"])

    def test_expired_reverts_to_strict_and_logs_once(self):
        self.today = TODAY + timedelta(days=10)
        for _ in range(2):
            out = self.svc.health_check()
            self.assertEqual(out["tls_mode"], "strict")
        self.assertIn("TrustServerCertificate=no", self.conn_strings[-1][1])
        events = (self.tmp / "tls_exceptions.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(events), 1)
        self.assertEqual(json.loads(events[0])["event"], "tls_exception_expired")


# --------------------------------------------------------------------- panel

class AdminTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.store = sec.MemorySecretStore()
        self.admin = dbadmin.DatabaseAdmin(self.store, self.tmp / "profiles.json",
                                           runner=lambda *a: '{"ok": true, "product_version": "16.0"}\n')

    def test_save_password_view_never_returns_secret(self):
        self.admin.save_profile(base_profile())
        view = self.admin.set_password("dev-demo", PASSWORD)
        self.assertNotIn(PASSWORD, json.dumps(view))
        self.assertTrue(view["profiles"][0]["password"]["present"])
        self.assertEqual(self.store.values["dev-demo"], PASSWORD)

    def test_validation_duplicates_and_prod_phrase(self):
        with self.assertRaises(dbadmin.AdminError):
            self.admin.save_profile(base_profile(encrypt=False))
        self.admin.save_profile(base_profile())
        with self.assertRaises(dbadmin.AdminError):
            self.admin.save_profile(base_profile())  # ya existe
        prod = base_profile(id="prod-demo", environment="PROD", tiers=["metadata"], objects=[])
        with self.assertRaises(dbadmin.AdminError) as ctx:
            self.admin.save_profile(prod)
        self.assertEqual(ctx.exception.status, 409)
        self.admin.save_profile(prod, confirm=dbadmin.PROD_PHRASE)
        self.admin.save_profile({**prod, "name": "Otro nombre"}, original_id="prod-demo")  # ya estaba habilitado

    def test_backup_rename_delete_and_default(self):
        self.admin.save_profile(base_profile())
        self.admin.set_password("dev-demo", PASSWORD)
        self.admin.set_default("dev-demo")
        view = self.admin.save_profile(base_profile(id="dev-nuevo"), original_id="dev-demo")
        self.assertEqual(view["default_profile"], "dev-nuevo")
        self.assertNotIn("dev-demo", self.store.values)
        self.assertTrue(list(self.tmp.glob("profiles.json.*.bak")))
        view = self.admin.delete_profile("dev-nuevo")
        self.assertEqual(view["profiles"], [])
        self.assertIsNone(view["default_profile"])

    def test_connectivity_test_runs_out_of_process(self):
        self.admin.save_profile(base_profile())
        with self.assertRaises(dbadmin.AdminError):
            self.admin.test("dev-demo", "python", ".", {})  # sin contraseña
        self.admin.set_password("dev-demo", PASSWORD)
        seen = {}
        self.admin._runner = lambda args, cwd, env, timeout: seen.update(args=args) or '{"ok": true}'
        self.assertTrue(self.admin.test("dev-demo", "python", ".", {})["ok"])
        self.assertNotIn(PASSWORD, " ".join(seen["args"]))
        self.assertEqual(seen["args"][-2:], ["--test", "dev-demo"])


class TlsExceptionAdminTests(unittest.TestCase):
    def setUp(self):
        AdminTests.setUp(self)
        self.admin.save_profile(base_profile())
        self.phrase = dbadmin.TLS_PHRASE_PREFIX + "dev-demo"

    def log(self):
        return [json.loads(x) for x in (self.tmp / "tls_exceptions.jsonl").read_text(encoding="utf-8").splitlines()]

    def test_requires_phrase_and_valid_authorization(self):
        for exc, confirm in ((tls_exc(), None), (tls_exc(), "EXCEPCION-TLS-otro"), (tls_exc(days=9), self.phrase),
                             (tls_exc(approval_reference=""), self.phrase),
                             (tls_exc(start=1), self.phrase)):  # aún no vigente
            with self.assertRaises(dbadmin.AdminError):
                self.admin.set_tls_exception("dev-demo", exc, confirm)
        self.assertFalse((self.tmp / "tls_exceptions.jsonl").exists())

    def test_enable_remove_and_log(self):
        view = self.admin.set_tls_exception("dev-demo", tls_exc(), self.phrase)
        self.assertEqual(view["profiles"][0]["tls_exception_state"], "active")
        view = self.admin.delete_tls_exception("dev-demo")
        self.assertEqual(view["profiles"][0]["tls_exception_state"], "none")
        self.assertEqual([e["event"] for e in self.log()], ["tls_exception_enabled", "tls_exception_removed"])
        self.assertEqual(self.log()[0]["approval_reference"], "LAB-0001")

    def test_normal_save_cannot_create_or_drop_exception(self):
        with self.assertRaises(dbadmin.AdminError):
            self.admin.save_profile(base_profile(tls={"exception": tls_exc()}), original_id="dev-demo")
        self.admin.set_tls_exception("dev-demo", tls_exc(), self.phrase)
        view = self.admin.save_profile(base_profile(name="Renombrado", tls={}), original_id="dev-demo")
        self.assertEqual(view["profiles"][0]["tls"]["exception"]["mode"], "trust_server_certificate")
        with self.assertRaises(dbadmin.AdminError):  # cambiar a CERT invalida el modo trust
            self.admin.save_profile(base_profile(environment="CERT", enabled=False), original_id="dev-demo")

    def test_pinned_stores_matching_certificate(self):
        der = self_signed_der()
        sha = hashlib.sha256(der).hexdigest()
        b64 = base64.b64encode(der).decode()
        exc = tls_exc("pinned", pinned_sha256=sha)
        with self.assertRaises(dbadmin.AdminError):
            self.admin.set_tls_exception("dev-demo", exc, self.phrase)  # sin certificado
        with self.assertRaises(dbadmin.AdminError):
            self.admin.set_tls_exception("dev-demo", {**exc, "pinned_sha256": "0" * 64}, self.phrase, b64)
        self.admin.set_tls_exception("dev-demo", exc, self.phrase, b64)
        self.assertEqual((self.tmp / "certs" / "dev-demo.cer").read_bytes(), der)
        self.admin.delete_tls_exception("dev-demo")
        self.assertFalse((self.tmp / "certs" / "dev-demo.cer").exists())


class HttpDatabaseTests(HttpCase):
    def setUp(self):
        super().setUp()
        self.store = sec.MemorySecretStore()
        self.cc.databases = dbadmin.DatabaseAdmin(self.store, self.tmp / "db" / "profiles.json",
                                                  runner=lambda *a: '{"ok": true}')

    def test_routes_require_session_csrf_and_hide_password(self):
        self.assertEqual(self.req("GET", "/api/databases")[0], 401)
        self.assertEqual(self.req("POST", "/api/databases/profile", {"profile": base_profile()})[0], 401)
        h = self.login()
        no_csrf = {k: v for k, v in h.items() if k != "X-CSRF-Token"}
        self.assertEqual(self.req("POST", "/api/databases/profile", {"profile": base_profile()}, no_csrf)[0], 403)
        status, data, _ = self.req("POST", "/api/databases/profile", {"profile": base_profile()}, h)
        self.assertEqual(status, 200, data)
        status, data, _ = self.req("POST", "/api/databases/password", {"id": "dev-demo", "value": PASSWORD}, h)
        self.assertEqual(status, 200)
        status, data, _ = self.req("GET", "/api/databases", headers=h)
        self.assertNotIn(PASSWORD, json.dumps(data))
        self.assertTrue(data["profiles"][0]["password"]["present"])
        status, data, _ = self.req("POST", "/api/databases/profile", {"profile": base_profile(id="x", trust_server_certificate=True)}, h)
        self.assertEqual(status, 400)
        self.assertEqual(self.req("POST", "/api/databases/test", {"id": "dev-demo"}, h)[1], {"ok": True})
        self.assertEqual(self.req("DELETE", "/api/databases/profile/dev-demo", {}, h)[0], 200)
        self.assertEqual(self.store.values, {})

    def test_tls_exception_routes(self):
        body = {"id": "dev-demo", "exception": tls_exc(), "confirm": "EXCEPCION-TLS-dev-demo"}
        self.assertEqual(self.req("POST", "/api/databases/tls-exception", body)[0], 401)
        h = self.login()
        self.req("POST", "/api/databases/profile", {"profile": base_profile()}, h)
        no_csrf = {k: v for k, v in h.items() if k != "X-CSRF-Token"}
        self.assertEqual(self.req("POST", "/api/databases/tls-exception", body, no_csrf)[0], 403)
        self.assertEqual(self.req("POST", "/api/databases/tls-exception", {**body, "confirm": "x"}, h)[0], 409)
        status, data, _ = self.req("POST", "/api/databases/tls-exception", body, h)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["profiles"][0]["tls_exception_state"], "active")
        self.assertEqual(self.req("DELETE", "/api/databases/tls-exception/dev-demo", {}, h)[0], 200)


if __name__ == "__main__":
    unittest.main()
