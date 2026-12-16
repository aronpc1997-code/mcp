"""Laboratorio TLS local para el conector SQL Server de Blue Demon (diagnóstico; no forma parte del MCP).

No se conecta a ningún servidor real ni usa credenciales reales. Levanta en 127.0.0.1 un servidor TDS mínimo que:
PRELOGIN (cifrado obligatorio) -> handshake TLS envuelto en TDS con un certificado de prueba -> recibe LOGIN7 cifrado
-> responde "Login failed" (18456). Si el driver llega al LOGIN7, el certificado fue ACEPTADO; si no, lo rechazó.
El cliente es el código real del conector (DatabaseService -> SqlServerAdapter -> pyodbc -> ODBC Driver 17/18), con
TrustServerCertificate=no, sin cambios para la prueba.

Casos:
  valido        certificado de la CA de prueba con SAN 127.0.0.1/localhost  -> esperado: TLS aceptado
  autofirmado   CN=SSL_Self_Signed_Fallback, sin SAN (como el servidor real) -> esperado: no confiable
  nombre        certificado de la CA de prueba con SAN otro-servidor.lab     -> esperado: nombre no coincide
  excepcion_trust    autofirmado + excepción trust_server_certificate vigente (DEV) -> esperado: TLS aceptado
  excepcion_vencida  autofirmado + la misma excepción ya vencida                   -> esperado: no confiable
  (el modo 'pinned' requiere ODBC Driver 18.1+; se informa como OMITIDO si no está instalado)
Los casos 'valido' y 'nombre' requieren que la CA de prueba sea de confianza para el usuario (ver --ca-info). El
laboratorio NO la instala: si no lo está, esos casos se informan como "CA de prueba no instalada".

Uso: python diagnostics\\tls_lab.py [--ca-info]
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

LAB_DIR = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "BlueDemon" / "tls-lab"
CA_NAME = "Blue Demon TLS Lab CA (solo pruebas)"
LAB_PASSWORD = "Laboratorio Sintetico 42!"  # sintética: solo para comprobar que no aparece en salidas ni auditoría


# --------------------------------------------------------------- certificados

def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem_key(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def lab_material() -> tuple:
    """CA de prueba y sus dos certificados de servidor, persistentes para poder confiar en la CA una vez.

    Protección si se instala la CA: restricción de nombres crítica (solo IP 127.0.0.0/8 y DNS bajo .lab), 30 días de
    vigencia y la clave privada de la CA NUNCA se guarda: se descarta tras emitir los dos certificados del laboratorio,
    así que nadie puede emitir otros con ella.
    """
    LAB_DIR.mkdir(parents=True, exist_ok=True)
    files = {n: LAB_DIR / n for n in ("lab-ca.cer", "valido.pem", "valido.key", "nombre.pem", "nombre.key")}
    if all(p.exists() for p in files.values()):
        ca = x509.load_der_x509_certificate(files["lab-ca.cer"].read_bytes())
        return ca, {n: (files[f"{n}.pem"].read_bytes(), files[f"{n}.key"].read_bytes()) for n in ("valido", "nombre")}
    key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    constraints = x509.NameConstraints(
        permitted_subtrees=[x509.IPAddress(ipaddress.ip_network("127.0.0.0/8")), x509.DNSName("lab")],
        excluded_subtrees=None)
    ca = (x509.CertificateBuilder().subject_name(_name(CA_NAME)).issuer_name(_name(CA_NAME))
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(constraints, critical=True)
          .sign(key, hashes.SHA256()))
    leaves = {"valido": leaf("tls-lab", [], ["127.0.0.1"], (ca, key)),
              "nombre": leaf("otro-servidor.lab", ["otro-servidor.lab"], [], (ca, key))}
    del key  # la clave de la CA solo existe en memoria durante esta función
    files["lab-ca.cer"].write_bytes(ca.public_bytes(serialization.Encoding.DER))
    for n, (chain, leaf_key) in leaves.items():
        files[f"{n}.pem"].write_bytes(chain)
        files[f"{n}.key"].write_bytes(leaf_key)
    return ca, leaves


def leaf(cn: str, dns: list[str], ips: list[str], issuer=None) -> tuple[bytes, bytes]:
    """Devuelve (cadena PEM, clave PEM). Sin issuer: autofirmado sin SAN (como SSL_Self_Signed_Fallback)."""
    key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(_name(cn)).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=29)))
    if issuer is None:
        cert = builder.issuer_name(_name(cn)).sign(key, hashes.SHA256())
        return cert.public_bytes(serialization.Encoding.PEM), _pem_key(key)
    ca_cert, ca_key = issuer
    san = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    cert = (builder.issuer_name(ca_cert.subject)
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256()))
    chain = cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    return chain, _pem_key(key)


def ca_trusted(ca_cert) -> bool:
    """¿La CA de prueba está en los almacenes de raíces de Windows? (solo lectura)"""
    import ssl as _ssl
    der = ca_cert.public_bytes(serialization.Encoding.DER)
    for store in ("ROOT",):
        try:
            if any(c[0] == der for c in _ssl.enum_certificates(store)):
                return True
        except OSError:
            pass
    return False


# ----------------------------------------------------------------- servidor TDS

def _packet(ptype: int, payload: bytes) -> bytes:
    return struct.pack(">BBHHBB", ptype, 0x01, len(payload) + 8, 0, 1, 0) + payload


def _recv_exact(sock, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("cerrado")
        data += chunk
    return data


def _read_packet(sock) -> tuple[int, bytes]:
    body, ptype = b"", None
    while True:
        header = _recv_exact(sock, 8)
        ptype, status, length = struct.unpack(">BBH", header[:4])
        body += _recv_exact(sock, length - 8)
        if status & 0x01:
            return ptype, body


def _prelogin_response() -> bytes:
    # VERSION(0) 6 bytes, ENCRYPTION(1)=ENCRYPT_REQ(0x03), INSTOPT(2)=0, MARS(4)=0, terminador.
    opts = [(0x00, b"\x10\x00\x10\x00\x00\x00"), (0x01, b"\x03"), (0x02, b"\x00"), (0x04, b"\x00")]
    offset = len(opts) * 5 + 1
    head, data = b"", b""
    for token, value in opts:
        head += struct.pack(">BHH", token, offset + len(data), len(value))
        data += value
    return head + b"\xff" + data


def _login_failed() -> bytes:
    msg = "Login failed for user (laboratorio).".encode("utf-16-le")
    server = "tls-lab".encode("utf-16-le")
    body = (struct.pack("<iBB", 18456, 1, 14) + struct.pack("<H", len(msg) // 2) + msg
            + struct.pack("<B", len(server) // 2) + server + struct.pack("<B", 0) + struct.pack("<i", 1))
    error = b"\xaa" + struct.pack("<H", len(body)) + body
    done = b"\xfd" + struct.pack("<HHQ", 0x0002, 0, 0)
    return _packet(0x04, error + done)


class LabServer(threading.Thread):
    def __init__(self, chain_pem: bytes, key_pem: bytes, workdir: Path):
        super().__init__(daemon=True)
        cert_file, key_file = workdir / f"c{id(self)}.pem", workdir / f"k{id(self)}.pem"
        cert_file.write_bytes(chain_pem)
        key_file.write_bytes(key_pem)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(cert_file, key_file)
        # Solo loopback IPv4; los perfiles de prueba usan 127.0.0.1 (con 'localhost' el driver agota el tiempo).
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.events: list[str] = []

    def run(self):
        self._accept_loop(self.sock)

    def _accept_loop(self, listener):
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            self.events.append("conexion")
            with conn:
                try:
                    self._session(conn)
                except Exception as err:  # noqa: BLE001
                    self.events.append(f"fin:{type(err).__name__}")

    def _session(self, conn):
        conn.settimeout(10)
        ptype, _ = _read_packet(conn)
        if ptype != 0x12:
            self.events.append("sin_prelogin")
            return
        conn.sendall(_packet(0x04, _prelogin_response()))
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = self.ctx.wrap_bio(incoming, outgoing, server_side=True)
        while True:
            _, data = _read_packet(conn)
            incoming.write(data)
            try:
                tls.do_handshake()
                done = True
            except ssl.SSLWantReadError:
                done = False
            out = outgoing.read()
            if out:
                conn.sendall(_packet(0x12, out))
            if done:
                break
        self.events.append("tls_ok")
        buffer = b""
        while len(buffer) < 8 or len(buffer) < struct.unpack(">H", buffer[2:4])[0]:
            raw = conn.recv(65536)
            if not raw:
                raise ConnectionError("cerrado")
            incoming.write(raw)
            try:
                buffer += tls.read(65536)
            except ssl.SSLWantReadError:
                continue
        if buffer[0] == 0x10:
            self.events.append("login7_recibido")
        tls.write(_login_failed())
        conn.sendall(outgoing.read())

    def stop(self):
        self.sock.close()


# ------------------------------------------------------------------ casos

def run_case(name: str, chain: bytes, key: bytes, host: str, workdir: Path, tls: dict | None = None) -> dict:
    from azure_devops import AzureDevOpsError
    from db_connector import secrets as sec
    from db_connector.service import DatabaseService

    srv = LabServer(chain, key, workdir)
    srv.start()
    profiles = workdir / f"profiles-{name}.json"
    profiles.write_text(json.dumps({"version": 1, "default_profile": "lab-tls", "profiles": [{
        "id": "lab-tls", "name": "Laboratorio TLS", "environment": "DEV", "host": host, "port": srv.port,
        "databases": ["LabDB"], "schemas": ["dbo"], "authentication": "sql_login", "user": "lab_lector",
        "enabled": True, "tiers": ["metadata"], "limits": {"login_timeout_seconds": 5},
        **({"tls": tls} if tls else {})}]}), encoding="utf-8")
    svc = DatabaseService(profiles, sec.MemorySecretStore({"lab-tls": LAB_PASSWORD}), audit_dir=workdir)
    try:
        svc.health_check()
        outcome = {"kind": "ok", "message": "conectado"}
    except AzureDevOpsError as err:
        outcome = {"kind": err.kind, "message": str(err), "tls_cause": getattr(err, "tls_cause", None)}
    finally:
        srv.stop()
    outcome["server_events"] = list(srv.events)
    return outcome


def main(argv: list[str]) -> int:
    import sql_metadata
    ca_cert, leaves = lab_material()
    if "--ca-info" in argv:
        print(f"CA de prueba: {LAB_DIR / 'lab-ca.cer'}")
        print(f"Huella SHA1: {ca_cert.fingerprint(hashes.SHA1()).hex().upper()}")
        print(f"De confianza para Windows: {'sí' if ca_trusted(ca_cert) else 'no'}")
        return 0
    driver = sql_metadata.available_driver()
    trusted = ca_trusted(ca_cert)
    print(f"Driver: {driver}. CA de prueba de confianza: {'sí' if trusted else 'no'}.")
    workdir = Path(tempfile.mkdtemp(prefix="bd-tls-lab-"))
    cases = [
        ("valido", leaves["valido"], "127.0.0.1",
         "TLS aceptado y login rechazado por el laboratorio (authentication)"),
        ("autofirmado", leaf("SSL_Self_Signed_Fallback", [], []), "127.0.0.1", "TLS rechazado: untrusted"),
        ("nombre", leaves["nombre"], "127.0.0.1", "TLS rechazado: name"),
    ]
    today = dt.date.today()

    def exception(start_days_ago: int, days: int) -> dict:
        approved = today - dt.timedelta(days=start_days_ago)
        return {"exception": {"mode": "trust_server_certificate", "approval_reference": "LAB-0001",
                              "reason": "Laboratorio local: certificado autofirmado sin CA de confianza",
                              "approved_by_role": "Laboratorio", "approved_at": approved.isoformat(),
                              "expires_at": (approved + dt.timedelta(days=days)).isoformat()}}
    self_signed = leaf("SSL_Self_Signed_Fallback", [], [])
    cases += [
        ("excepcion_trust", self_signed, "127.0.0.1",
         "TLS aceptado por la excepción y login rechazado por el laboratorio (authentication)", exception(0, 7)),
        ("excepcion_vencida", self_signed, "127.0.0.1", "TLS rechazado: untrusted", exception(10, 7)),
    ]
    results = []
    for name, (chain, key), host, expected, *tls in cases:
        r = run_case(name, chain, key, host, workdir, tls[0] if tls else None)
        if name in ("valido", "excepcion_trust"):
            ok = r["kind"] == "authentication" and "login7_recibido" in r["server_events"]
        else:
            ok = r.get("tls_cause") == expected.rsplit(" ", 1)[-1] and "login7_recibido" not in r["server_events"]
        pending = name in ("valido", "nombre") and not trusted
        status = "PENDIENTE (CA de prueba no instalada)" if pending and not ok else ("OK" if ok else "FALLO")
        results.append((name, status, expected, r))
    audit = (workdir / "audit.jsonl").read_text(encoding="utf-8") if (workdir / "audit.jsonl").exists() else ""
    leaked = any(LAB_PASSWORD in json.dumps(r) for *_, r in results) or LAB_PASSWORD in audit
    for name, status, expected, r in results:
        print(f"\n[{status}] {name}: esperado {expected}")
        print(f"  resultado: {r['kind']}{' / ' + r['tls_cause'] if r.get('tls_cause') else ''}")
        print(f"  mensaje:   {r['message']}")
        print(f"  servidor:  {', '.join(r['server_events']) or '-'}")
    if "18" not in (driver or ""):
        print("\n[OMITIDO] pinned: requiere ODBC Driver 18.1 o superior (no instalado).")
    print(f"\nContraseña sintética en salidas o auditoría: {'SÍ (FALLO)' if leaked else 'no'}")
    for f in workdir.iterdir():
        f.unlink()
    workdir.rmdir()
    return 1 if leaked or any(s == "FALLO" for _, s, _, _ in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
