"""Inspección del certificado TLS que presenta un SQL Server (diagnóstico, no forma parte del MCP).

Hace solo el PRELOGIN de TDS y el handshake TLS para OBTENER el certificado; no envía LOGIN, credenciales ni consultas,
y cierra la conexión inmediatamente. No acepta el certificado para ningún uso: solo lo guarda en DER para que Windows
evalúe la cadena de confianza (X509Chain) por separado.
Uso: python inspect_sql_tls.py <host> <puerto> <salida.der>
"""
import socket
import ssl
import struct
import sys


def _packet(payload: bytes) -> bytes:
    return struct.pack(">BBHHBB", 0x12, 0x01, len(payload) + 8, 0, 1, 0) + payload


def _read_packet(sock: socket.socket) -> bytes:
    body = b""
    while True:
        header = _recv_exact(sock, 8)
        _, status, length = struct.unpack(">BBH", header[:4])
        body += _recv_exact(sock, length - 8)
        if status & 0x01:
            return body


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("conexión cerrada por el servidor")
        data += chunk
    return data


def main(host: str, port: int, out: str) -> int:
    # PRELOGIN: VERSION (6 bytes) + ENCRYPTION=ON (1 byte) + TERMINATOR.
    options = b"\x00" + struct.pack(">HH", 11, 6) + b"\x01" + struct.pack(">HH", 17, 1) + b"\xff"
    prelogin = options + b"\x00" * 6 + b"\x01"
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.sendall(_packet(prelogin))
        _read_packet(sock)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # solo para OBTENER el certificado; la evaluación la hace Windows después
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(incoming, outgoing, server_hostname=None)
        for _ in range(20):
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                data = outgoing.read()
                if data:
                    sock.sendall(_packet(data))
                incoming.write(_read_packet(sock))
        der = tls.getpeercert(binary_form=True)
        print(f"TLS: {tls.version()}")
    if not der:
        print("No se obtuvo certificado")
        return 1
    with open(out, "wb") as fh:
        fh.write(der)
    print(f"Certificado guardado ({len(der)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], int(sys.argv[2]), sys.argv[3]))
