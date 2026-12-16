"""Transporte HTTP simulado: nunca abre conexiones de red."""
import json
import urllib.parse

from azure_devops import HttpResponse

# Valor sintético; no es un PAT real.
FAKE_PAT = "synthetic-test-pat-0000000000000000"
SHA = "0123456789abcdef0123456789abcdef01234567"


def json_response(payload, status=200, headers=None):
    hdrs = {"content-type": "application/json; charset=utf-8"}
    hdrs.update(headers or {})
    return HttpResponse(status=status, headers=hdrs, body=json.dumps(payload).encode("utf-8"))


def raw_response(body: bytes, status=200, content_type="application/octet-stream"):
    return HttpResponse(status=status, headers={"content-type": content_type}, body=body)


class FakeTransport:
    """Devuelve respuestas en orden y registra cada solicitud."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, headers, timeout, max_bytes):
        self.calls.append({"url": url, "headers": dict(headers), "timeout": timeout, "max_bytes": max_bytes})
        if not self.responses:
            raise AssertionError("Solicitud HTTP inesperada")
        response = self.responses.pop(0)
        # Emula el transporte real: nunca lee más de max_bytes + 1.
        return HttpResponse(response.status, response.headers, response.body[: max_bytes + 1])

    def query(self, index=-1):
        return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.calls[index]["url"]).query))

    def path(self, index=-1):
        return urllib.parse.urlsplit(self.calls[index]["url"]).path


class RoutedTransport:
    """Transporte de Boards: responde según (método, sufijo de ruta) y registra cada solicitud."""

    def __init__(self, routes):
        # routes: lista de (método, sufijo_de_ruta, respuesta | [respuestas] | callable(call) -> respuesta)
        self.routes = [(m, s, r if callable(r) or not isinstance(r, list) else list(r)) for m, s, r in routes]
        self.calls = []

    def __call__(self, method, url, headers, body, timeout, max_bytes):
        parts = urllib.parse.urlsplit(url)
        call = {"method": method, "url": url, "path": parts.path, "headers": dict(headers),
                "query": dict(urllib.parse.parse_qsl(parts.query)),
                "body": json.loads(body) if body else None, "timeout": timeout, "max_bytes": max_bytes}
        self.calls.append(call)
        for route_method, suffix, response in self.routes:
            if route_method == method and parts.path.endswith(suffix):
                if callable(response):
                    response = response(call)
                elif isinstance(response, list):
                    response = response.pop(0) if len(response) > 1 else response[0]
                return HttpResponse(response.status, response.headers, response.body[: max_bytes + 1])
        raise AssertionError(f"Solicitud HTTP inesperada: {method} {parts.path}")

    def calls_to(self, suffix, method=None):
        return [c for c in self.calls if c["path"].endswith(suffix) and (method is None or c["method"] == method)]
