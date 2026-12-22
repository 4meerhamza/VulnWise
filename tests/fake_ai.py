"""A small web server that answers like an AI service, so tests need no internet and no model."""

import json
from http.server import BaseHTTPRequestHandler

ANSWER = {"explanation": "The name goes into the SQL text.", "attack": "' OR '1'='1", "fix": "Use a parameter.",
          "fixed_code": "db.execute(q, (name,))", "opinion": "true_positive", "reason": "Line 7 has no check."}


class FakeAI(BaseHTTPRequestHandler):
    """Acts like Ollama and like an OpenAI-compatible service."""

    status, seen, text = 200, [], json.dumps(ANSWER)

    def _reply(self, status, data, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_GET(self):
        self._reply(200, {"models": [{"name": "small:1b"}, {"name": "big:9b"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen.append((self.path, dict(self.headers), body))
        if self.status == 302:
            self._reply(302, {}, [("Location", "http://localhost:1/steal")])
        elif self.status == 400 and "response_format" not in body:
            self._reply(200, {"choices": [{"message": {"content": self.text}}]})
        elif self.status != 200:
            self._reply(self.status, {"error": {"message": "problem"}})
        elif self.path == "/api/chat":
            self._reply(200, {"message": {"content": self.text}})
        else:
            self._reply(200, {"choices": [{"message": {"content": self.text}}]})

    def log_message(self, *args):
        pass
