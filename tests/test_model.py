import json
import os
import unittest
from unittest.mock import patch
from adapters import model


class Response:
    def __init__(self, content):
        self.content = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self, n): return self.content


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.settings = {"enabled": True, "endpoint": "https://api.example.com/v1", "model": "test-model"}
        self.facts = [{"id": "fact1", "status": "verified", "visibility": "public", "statement": "已核实内容"},
                      {"id": "secret1", "status": "internal", "visibility": "internal", "statement": "INTERNAL_MARKER"}]
    def test_configuration_never_exposes_key(self):
        with patch.dict(os.environ, {"GEO_MODEL_API_KEY": "secret-api-key"}):
            result = model.status(self.settings)
        self.assertEqual(result["status"], "configured")
        self.assertNotIn("secret-api-key", json.dumps(result))
    def test_rejects_unsafe_endpoints(self):
        for endpoint in ("http://example.com", "file:///etc/passwd", "https://user:pass@host/v1", "https://host/v1?key=secret"):
            with self.assertRaises(model.ModelError): model._endpoint({"endpoint": endpoint})
    def test_missing_credentials_is_not_success(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(model.status(self.settings)["status"], "unconfigured")
    def test_private_facts_filtered_and_citations_required(self):
        with patch.dict(os.environ, {"GEO_MODEL_API_KEY": "key"}), patch("urllib.request.build_opener") as opener:
            opener.return_value.open.return_value = Response("说明[事实:fact1]")
            result = model.generate_draft({"title": "任务"}, self.facts, {}, self.settings)
            request = opener.return_value.open.call_args.args[0]
            self.assertNotIn("INTERNAL_MARKER", request.data.decode())
            self.assertIn("待技术与市场审核", result)
    def test_unknown_citation_is_blocked(self):
        with patch.dict(os.environ, {"GEO_MODEL_API_KEY": "key"}), patch("urllib.request.build_opener") as opener:
            opener.return_value.open.return_value = Response("无依据内容[事实:unknown]")
            with self.assertRaises(model.ModelError): model.generate_draft({}, self.facts, {}, self.settings)


if __name__ == "__main__": unittest.main()
