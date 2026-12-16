import unittest
from pathlib import Path


class ClientDisconnectHandlingTests(unittest.TestCase):
    def test_route_does_not_attempt_a_second_response_after_client_disconnect(self):
        source = Path("app.py").read_text(encoding="utf-8")
        disconnect = source.index(
            "except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):"
        )
        generic = source.index('except Exception as e:\n            return self._json(500, {"error": "Internal server error"})')
        self.assertLess(disconnect, generic)
        self.assertIn("            return None", source[disconnect:generic])


if __name__ == "__main__":
    unittest.main()
