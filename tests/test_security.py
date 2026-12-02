import os
import unittest
from unittest.mock import patch

from frida_mcp.security import (
    format_address,
    read_secret_from_env,
    require_allowed_remote_host,
)


class SecurityTests(unittest.TestCase):
    def test_address_formatting(self):
        self.assertEqual(format_address("127.0.0.1", 27042), "127.0.0.1:27042")
        self.assertEqual(format_address("::1", 27042), "[::1]:27042")
        with self.assertRaises(ValueError):
            format_address("localhost", 70000)

    def test_remote_hosts_default_to_loopback(self):
        require_allowed_remote_host("localhost", set())
        require_allowed_remote_host("127.0.0.1", set())
        with self.assertRaises(ValueError):
            require_allowed_remote_host("100.64.0.10", set())

    def test_explicit_remote_allowlist(self):
        require_allowed_remote_host("vivo", {"vivo"})

    def test_secret_is_read_from_environment(self):
        with patch.dict(os.environ, {"FRIDA_TOKEN": "secret"}):
            self.assertEqual(read_secret_from_env("FRIDA_TOKEN"), "secret")
        with self.assertRaises(ValueError):
            read_secret_from_env("MISSING_TOKEN")


if __name__ == "__main__":
    unittest.main()
