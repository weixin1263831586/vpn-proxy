import os
import unittest


@unittest.skipUnless(os.name == "nt", "Requires native WinINet")
class WinInetRestoreTests(unittest.TestCase):
    def test_read_write_restore_current_user_lan(self):
        from client import wininet_settings
        original = wininet_settings.read()
        desired = [3, "127.0.0.1:17890", "<local>;localhost;127.0.0.1;[::1]", ""]
        try:
            wininet_settings.write(desired)
            self.assertEqual(wininet_settings.read(), desired)
        finally:
            wininet_settings.write(original)
        self.assertEqual(wininet_settings.read(), original)
