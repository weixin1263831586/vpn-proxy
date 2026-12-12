import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "nt", "Requires native Windows Job Objects")
class WindowsOwnershipTests(unittest.TestCase):
    def test_parent_termination_reclaims_child(self):
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        with tempfile.TemporaryDirectory() as directory:
            pidfile = Path(directory) / "child.pid"
            script = ("from client.windows_adapter import own_process_tree; "
                      "import subprocess,sys,time,pathlib; own_process_tree(); "
                      "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(120)']); "
                      "pathlib.Path(sys.argv[1]).write_text(str(p.pid)); time.sleep(120)")
            parent = subprocess.Popen([sys.executable, "-c", script, str(pidfile)], cwd=ROOT)
            handle = None
            try:
                deadline = time.monotonic() + 15
                while not pidfile.is_file() or not pidfile.read_text():
                    self.assertIsNone(parent.poll(), "supervisor exited before starting child")
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.1)
                handle = kernel.OpenProcess(0x00100001, False, int(pidfile.read_text()))
                self.assertTrue(handle)
                parent.kill()
                parent.wait(timeout=10)
                self.assertEqual(kernel.WaitForSingleObject(handle, 10000), 0)
            finally:
                if parent.poll() is None:
                    parent.kill()
                    parent.wait(timeout=10)
                if handle:
                    if kernel.WaitForSingleObject(handle, 0) != 0:
                        kernel.TerminateProcess(handle, 1)
                    kernel.CloseHandle(handle)
