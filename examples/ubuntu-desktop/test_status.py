# SPDX-License-Identifier: GPL-2.0-only
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from status import gpu_summary, uart_summary
from el1_profile import summarize


class ProfileTest(unittest.TestCase):
    def test_invalid_intervals(self):
        a = {'time': 1, 'cpus': {'cpu0': {'run_calls': 5}}}
        with self.assertRaisesRegex(ValueError, 'invalid interval'):
            summarize(a, a)
        with self.assertRaisesRegex(ValueError, 'changed vCPU'):
            summarize(a, {'time': 2, 'cpus': {}})
        with self.assertRaisesRegex(ValueError, 'counter reset'):
            summarize(a, {'time': 2, 'cpus': {'cpu0': {'run_calls': 4}}})


class UartTest(unittest.TestCase):
    def test_reboot_and_panic(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'boot.uart'
            log.write_bytes(b'\xffEDK2\r\n')
            self.assertEqual(uart_summary(log), 'no boot marker')
            with log.open('ab') as stream:
                stream.write(b'[0] Linux version 7.0\n[1] Kernel panic - not syncing: test\x1b[0m\n')
            result = uart_summary(log)
            self.assertIn('PANIC line 3', result)
            self.assertNotIn('\x1b', result)
            with log.open('ab') as stream:
                stream.write(b'[0] Linux version 7.0\n[1] Run /init as init process\n')
            self.assertEqual(uart_summary(log), 'kernel starting init')

    def test_grub_after_reset(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'boot.uart'
            log.write_bytes(b'Kernel panic - not syncing: old\nUEFI firmware (version test)\nGNU GRUB 2.14\n')
            self.assertTrue(uart_summary(log).startswith('GRUB'))

    def test_gpu(self):
        replies = {'x-query-virtio': [{'name': 'virtio-gpu', 'path': '/gpu'}],
                   'x-query-virtio-status': {'started': False}}
        def command(name, **args):
            return replies[name]
        self.assertIn('not ready', gpu_summary(command))
        replies['x-query-virtio-status']['started'] = True
        self.assertIn('unavailable', gpu_summary(command))
        replies['x-query-virtio-queue-status'] = {'used-idx': 680}
        self.assertIn('used-idx=680', gpu_summary(command))

    def test_offline_selection_without_qmp(self):
        with tempfile.TemporaryDirectory() as directory:
            old = Path(directory) / '20261226-235959.uart'
            old.write_bytes(b'Kernel panic - not syncing: old\n')
            (Path(directory) / '20261227-000000.uart').write_bytes(b'Linux version 7.0\n')
            command = [sys.executable, str(Path(__file__).resolve().with_name('status.py')), 'uart']
            self.assertIn('Linux kernel', subprocess.check_output(command, cwd=directory, text=True))
            self.assertIn('PANIC', subprocess.check_output(command + ['--log', old], cwd=directory, text=True))


if __name__ == '__main__':
    unittest.main()
