"""Verify exact search-space feedback in a terminal and all CLI hasher dispatches."""
import argparse
import errno
import hashlib
import os
import pty
import select
import subprocess
import time
import unittest

parser = argparse.ArgumentParser()
parser.add_argument('--binary', required=True)
args = parser.parse_args()


class MaskCLI(unittest.TestCase):
    def test_all_hash_algorithms(self):
        for algorithm in ('md5', 'sha1', 'sha256', 'sha512', 'sha3-256', 'sha3-512'):
            with self.subTest(algorithm=algorithm):
                target = hashlib.new(algorithm.replace('-', '_'), b'Sec42').hexdigest()
                result = subprocess.run([args.binary, '--hash', target, '--type', algorithm,
                                         '--mask', 'Sec?d?d', '--threads', '2'],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, 'Sec42\n')
                self.assertNotIn('\x1b', result.stdout + result.stderr)

    def test_terminal_displays_exact_keyspace(self):
        master, slave = pty.openpty()
        target = hashlib.sha256(b'Sec42').hexdigest()
        try:
            with subprocess.Popen([args.binary, '--hash', target, '--type', 'sha256',
                                   '--mask', 'Sec?d?d', '--threads', '2'],
                                  stdout=slave, stderr=slave) as process:
                os.close(slave)
                slave = None
                output = bytearray()
                deadline = time.monotonic() + 20
                while True:
                    if time.monotonic() >= deadline:
                        process.kill()
                        self.fail('Terminal execution timed out')
                    if not select.select([master], [], [], 0.1)[0]:
                        continue
                    try:
                        chunk = os.read(master, 65536)
                    except OSError as error:
                        if error.errno == errno.EIO:
                            break
                        raise
                    if not chunk:
                        break
                    output.extend(chunk)
                self.assertEqual(process.wait(timeout=5), 0)
                text = output.decode()
                self.assertIn('Mask (100 candidates)', text)
                self.assertIn('Sec42', text)
                self.assertIn('CRACKED', text)
        finally:
            os.close(master)
            if slave is not None:
                os.close(slave)


if __name__ == '__main__':
    unittest.main(argv=[__file__])
