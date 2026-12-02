"""Exercise real terminal output and redirected output without changing the renderer."""
import argparse
import errno
import hashlib
import os
from pathlib import Path
import pty
import select
import subprocess
import tempfile
import time
import unittest

parser = argparse.ArgumentParser()
parser.add_argument('--binary', required=True)
parser.add_argument('--source-dir', required=True)
args, remaining = parser.parse_known_args()
BINARY = str(Path(args.binary).resolve())
SOURCE = Path(args.source_dir).resolve()
ALGORITHMS = {
    'md5': ('MD5', hashlib.md5),
    'sha1': ('SHA1', hashlib.sha1),
    'sha256': ('SHA256', hashlib.sha256),
    'sha512': ('SHA512', hashlib.sha512),
    'sha3-256': ('SHA3-256', hashlib.sha3_256),
    'sha3-512': ('SHA3-512', hashlib.sha3_512),
}


class DetectionCLI(unittest.TestCase):
    def run_cli(self, algorithm, *, automatic=False, terminal=False, batch=False,
                plaintext=b'password'):
        digest = ALGORITHMS[algorithm][1](plaintext).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            command = [BINARY, '--threads', '2', '--wordlist',
                       str(SOURCE / 'tests/data/small_wordlist.txt')]
            if batch:
                targets = Path(directory) / 'targets.txt'
                targets.write_text(digest + '\n')
                command += ['--hash-file', str(targets)]
            else:
                command += ['--hash', digest]
            if not automatic:
                command += ['--type', algorithm]
            if not terminal:
                result = subprocess.run(command, capture_output=True, timeout=20)
                return result.returncode, result.stdout.decode(), result.stderr.decode()
            master, slave = pty.openpty()
            try:
                with subprocess.Popen(command, stdout=slave, stderr=slave) as process:
                    os.close(slave)
                    slave = None
                    output = bytearray()
                    deadline = time.monotonic() + 20
                    while True:
                        if time.monotonic() >= deadline:
                            process.kill()
                            self.fail('Terminal execution timed out')
                        ready, _, _ = select.select([master], [], [], 0.1)
                        if not ready:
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
                    return process.wait(timeout=5), output.decode(), ''
            finally:
                os.close(master)
                if slave is not None:
                    os.close(slave)

    def test_unique_auto_hypotheses_in_terminal(self):
        for algorithm in ('md5', 'sha1'):
            with self.subTest(algorithm=algorithm):
                status, output, _ = self.run_cli(algorithm, automatic=True, terminal=True)
                self.assertEqual(status, 0)
                self.assertIn(ALGORITHMS[algorithm][0] + ' (auto-detectado)', output)
                self.assertIn('unica entre os suportados', output)
                self.assertNotIn('ambigua', output)
                self.assertIn('\x1b[32m│   Algoritmo: ' + ALGORITHMS[algorithm][0], output)

    def test_ambiguous_auto_hypotheses_in_terminal(self):
        for algorithm, alternative in (('sha256', 'SHA3-256'), ('sha512', 'SHA3-512')):
            for batch in (False, True):
                with self.subTest(algorithm=algorithm, batch=batch):
                    status, output, _ = self.run_cli(
                        algorithm, automatic=True, terminal=True, batch=batch)
                    self.assertEqual(status, 0)
                    self.assertIn(ALGORITHMS[algorithm][0] + ' (auto-detectado)', output)
                    self.assertIn('Confianca: ambigua; hipoteses: ' +
                                  ALGORITHMS[algorithm][0] + ', ' + alternative, output)
                    self.assertIn('\x1b[33m│   Algoritmo: ' + ALGORITHMS[algorithm][0], output)
                    self.assertIn('password', output)
                    self.assertIn('Algorithm: ' + ALGORITHMS[algorithm][0] +
                                  ' (auto-detectado; hipotese por tamanho)', output)
                    self.assertNotIn('Warning:', output)

    def test_explicit_choice_in_terminal(self):
        for algorithm, (name, _) in ALGORITHMS.items():
            for batch in (False, True):
                with self.subTest(algorithm=algorithm, batch=batch):
                    status, output, _ = self.run_cli(algorithm, terminal=True, batch=batch)
                    self.assertEqual(status, 0)
                    self.assertIn(name + ' (especificado)', output)
                    self.assertIn('Algorithm: ' + name + ' (especificado pelo usuario)', output)
                    self.assertNotIn('auto-detectado', output)
                    self.assertNotIn('hipoteses:', output)
                    self.assertIn('\x1b[32m│   Algoritmo: ' + ALGORITHMS[algorithm][0], output)

    def test_exhausted_result_shows_selection_origin(self):
        for automatic in (False, True):
            with self.subTest(automatic=automatic):
                status, output, _ = self.run_cli('sha256', automatic=automatic, terminal=True,
                                                 plaintext=b'not-in-the-fixture')
                self.assertEqual(status, 1)
                origin = ('auto-detectado; hipotese por tamanho' if automatic
                          else 'especificado pelo usuario')
                self.assertIn('Algorithm: SHA256 (' + origin + ')', output)

    def test_redirected_results_remain_plain(self):
        for algorithm in ALGORITHMS:
            automatic_options = (False,) if algorithm.startswith('sha3-') else (False, True)
            for automatic in automatic_options:
                for batch in (False, True):
                    with self.subTest(algorithm=algorithm, automatic=automatic, batch=batch):
                        status, output, stderr = self.run_cli(
                            algorithm, automatic=automatic, batch=batch)
                        self.assertEqual(status, 0)
                        self.assertNotIn('\x1b', output + stderr)
                        if batch:
                            self.assertIn('SUMMARY cracked=1', output)
                        else:
                            self.assertEqual(output, 'password\n')
                        if automatic and algorithm in ('sha256', 'sha512'):
                            self.assertIn('ambiguous', stderr)
                        else:
                            self.assertEqual(stderr, '')

    def test_redirected_exhaustion_remains_plain(self):
        status, output, stderr = self.run_cli('sha256', automatic=True,
                                             plaintext=b'not-in-the-fixture')
        self.assertEqual(status, 1)
        self.assertEqual(output, 'NOT FOUND\n')
        self.assertIn('ambiguous', stderr)
        self.assertNotIn('\x1b', output + stderr)


if __name__ == '__main__':
    unittest.main(argv=[__file__] + remaining)
