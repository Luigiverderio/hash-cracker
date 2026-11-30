"""
Testes do identifier. Rode com:  python -m pytest  (ou  python -m unittest)

Os testes abaixo estão marcados para pular até você implementar identify().
Tire o @skip quando começar.
"""

import unittest

from identifier import identify


class TestIdentify(unittest.TestCase):

    @unittest.skip("implementar identify() primeiro")
    def test_md5(self):
        # MD5 de "password" tem 32 caracteres hex -> md5 deve estar entre os candidatos
        resultado = identify("5f4dcc3b5aa765d61d8327deb882cf99")
        self.assertIn("md5", resultado)

    @unittest.skip("implementar identify() primeiro")
    def test_sha1(self):
        # 40 caracteres hex
        resultado = identify("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8")
        self.assertIn("sha1", resultado)

    @unittest.skip("implementar identify() primeiro")
    def test_desconhecido(self):
        # texto que não parece hash nenhum -> lista vazia
        self.assertEqual(identify("nao-eh-hash"), [])


if __name__ == "__main__":
    unittest.main()
