"""
hashing.py — gera o hash de uma palavra usando um algoritmo escolhido.

É o "espelho" do identifier: aqui a gente de fato calcula o hash de cada
palavra candidata, para depois comparar com o hash alvo.

A biblioteca padrão `hashlib` já tem md5, sha1, sha256, sha512 etc.
"""

import hashlib  # noqa: F401  (vai ser usado quando implementar)


def hash_word(word, algorithm):
    """
    Recebe uma palavra (str) e o nome do algoritmo (str, ex.: "md5")
    e devolve o hash em texto hexadecimal (str).

    TODO:
      1. Transformar a palavra em bytes (word.encode()).
      2. Escolher a função certa do hashlib conforme 'algorithm'.
      3. Devolver o .hexdigest().
      4. Se o algoritmo não for suportado, levantar um erro claro.
    """
    raise NotImplementedError("Implementar a geração de hash")


def supported_algorithms():
    """Devolve a lista de algoritmos que esta ferramenta sabe gerar."""
    raise NotImplementedError
