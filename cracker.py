"""
cracker.py — o motor do ataque de dicionário.

Junta as peças: para cada palavra da wordlist, gera o hash (hashing.py) e
compara com o hash alvo. A primeira que bater é a resposta.
"""

from hashing import hash_word  # noqa: F401  (vai ser usado quando implementar)


def crack(target_hash, wordlist_path, algorithm):
    """
    Tenta achar a palavra cujo hash é igual a 'target_hash'.

    target_hash   -> o hash que queremos quebrar (str)
    wordlist_path -> caminho do arquivo com as palavras candidatas
    algorithm     -> qual algoritmo usar para gerar os hashes (str)

    Devolve a palavra encontrada (str) ou None se não achar.

    TODO:
      1. Abrir o arquivo da wordlist e ler linha por linha
         (usar um gerador para não carregar tudo na memória).
      2. Para cada palavra: gerar o hash com hash_word(palavra, algorithm).
      3. Comparar com target_hash (atenção a maiúsculas/minúsculas).
      4. Se bater, retornar a palavra na hora. Se acabar, retornar None.
    """
    raise NotImplementedError("Implementar o motor do ataque de dicionário")


def load_wordlist(wordlist_path):
    """Gerador que devolve uma palavra por vez, já sem o \\n. (função auxiliar)"""
    raise NotImplementedError
