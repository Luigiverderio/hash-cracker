"""
identifier.py — descobre QUAL algoritmo provavelmente gerou um hash.

Ideia: olhar só para o texto do hash e usar pistas:
  - TAMANHO (número de caracteres): MD5 = 32, SHA1 = 40, SHA256 = 64, SHA512 = 128.
  - CONJUNTO DE CARACTERES: só hexadecimal (0-9, a-f)? base64? etc.
  - PREFIXO: bcrypt começa com "$2a$"/"$2b$", sha512crypt com "$6$", etc.

Como mais de um algoritmo pode ter o mesmo tamanho (ex.: MD5 e NTLM têm 32),
a função devolve uma LISTA de candidatos, do mais provável para o menos.
"""


def identify(hash_text):
    """
    Recebe o hash (string) e devolve uma lista de tipos possíveis,
    ex.: ["md5", "ntlm"].

    TODO:
      1. Limpar a string (tirar espaços das pontas).
      2. Checar prefixos especiais primeiro ($2b$, $6$, ...).
      3. Senão, olhar tamanho + se é só hexadecimal e montar a lista.
      4. Se não reconhecer nada, devolver lista vazia.
    """
    raise NotImplementedError("Implementar a identificação do tipo de hash")


def is_hex(text):
    """Retorna True se 'text' só tem caracteres hexadecimais. (função auxiliar)"""
    raise NotImplementedError
