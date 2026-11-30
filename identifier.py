"""
identifier.py — identifica o tipo de hash a partir do texto dele.

Ideia: olhar para o hash e usar pistas (várias técnicas):
  - TAMANHO (número de caracteres): MD5 = 32, SHA1 = 40, SHA256 = 64, SHA512 = 128.
  - CONJUNTO DE CARACTERES: só hexadecimal (0-9, a-f)? base64? etc.
  - PREFIXO: bcrypt começa com "$2a$"/"$2b$", etc.
"""


def identify(hash_text):
    """
    Recebe o hash (string) e devolve o tipo identificado.

    TODO:
      1. Limpar a string (tirar espaços das pontas).
      2. Checar prefixos especiais primeiro ($2b$, ...).
      3. Senão, olhar o tamanho + se é só hexadecimal.
      4. Se não reconhecer, decidir o que retornar (None, erro, etc.).
    """
    raise NotImplementedError("Implementar a identificação do tipo de hash")


def is_hex(text):
    """Retorna True se 'text' só tem caracteres hexadecimais. (função auxiliar)"""
    raise NotImplementedError
