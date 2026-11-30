"""
main.py — ponto de entrada da ferramenta (linha de comando).

Responsabilidade: ler os argumentos do usuário, chamar os módulos na ordem
certa e imprimir o resultado. A lógica de verdade mora nos outros arquivos.

Uso pretendido:
    python main.py --hash <HASH> --wordlist wordlists/exemplo.txt
    python main.py --hash <HASH> --wordlist wordlists/exemplo.txt --type md5
"""

import argparse  # noqa: F401  (vai ser usado quando implementar)

# from identifier import identify
# from cracker import crack


def main():
    """
    TODO:
      1. Montar o argparse: --hash (obrigatório), --wordlist (obrigatório),
         --type (opcional; se não vier, usar o identifier).
      2. Se não veio --type, chamar identify() e decidir qual candidato testar.
      3. Chamar crack() e mostrar o resultado (achou / não achou).
    """
    raise NotImplementedError("Implementar a CLI que junta tudo")


if __name__ == "__main__":
    main()
