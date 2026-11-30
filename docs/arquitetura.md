# Arquitetura

Este documento descreve a organização interna do hash-cracker: a responsabilidade de cada módulo, o fluxo de dados entre eles e as referências usadas na etapa de identificação.

## Módulos e responsabilidades

| Módulo | Responsabilidade | Dependências |
|---|---|---|
| `main.py` | Interpreta os argumentos da linha de comando e orquestra os demais módulos | `identifier`, `cracker` |
| `identifier.py` | Identifica o tipo do hash a partir do seu texto | — |
| `hashing.py` | Gera o hash de uma palavra com um algoritmo específico | `hashlib` (biblioteca padrão) |
| `cracker.py` | Percorre a wordlist, gera e compara os hashes | `hashing` |

Cada módulo possui uma única responsabilidade, o que facilita o teste isolado de cada etapa e a substituição de uma implementação sem impacto nas demais.

## Fluxo de dados

```
usuário
  │  python main.py --hash <H> --wordlist <W>
  ▼
main.py
  │  (quando o tipo não é informado)
  ├──────────────▶ identifier.identify(<H>)  ──▶  tipo do hash
  │
  ▼
cracker.crack(<H>, <W>, tipo)
  │   para cada palavra da wordlist:
  │      hashing.hash_word(palavra, tipo)  ──▶  hash gerado
  │      compara com <H>
  ▼
palavra encontrada  (ou None)
  │
  ▼
main.py apresenta o resultado
```

## Referência para identificação

| Tipo | Comprimento (hex) | Formato |
|---|---|---|
| MD5 | 32 | apenas hexadecimal |
| SHA-1 | 40 | apenas hexadecimal |
| SHA-256 | 64 | apenas hexadecimal |
| SHA-512 | 128 | apenas hexadecimal |
| bcrypt | — | prefixo `$2a$` / `$2b$` |
