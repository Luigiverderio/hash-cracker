# Arquitetura do hash-cracker

## Por que hash não "desencripta"

Um hash é uma função de **mão única**: a mesma entrada sempre gera a mesma saída, mas não dá para voltar da saída para a entrada. Por isso a única forma de "quebrar" é **adivinhar**: testar palavras, gerar o hash de cada uma e ver qual bate com o alvo. É o que esta ferramenta faz (ataque de dicionário).

## Módulos e responsabilidades

| Arquivo | Responsabilidade | Depende de |
|---|---|---|
| `main.py` | Lê os argumentos da linha de comando e orquestra os outros módulos | `identifier`, `cracker` |
| `identifier.py` | Olha o texto do hash e diz quais algoritmos podem tê-lo gerado | — |
| `hashing.py` | Gera o hash de uma palavra com um algoritmo específico | `hashlib` (padrão) |
| `cracker.py` | Percorre a wordlist, gera e compara os hashes | `hashing` |

Cada módulo faz uma coisa só. Isso deixa fácil testar cada parte isolada e trocar a implementação de uma sem mexer nas outras.

## Fluxo de dados

```
usuário
  │  python main.py --hash <H> --wordlist <W>
  ▼
main.py
  │  (se não informou o tipo)
  ├──────────────▶ identifier.identify(<H>)  ──▶  ["md5", ...]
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
main.py imprime o resultado
```

## Como identificar o tipo (pistas)

| Tipo | Tamanho (hex) | Pista extra |
|---|---|---|
| MD5 | 32 | só hexadecimal |
| SHA-1 | 40 | só hexadecimal |
| SHA-256 | 64 | só hexadecimal |
| SHA-512 | 128 | só hexadecimal |
| NTLM | 32 | mesmo tamanho do MD5 (ambíguo) |
| bcrypt | — | começa com `$2a$` / `$2b$` |

Como MD5 e NTLM têm o mesmo tamanho, `identify()` devolve uma **lista** de candidatos, não um só. Quem decide o que testar é o `main.py`.

## Decisões de projeto

- **Python + `hashlib`**: biblioteca padrão, sem dependência externa para o básico.
- **Wordlist lida por streaming** (uma linha por vez): não carrega o arquivo inteiro na memória, o que importa com listas grandes (ex.: rockyou).
- **Um módulo por etapa**: identificar / gerar / comparar são coisas separadas e testáveis.

## Ideias de evolução (depois do básico)

- Suporte a **salt** (hash do tipo `hash:salt`).
- **Brute force** além do dicionário (gerar combinações).
- Barra de progresso e velocidade (hashes/s).
- Detecção automática escolhendo o melhor candidato sozinha.
