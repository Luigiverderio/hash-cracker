# hash-cracker

Ferramenta de linha de comando, em Python, para recuperação da palavra original a partir de um hash, por meio de ataque de dicionário. Projeto desenvolvido na InsperSec.

## Funcionamento

O ataque de dicionário é dividido em três etapas:

1. **Identificação** — determina o tipo do hash a partir de características do próprio texto (comprimento, conjunto de caracteres e formato).
2. **Geração** — calcula o hash de cada palavra de uma wordlist utilizando o algoritmo identificado.
3. **Comparação** — confronta cada hash gerado com o hash alvo. Quando há coincidência, a palavra testada corresponde à original.

## Estrutura do projeto

```
hash-cracker/
├── main.py            # ponto de entrada; interpreta os argumentos e orquestra os módulos
├── identifier.py      # identifica o tipo do hash
├── hashing.py         # gera o hash de uma palavra (md5, sha1, sha256, ...)
├── cracker.py         # percorre a wordlist, gera e compara os hashes
├── wordlists/         # listas de palavras candidatas (uma por linha)
│   └── exemplo.txt
├── docs/
│   └── arquitetura.md
├── tests/
│   └── test_identifier.py
├── requirements.txt
└── .gitignore
```

## Requisitos

- Python 3.x. As funções básicas utilizam apenas a biblioteca padrão (`hashlib`), sem dependências externas.

## Uso

```bash
python main.py --hash <HASH> --wordlist wordlists/exemplo.txt
```

> A implementação está em desenvolvimento. Os módulos contêm stubs documentados indicando o que deve ser implementado em cada etapa.

## Roadmap

- [x] Estrutura e documentação
- [ ] `identifier.py` — identificação do tipo do hash
- [ ] `hashing.py` — geração de hashes
- [ ] `cracker.py` — motor do ataque de dicionário
- [ ] `main.py` — interface de linha de comando
- [ ] Testes
