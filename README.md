# hash-cracker

Ferramenta de linha de comando, em Python, que tenta **descobrir a palavra original por trás de um hash**. Projeto de estudo da **InsperSec**.

> ⚠️ **Uso educacional e autorizado.** Rode isto só contra hashes seus ou de um ambiente em que você tem permissão explícita (CTF, laboratório, pentest contratado). Quebrar senha de terceiros sem autorização é crime.

## Como funciona (a ideia)

O ataque é de **dicionário**: a gente não "desencripta" o hash (hash é via de mão única). A gente adivinha.

1. **Identificar** o tipo de hash a partir do próprio texto dele (tamanho, caracteres, prefixo).
2. **Gerar** o hash de cada palavra candidata de uma wordlist, usando o mesmo algoritmo.
3. **Comparar** cada hash gerado com o hash alvo. Se bater, a palavra candidata é a senha.

```
hash alvo:  5f4dcc3b5aa765d61d8327deb882cf99   (MD5)
candidatos: "123456"   -> e10adc39...   X
            "senha"    -> 999e3cc5...   X
            "password" -> 5f4dcc3b...   OK  achou!
```

## Arquitetura

Um módulo por responsabilidade, pra ficar fácil de testar e evoluir cada parte sozinha:

```
hash-cracker/
├── main.py            # ponto de entrada: lê os argumentos e junta as peças
├── identifier.py      # descobre QUAL algoritmo gerou o hash
├── hashing.py         # gera o hash de uma palavra (md5, sha1, sha256, ...)
├── cracker.py         # motor do ataque: percorre a wordlist e compara
├── wordlists/         # listas de palavras candidatas (uma por linha)
│   └── exemplo.txt
├── docs/
│   └── arquitetura.md # explicação mais detalhada do desenho
├── tests/
│   └── test_identifier.py
├── requirements.txt
└── .gitignore
```

Fluxo: `main.py` -> `identifier.py` (que tipo é?) -> `cracker.py` (percorre a wordlist usando `hashing.py` pra gerar e comparar). Detalhes em [`docs/arquitetura.md`](docs/arquitetura.md).

## Como usar (quando estiver pronto)

```bash
python main.py --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist wordlists/exemplo.txt
```

A implementação ainda está em aberto — os arquivos têm os stubs comentados com o que falta fazer.

## Status

- [x] Estrutura e documentação
- [ ] `identifier.py` — identificação do tipo de hash
- [ ] `hashing.py` — geração de hashes
- [ ] `cracker.py` — motor do ataque de dicionário
- [ ] `main.py` — CLI juntando tudo
- [ ] Testes
