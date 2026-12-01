# Hash Cracker

![Mode](https://img.shields.io/badge/Mode-Team-402)
![Difficulty](https://img.shields.io/badge/Difficulty-N4_Avan%C3%A7ado-orange)
![Stack](https://img.shields.io/badge/Stack-C%2B%2B-00599C)

> Ferramenta multi-threaded de quebra de hash com ataques de dicionário, força bruta e mutação baseada em regras.

> [!NOTE]
> **Sucessor de:** [`Hash_ID`](../../Individual/Hash_ID/README.md) — identifique hashes primeiro, depois quebre-os.

_Esta é uma visão geral rápida — teoria de segurança, arquitetura e orientações completas estão nos [/learn](./learn/00-OVERVIEW.md)._

## 🎯 Objective

Construir uma ferramenta multi-threaded de quebra de hashes que suporta ataques de dicionário, força bruta e mutação baseada em regras, com detecção automática do algoritmo e exibição de progresso em tempo real.

## 🧠 Learning Outcomes

- Como funciona a quebra de hashes (dicionário, brute force, regras)
- C++ moderno (C++23): concorrência, threads, particionamento de trabalho
- CMake e build systems
- Wordlists mapeadas em memória (zero-copy para arquivos grandes)
- Otimização de busca e particionamento de keyspace
- Medição do custo real de quebrar um hash

## � Caso tenha dificuldades com a base do projeto

> [!NOTE]
> Este projeto exige conforto com C++ e concorrência. Os módulos `learn/` cobrem o essencial, mas estes recursos ajudam a recuperar a base rapidamente.

- [C++ Multithreading Tutorial — freeCodeCamp.org](https://youtu.be/gvQGKRlgop4?si=wtGQfEuwxbX5bIoT) — explicação prática de threads e sincronização
- [C++ Build System Tutorial | CMake — The Cherno](https://youtu.be/5glH8dGoeCA?si=tCf6lnGwIYWTp1qx) — introdução rápida ao CMake
- [Hash Cracking Basics — Null Byte](https://youtu.be/1yaHe7zWg1k?si=qGC1LDWNtKH-5aN2) — conceitos práticos sobre ataques de dicionário e força bruta

## 🛠️ Scope

### MVP

- Concluir os **Desafios 1–3 (fáceis)** em `learn/04-CHALLENGES.md`: suporte a SHA3, quebra em lote e exibição colorida do tipo de hash.
- Manter funcionando a quebra por dicionário, a detecção automática, o particionamento de trabalho e a execução multi-threaded que sustentam a base do projeto.
- Demonstrar cada desafio com testes automatizados e uma execução usando as wordlists de demonstração.

### Stretch

- **Desafios 4–6 (intermediários):** arquivo de regras personalizado, retomada por arquivo de progresso e ataque de máscara.

### Conquer

- **Desafios 7–9 (avançados/especialista):** rainbow table, aceleração por GPU e quebra distribuída.
- **Desafio 10 (desempenho):** suíte de benchmark comparando algoritmos, ataques e configurações de threads.

## ✅ Definition of Done

- [ ] Compila com CMake e CCache sem erros
- [ ] `hashcracker --hash <hash> --wordlist <file>` quebra hashes de demonstração
- [ ] Ataques de dicionário, brute force e regras funcionam
- [ ] Multi-threading com particionamento de trabalho sem contenção
- [ ] Testes automatizados passam
- [ ] Completar os desafios definidos no MVP (Desafios 1–3) em `learn/04-CHALLENGES.md`

## 🧪 Validation

```bash
hashcracker --hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 \
  --wordlist wordlists/10k-most-common.txt
# ✔ QUEBRADO: password
```

Teste com os [hashes de demonstração](#hashes-de-demonstração) abaixo.

### Quebra em lote (`--hash-file`)

No servidor `sec`, execute a partir da raiz do projeto após compilar. Crie um
arquivo com um hash por linha e escolha um algoritmo para todo o lote:

```bash
cat > /tmp/hashcracker-alvos-demo.txt <<'EOF'
5f4dcc3b5aa765d61d8327deb882cf99
00000000000000000000000000000000
linha-invalida
EOF

./build/release/hashcracker --hash-file /tmp/hashcracker-alvos-demo.txt \
  --type md5 --wordlist tests/data/small_wordlist.txt --threads 2 \
  --output /tmp/hashcracker-resultado-demo.json
```

O resultado deve mostrar `password` para o primeiro hash, o segundo como não
encontrado e a linha 3 como inválida. O relatório JSON inclui `cracked`,
`uncracked`, `invalid_lines` e estatísticas da execução. Linhas vazias são
ignoradas, hashes são normalizados para minúsculas e duplicatas são contadas
uma única vez como alvo.

Use `--hash-file` ou `--hash`, nunca os dois juntos. O código de saída é `0`
quando pelo menos um alvo é encontrado e `1` quando nenhum é encontrado ou
ocorre um erro. Com `--output`, falhas ao abrir, escrever ou fechar o relatório
são informadas em stderr e resultam em código `1`, mesmo que haja alvos
encontrados. A pasta de destino precisa existir.

## 🎬 Demo

Execute a ferramenta com os hashes de demonstração e explique:

- Como o ataque de dicionário funciona e por que wordlists importam
- Como o brute force particiona o keyspace entre threads
- Como as regras geram mutações de candidatos
- Como o particionamento de trabalho evita contenção entre threads

## 👥 Suggested Team Breakdown

| Workstream    | Responsabilidade                                                        |
| ------------- | ----------------------------------------------------------------------- |
| **Hash**      | Detecção de algoritmo, interface de hashing (MD5, SHA1, SHA256, SHA512) |
| **Attack**    | Dicionário, brute force, particionamento de keyspace                    |
| **Rules**     | Sistema de mutação baseada em regras                                    |
| **IO**        | Carregamento de wordlists, mapeamento em memória, entrada/saída         |
| **Threading** | Particionamento de trabalho, sincronização, progresso                   |
| **Display**   | Interface de terminal, barra de progresso, ETA                          |

> **Dica:** cada workstream pode ser desenvolvido em paralelo se as interfaces forem definidas primeiro. Combine os módulos na fase de integração.

## Milestones

| Milestone            | Prazo estimado | Entregável (referência `learn/`)                                                                         |
| -------------------- | -------------- | -------------------------------------------------------------------------------------------------------- |
| M1 — Fundação        | Semana 1       | CMake setup, detecção de hash, interface de hashing (ver `learn/00-OVERVIEW.md`, `learn/01-CONCEPTS.md`) |
| M2 — Ataques básicos | Semana 2       | Dicionário + brute force em single-thread (ver `learn/03-IMPLEMENTATION.md`)                             |
| M3 — Regras          | Semana 3       | Sistema de mutação baseada em regras (ver `learn/03-IMPLEMENTATION.md`, `learn/04-CHALLENGES.md`)        |
| M4 — Concorrência    | Semana 4       | Multi-threading com particionamento de trabalho (ver `learn/03-IMPLEMENTATION.md`)                       |
| M5 — Integração      | Semana 5       | Integração de todos os módulos, testes, demo (ver `learn/04-CHALLENGES.md`)                              |

## 🚀 Getting Started

O projeto compila e executa nativamente em **macOS e Linux**. Docker é opcional.
Instale um compilador com `<expected>`, `<format>` e `<print>` de C++23,
CMake 3.25+, Ninja, OpenSSL e Boost (program_options).

No **macOS**, use Xcode Command Line Tools atualizado (AppleClang/libc++)
e as bibliotecas do Homebrew, para manter compilador e dependências compatíveis:

```bash
xcode-select --install  # apenas se as Command Line Tools não estiverem instaladas
brew install cmake ninja openssl boost
```

No **Ubuntu 24.04**, por exemplo:

```bash
sudo apt-get update
sudo apt-get install g++-14 cmake ninja-build libssl-dev libboost-program-options-dev
export CXX=g++-14
```

Na pasta do projeto, compile e execute:

```bash
cmake --preset release
cmake --build --preset release
./build/release/hashcracker --hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 \
  --wordlist wordlists/10k-most-common.txt --threads 2
# Recupera: password
```

O preset release não compila nem baixa dependências de testes. Para testar:

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

O CMake usa GoogleTest instalado quando disponível (opcional:
`brew install googletest`) ou baixa a versão fixada na primeira configuração debug.
As regras retornam coleções por palavra, sem exigir `<generator>` da biblioteca padrão.
Não é necessário instalar GCC no macOS. O script `./install.sh` instala as dependências,
compila o release e cria um atalho em `~/.local/bin`.

Se você já configurou o mesmo diretório de build com outro compilador,
use um diretório novo com `cmake -S . -B build/nativo -G Ninja -DBUILD_TESTING=OFF`,
seguido de `cmake --build build/nativo`; não reutilize o cache de GCC com AppleClang.

> [!TIP]
> Este projeto usa o [`just`](https://github.com/casey/just) como executor de comandos. Digite `just` para ver todos os comandos disponíveis.
>
> Instalação: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## SHA3 (Desafio 1)

A CLI aceita `--type sha3-256` e `--type sha3-512` nos ataques de dicionário,
força bruta e regras. Os algoritmos usam a implementação EVP do OpenSSL.

```bash
./build/release/hashcracker --hash c0067d4af4e87f00dbac63b6156828237059172d1bbeac67427345d6a9fda484 \
  --type sha3-256 --wordlist wordlists/10k-most-common.txt --threads 2
# CRACKED: password
```

O tamanho do digest não distingue SHA256 de SHA3-256 (64 caracteres hex),
nem SHA512 de SHA3-512 (128). Por compatibilidade, `--type auto` continua
usando SHA256/SHA512 nesses tamanhos e informa a ambiguidade no banner
(ou em um aviso sem cores no stderr quando a saída é redirecionada).
Para SHA3, escolha o algoritmo explicitamente.

Os testes cobrem os vetores SHA3 de entrada vazia e `abc`, além de `password`
como regressão e de execuções da CLI nos três modos de ataque.

## Tipo de hash e ambiguidade (Desafio 3)

Antes da busca, o banner diferencia `SHA256 (auto-detectado)` de
`SHA256 (especificado)`. A escolha explícita aparece em verde; hipóteses
automáticas ambíguas aparecem em amarelo, com os algoritmos possíveis.
Isso funciona para alvo único e para `--hash-file`.

| Caracteres hex | Hipóteses entre algoritmos suportados | Confiança da heurística |
| --- | --- | --- |
| 32 | MD5 | Um candidato |
| 40 | SHA1 | Um candidato |
| 64 | SHA256, SHA3-256 | Ambígua; padrão SHA256 |
| 128 | SHA512, SHA3-512 | Ambígua; padrão SHA512 |

Mesmo um candidato único é uma hipótese baseada no formato, não uma prova
do algoritmo original. `HashDetector::detect_candidates()` retorna as hipóteses
e a confiança; `detect()` mantém a escolha padrão compatível com a base.
Não há tentativa automática de todos os algoritmos.

Compare no terminal (ambos recuperam `password`):

```bash
./build/release/hashcracker --hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 \
  --wordlist wordlists/10k-most-common.txt --threads 2
./build/release/hashcracker --hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 \
  --type sha256 --wordlist wordlists/10k-most-common.txt --threads 2
```

Em arquivo ou pipe, o banner e as sequências ANSI são omitidos; o resultado
simples e o JSON preservam seu formato. O aviso de ambiguidade permanece
no stderr, sem cores. Para conferir:

```bash
./build/release/hashcracker --hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 \
  --wordlist wordlists/10k-most-common.txt --threads 2 > saida.txt 2> avisos.txt
cat -v saida.txt avisos.txt
```

A saída deve conter `password` e o aviso; não deve conter `^[[`.

Após compilar o preset debug em Linux com GCC 14+, rode:

```bash
ctest --test-dir build/debug -R 'HashDetector|cli_hash_detection' --output-on-failure
```

Com Python 3 disponível na configuração do CMake, `cli_hash_detection`
automatiza os casos com pseudoterminal (cores) e saída redirecionada,
para escolhas explícitas, hipóteses únicas/ambíguas e modo em lote.
Sem Python, os testes C++ de detecção continuam disponíveis.

## Hashes de Demonstração

| Hash                                                               | Tipo   | Texto simples |
| ------------------------------------------------------------------ | ------ | ------------- |
| `5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8` | SHA256 | password      |
| `8621ffdbc5698829397d97767ac13db3`                                 | MD5    | dragon        |
| `ed9d3d832af899035363a69fd53cd3be8f71501c`                         | SHA1   | shadow        |

## 📚 Learning Resources

| Módulo                                           | Tópico                                        |
| ------------------------------------------------ | --------------------------------------------- |
| [00 - Visão Geral](learn/00-OVERVIEW.md)         | Pré-requisitos e início rápido                |
| [01 - Conceitos](learn/01-CONCEPTS.md)           | Teoria de segurança e violações do mundo real |
| [02 - Arquitetura](learn/02-ARCHITECTURE.md)     | Design do sistema e fluxo de dados            |
| [03 - Implementação](learn/03-IMPLEMENTATION.md) | Passo a passo do código                       |
| [04 - Desafios](learn/04-CHALLENGES.md)          | Ideias de extensão e exercícios               |

## 🔗 Referências externas

- learncpp.com — https://www.learncpp.com/
- Crypto 101 — https://www.crypto101.io/
- C++ Concurrency patterns — artigos e capítulos relevantes (ver links indicados nos módulos `learn/`)

---

@CarterPerez-dev | Copyright (C) 2026 Murilo Miacci
