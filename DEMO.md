<!-- ©AngelaMos | 2026 -->
<!-- DEMO.md -->

<div align="center">

```ruby
██╗  ██╗ █████╗ ███████╗██╗  ██╗ ██████╗██████╗  █████╗  ██████╗██╗  ██╗███████╗██████╗
██║  ██║██╔══██╗██╔════╝██║  ██║██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗
███████║███████║███████╗███████║██║     ██████╔╝███████║██║     █████╔╝ █████╗  ██████╔╝
██╔══██║██╔══██║╚════██║██╔══██║██║     ██╔══██╗██╔══██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗
██║  ██║██║  ██║███████║██║  ██║╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗███████╗██║  ██║
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
```

**Demonstração e Prévia**

<br>

<a href="https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/hash-cracker">
  <img src="https://img.shields.io/badge/C++23-Multi--threaded-00599C?style=for-the-badge&logo=cplusplus&logoColor=white" alt="C++23"/>
</a>

<br>

```ruby
./install.sh    →    hashcracker --hash <hash> --wordlist <list>
```

<br>

[Ataque de Dicionário](#dictionary-attack) · [Mutações Baseadas em Regras](#rule-based-mutations)

</div>

---

### Ataque de Dicionário

Varredura de wordlist mapeada em memória com tipo de hash detectado automaticamente, trabalho particionado entre todos os núcleos, com barra de progresso em tempo real e taxa de transferência h/s

![Ataque de Dicionário](assets/dictionary.png)

---

### Mutações Baseadas em Regras

Regras de mutação expandem uma wordlist de 10K para 20,1M de candidatos com transformações de capitalização, leet, anexação de dígitos, inversão e alternância de caixa aplicadas por palavra

![Mutações Baseadas em Regras](assets/rules.png)


### Desafio 4 — recuperar `Sec42` a partir de `sec`

O parser e os arquivos de regras são a extensão do Grupo 1. A base já possuía
regras fixas, dicionário, hashing e execução com múltiplas threads.

Após compilar em debug, execute na raiz do projeto:

```bash
# 1. Dicionário puro: esgota a busca, código de saída 1.
./build/debug/hashcracker \
  --hash 5bdf0151e4392fac8e250fb7a117680f0d9668a65c73ac78afe0db524df69736 \
  --type sha256 --wordlist tests/data/sec_wordlist.txt --threads 2

# 2. Mesmo alvo e wordlist, agora com : e c$4$2: recupera Sec42, saída 0.
./build/debug/hashcracker \
  --hash 5bdf0151e4392fac8e250fb7a117680f0d9668a65c73ac78afe0db524df69736 \
  --type sha256 --wordlist tests/data/sec_wordlist.txt --threads 2 \
  --rules-file tests/data/sec42.rules --output /tmp/sec42-rules.json

# 3. Erro de sintaxe: rejeita o arquivo antes da busca, indica linha 3.
printf '# exemplo\n:\nc$\n' > /tmp/sec42-invalid.rules
./build/debug/hashcracker \
  --hash 5bdf0151e4392fac8e250fb7a117680f0d9668a65c73ac78afe0db524df69736 \
  --type sha256 --wordlist tests/data/sec_wordlist.txt \
  --rules-file /tmp/sec42-invalid.rules
```

| Estratégia | Informação prévia | Espaço de candidatos | Resultado |
| --- | --- | --- | --- |
| Dicionário puro | Palavra `sec` | 1: `sec` | Alvo ausente |
| Arquivo de regras | `sec`, capitalização e sufixo `42` | 2: `sec`, `Sec42` | Recupera `Sec42` |
| Máscara `Sec?d?d` (desafio 6) | Prefixo `Sec` e dois dígitos | 100: `Sec00`…`Sec99` | Contém `Sec42`; validar na entrega do desafio 6 |

A linha da máscara descreve o espaço esperado do desafio 6, sem afirmar sua
implementação nesta entrega. A quantidade efetivamente testada pode ser menor
que o espaço quando o alvo é encontrado. As regras são determinísticas, sem
expansão de intervalos: uma linha de operações produz um candidato. A geração
é sob demanda e usa a partição de palavras já atribuída a cada thread.
