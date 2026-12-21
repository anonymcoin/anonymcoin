# Seed nodes da Anonymcoin

Um **seed node** é um daemon da Anonymcoin rodando num servidor público,
sempre ligado, que um cliente novo procura primeiro para descobrir outros
peers e entrar na rede. Sem nenhum seed (e sem peers salvos de uma execução
anterior), um daemon recém-instalado não tem para quem ligar e fica isolado.

> **Estado atual:** a Anonymcoin ainda **não tem seed nodes públicos**. As
> listas embutidas no código (`config.Mainnet_seed_nodes` e
> `config.Testnet_seed_nodes`, em `config/seed_nodes.go`) estão vazias de
> propósito, só com exemplos comentados. Todos os endereços neste documento
> (`seed1.example.com` etc.) são **placeholders**: precisam ser trocados
> pelos servidores reais do Iury Lee antes de qualquer lançamento. Não
> invente IPs/hostnames de terceiros nem reaproveite seeds da Dero — esta é
> outra rede, com outro Network ID e outro bloco gênese.

## Portas

| Rede    | Porta P2P (seed) | Como ativar |
|---------|------------------|-------------|
| Mainnet | **31202**/TCP    | padrão      |
| Testnet | **31303**/TCP    | `--testnet` |

O RPC do daemon escuta só em `127.0.0.1` por padrão (31206 na mainnet,
31306 na testnet). **Não abra a porta do RPC para a internet** — um seed só
precisa expor a porta P2P.

## Como rodar um seed node (servidor do Iury)

Requisitos:

- Um servidor/VPS ligado 24h, com **IP público fixo** ou um **hostname**
  (DNS `A`/`AAAA`) apontando para ele. IP residencial dinâmico ou atrás de
  NAT sem redirecionamento de porta não serve como seed público.
- Relógio sincronizado (NTP) e disco suficiente para a blockchain.
- Recomendado: pelo menos 2–3 seeds em provedores/regiões diferentes, para
  a rede não depender de um servidor só.

### 1. Compilar o daemon

Na raiz deste repositório:

```sh
go build -mod=vendor -o anonymcoind ./cmd/anonymcoind
```

### 2. Rodar o seed (mainnet)

```sh
./anonymcoind --p2p-bind=0.0.0.0:31202 --data-dir=/var/lib/anonymcoin
```

- `--p2p-bind=0.0.0.0:31202` faz o daemon aceitar conexões P2P de qualquer
  endereço na porta 31202 (é também o padrão da mainnet, mas deixe
  explícito no servidor).
- Um seed **não precisa** de `--mining-address`: ele só serve a rede.
- Deixe o daemon sincronizar e rodando de forma permanente (por exemplo,
  com systemd, `Restart=always`, ou um supervisor equivalente).

Para um seed de **testnet**, troque a porta e adicione `--testnet`
(use um `--data-dir` separado):

```sh
./anonymcoind --testnet --p2p-bind=0.0.0.0:31303 --data-dir=/var/lib/anonymcoin-testnet
```

### 3. Abrir o firewall

Libere **TCP 31202** (mainnet) e/ou **TCP 31303** (testnet) no firewall do
servidor e, se houver, no painel do provedor (security group) e no roteador
(redirecionamento de porta/NAT). Exemplo com `ufw`:

```sh
sudo ufw allow 31202/tcp comment 'Anonymcoin mainnet P2P seed'
sudo ufw allow 31303/tcp comment 'Anonymcoin testnet P2P seed'
```

Confira que o daemon está escutando:

```sh
ss -tlnp | grep -E '31202|31303'
```

E, de outra máquina, que a porta está alcançável de fora (troque pelo
hostname/IP real do servidor):

```sh
nc -vz seed1.example.com 31202
```

### 4. Publicar o endereço

Com o seed no ar e alcançável, o endereço dele (`host:porta`) pode ser:

- **embutido no binário**: adicione-o à lista correspondente em
  `config/seed_nodes.go` (`Mainnet_seed_nodes` ou `Testnet_seed_nodes`) e
  recompile. É o caminho para os seeds oficiais que todo cliente usa sem
  configurar nada; ou
- **passado em tempo de execução** para cada cliente, com as flags abaixo —
  sem recompilar. É o caminho para testar um seed novo antes de embuti-lo.

## Como um cliente usa os seeds

As flags abaixo **somam** com a lista embutida no binário (não substituem).
Entradas duplicadas são removidas, e qualquer entrada inválida faz o daemon
parar na inicialização com um erro indicando a origem (`--seed-node` ou
`arquivo:linha`), em vez de rodar silenciosamente sem o seed configurado.

### `--seed-node=<host:porta>` (repetível)

```sh
./anonymcoind \
  --seed-node=seed1.example.com:31202 \
  --seed-node=seed2.example.com:31202
```

O host pode ser hostname ou IP; IPv6 vai entre colchetes
(`--seed-node=[2001:db8::1]:31202`). Na testnet use a porta 31303 e
`--testnet`:

```sh
./anonymcoind --testnet --seed-node=seed1.example.com:31303
```

### `--seed-nodes-file=<caminho>`

Um arquivo de texto com um `host:porta` por linha; linhas em branco e
comentários com `#` são ignorados:

```text
# seeds.txt — troque pelos servidores reais
seed1.example.com:31202
seed2.example.com:31202   # comentário no fim da linha também pode
```

```sh
./anonymcoind --seed-nodes-file=seeds.txt
```

As duas flags podem ser combinadas entre si e com a lista embutida; a ordem
de mesclagem é: lista embutida, depois cada `--seed-node`, depois o arquivo.

### O que o daemon faz com os seeds

- Na inicialização, se não houver peers conhecidos, ele tenta conectar em
  **todos** os seeds para entrar na rede (bootstrap).
- Depois, mantém conexão com **pelo menos um** seed (escolhido
  aleatoriamente, reconectando a cada poucos segundos se cair).
- Seeds nunca entram na lista de banimento.
- Se **nenhum** seed estiver configurado (lista embutida vazia e nenhuma
  flag), o daemon sobe normalmente, mas registra um aviso claro
  (`No seed nodes configured...`) e não consegue descobrir peers sozinho —
  só conecta se tiver peers salvos ou se você usar
  `--add-priority-node=<host:porta>` (conexão permanente com um peer
  específico) ou `--add-exclusive-node=<host:porta>` (conectar *somente*
  naquele peer). Seed é para descoberta/bootstrap; priority/exclusive são
  para ligar direto num nó conhecido.

## Checklist para colocar os seeds oficiais no ar

1. Subir 2–3 servidores com IP fixo/hostname e o daemon rodando permanente
   (`--p2p-bind=0.0.0.0:31202`; testnet: `--testnet` + `31303`).
2. Abrir TCP 31202/31303 no firewall/provedor e testar de fora (`nc -vz`).
3. Testar um cliente limpo (sem peers salvos) com
   `--seed-node=<host-real>:31202` e confirmar que ele conecta e sincroniza.
4. Só então embutir os endereços reais em `config/seed_nodes.go`,
   recompilar e distribuir o binário — substituindo os placeholders.
