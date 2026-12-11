# 🎁 Amigo Secreto

Sorteio de amigo secreto **sem servidor, sem contas e sem telemóvel**, em que nem o organizador consegue ver quem tirou quem.
Código aberto ([AGPL-3.0](LICENSE)), pequeno o suficiente para ser lido de ponta a ponta.

> **English TL;DR** — A static, serverless Secret Santa web app. Each participant gets a random 8-digit PIN; the draw
> runs in the organizer's browser and every result is end-to-end encrypted to its recipient, with the ephemeral key
> thrown away. Encrypted results are stored on public Nostr relays. Hostable on GitHub Pages. Portuguese UI.

---

## Como se usa

1. **O organizador (admin)** abre o site, dá um nome ao evento e recebe dois links: o de *convite* (para partilhar) e o de *admin* (secreto).
2. **Cada participante** abre o link de convite, escreve o nome e recebe um **PIN de 8 dígitos**. O PIN fica guardado no dispositivo e pode ser descarregado como imagem.
3. **O admin fecha o sorteio** (mínimo 3 pessoas). A partir daí ninguém, incluindo o admin, consegue ver o resultado dos outros.
4. **Cada participante revela o seu amigo secreto** no mesmo link de convite, com o PIN.

Uma pessoa pode registar outras no mesmo dispositivo (por exemplo, quem não tem telemóvel) e revelar os resultados de todas num só lugar.
Cada perfil pode ser removido do dispositivo com "Esquecer".

## Como funciona por dentro

Não existe backend próprio. O site é HTML/CSS/JS estático e toda a lógica corre no browser. Os dados são guardados em
[relays Nostr](https://nostr.com) públicos, uma rede descentralizada de servidores que guardam mensagens assinadas.

```mermaid
sequenceDiagram
  participant A as Admin (browser)
  participant R as Relays Nostr
  participant P as Participante (browser)
  A->>R: "meta": nome do evento (assinado)
  P->>P: gera PIN e chaves
  P->>R: "reg": nome, chave pública, salt
  A->>R: "draw" (assinado): resultados cifrados
  P->>R: lê o "draw"
  P->>P: PIN + salt → chave privada → decifra o seu resultado
```

### Chaves e PIN
- O PIN é aleatório (8 dígitos). Com um *salt* aleatório de 16 bytes passa por **PBKDF2-HMAC-SHA256 (600 000 iterações)**,
  que produz a chave privada X25519 do participante. A chave pública e o salt são publicados; o PIN e a chave privada **nunca saem do browser**.
- O admin tem uma chave Nostr (assinatura). Está no link de admin, depois do `#`, parte do endereço que o browser não envia a nenhum servidor.
  O link de convite contém apenas a chave pública do admin e o id do evento.

### Sorteio
- Corre no browser do admin com o algoritmo de **Sattolo** (um único ciclo), usando aleatoriedade do sistema (`crypto.getRandomValues`, sem enviesamento).
  O resultado é sempre uma volta completa: ninguém tira a si próprio e todos recebem exatamente uma pessoa.
- Cada nome sorteado é cifrado com **NaCl box** (X25519 + XSalsa20-Poly1305) para a chave pública do respetivo participante,
  usando uma **chave efémera que é descartada** no fim da função. Depois de publicado, só o PIN do participante decifra a sua entrada.

### Regras de leitura (o que um browser aceita)
- `meta` e `draw` só valem se estiverem **assinados pela chave do admin** presente no link de convite.
- Vale sempre o **primeiro** `draw` (mais antigo), por isso um segundo sorteio não substitui o primeiro.
- Inscrições malformadas, de outro evento ou com chave repetida são ignoradas.

### Eventos Nostr (kind `30078`, etiqueta `t = amg:<id>`)
| `k` | Assinado por | Conteúdo |
|---|---|---|
| `meta` | admin | `{ name }` |
| `reg` | chave descartável | `{ n: nome, pk: chave pública, s: salt }` |
| `draw` | admin | `{ ek: chave pública efémera, res: { <pk>: { n: nonce, c: cifra } } }` |

## Privacidade e dados guardados
- **Nos relays (público):** nome do evento, nomes dos participantes, chaves públicas, salts e resultados cifrados. Não há telefones, e-mails nem IPs aplicacionais. Os nomes são visíveis a quem conhecer o id do evento.
- **No dispositivo (cookies):** o PIN de cada perfil e a chave de admin, por evento, durante 400 dias (o máximo que os browsers permitem; no Safari costuma ser menos). Cookies com `SameSite=Strict`, `Secure` em HTTPS e limitados à pasta do site.
- **Imagens:** o botão de descarregar gera um PNG localmente (canvas) com o PIN ou o link de admin. Nada é enviado.

## Segurança: o que protege e o que não protege

**Protege contra**
- participantes, relays e o alojamento estático lerem quem tirou quem a partir dos dados guardados;
- o admin consultar os resultados depois do sorteio (a chave efémera deixa de existir);
- falsificação ou substituição do sorteio por terceiros (assinatura do admin);
- auto-sorteio e repetições (algoritmo de Sattolo).

**Não protege contra**
- **Código alterado:** o sorteio acontece no browser de alguém. Um admin mal-intencionado, ou um alojamento que sirva uma versão modificada, poderia ver ou guardar o resultado. Mitigação: publicar a partir de um repositório próprio, auditar o código e verificar os hashes de `vendor/`.
- **Inscrições falsas:** quem tem o link de convite pode inscrever nomes. Ainda não há remoção pelo admin.
- **Ataque offline ao PIN:** 8 dígitos com PBKDF2 tornam a tentativa lenta, mas um atacante com hardware dedicado e tempo pode testá-los contra uma chave pública. Para eventos sensíveis, aumentar `PIN_LEN` e `ITER` em `app.js`.
- **Quem regista outra pessoa vê o resultado dela**, por desenho: tem o PIN dessa pessoa.
- **Perda de dados:** relays públicos podem apagar eventos antigos; sem o PIN (cookie ou imagem), o resultado é irrecuperável.
- **Dispositivos partilhados:** os cookies ficam acessíveis a quem usar o dispositivo e viajam nos pedidos ao alojamento. Usar "Esquecer".

## Publicar, correr e testar
- **GitHub Pages:** colocar a pasta inteira (incluindo `vendor/`) num repositório e ativar *Settings → Pages → Deploy from branch → main / (root)*.
- **Localmente:** `python3 -m http.server 8000` e abrir `http://localhost:8000` (o `localhost` conta como contexto seguro, necessário para a API de criptografia do browser).
- **Testes:** `node test.js` (Node 18+, sem instalar nada). Verifica os hashes de `vendor/`, o sorteio (200 rondas, tamanhos 3 a 8, ciclo único), a cifra ponta a ponta, as regras de leitura, os cookies e os perfis.

## Estrutura
| Ficheiro | Função |
|---|---|
| `index.html` | Página única, com política de segurança (CSP) restrita |
| `style.css` | Estilos (claro/escuro) |
| `app.js` | Toda a lógica: cripto, relays, protocolo, interface |
| `test.js` | Testes automáticos |
| `vendor/` | Bibliotecas de terceiros (tweetnacl 1.0.3 e nostr-tools 2.7.2) com `SHA256SUMS` |

A CSP do `index.html` só permite scripts e CSS do próprio site e ligações `wss:`.

## Personalizar
No topo de `app.js`: `RELAYS` (lista de relays), `MIN` (mínimo de participantes), `PIN_LEN`, `ITER` (custo do PBKDF2), `MAX_NAME`.

## Licenças
Código deste projeto: **AGPL-3.0** (ver `LICENSE`). Bibliotecas incluídas em `vendor/`: tweetnacl e nostr-tools, ambas *Unlicense* (domínio público).
