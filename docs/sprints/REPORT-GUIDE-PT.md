# Guia dos relatórios — o que cada membro escreve, porquê, como, e porquê este desenho

Data: 2026-11-30. Versão portuguesa de [REPORT-GUIDE.md](REPORT-GUIDE.md) (a Chloe usa a versão inglesa). Complementa [FINAL-TASKS.md](FINAL-TASKS.md).

Este guia trata do **enunciado**, não da aplicação. A unidade curricular avalia engenharia de segurança: elicitação de requisitos, modelação de ameaças, mapeamento de requisitos para mecanismos, uso correto de criptografia e especificação de testes de validação. A aplicação é uma prova de conceito; os prints podem ser usados como **evidência** de uma afirmação do desenho, sempre com legenda a indicar o requisito que demonstram.

Cada membro tem de saber responder, para a sua parte: *Que problema resolve? Que requisito? Porquê este mecanismo e não a alternativa? O que é que NÃO garante?* A última pergunta é onde se ganham ou perdem mais pontos: limites honestos mostram compreensão.

---

## 0. A cadeia de engenharia (ler primeiro)

Os cinco relatórios são uma cadeia. Se faltar um elo, o professor vê de imediato.

```
Enunciado ──► (ii) Requisitos ──► (ii) Ameaças/ataques ──► (iii) Mecanismos ──► (iv) Testes
  R-A..R-E      FR-xx / SR-xx       T-xx (ataca SR-xx)      M-xx (satisfaz SR-xx,   V-xx (prova SR-xx,
                                                            mitiga T-xx)            tenta T-xx)
(i) descreve o sistema que contém todos os M-xx.   (v) mostra como a IA ajudou e como os humanos a corrigiram.
```

Regras para toda a equipa:
1. **Cada SR vem do enunciado** (citar a frase) ou de uma ameaça. Nada de requisitos órfãos.
2. **Cada SR tem ≥1 mecanismo em (iii) e ≥1 teste em (iv).** Usar os mesmos IDs em todo o lado.
3. **Cada ameaça tem atacante, caminho, SR atacado, mitigação e risco residual.**
4. **Usar primitivas dadas nas aulas** (AES, RSA, ECDSA, SHA-256, Shamir, PKI/assinaturas). Produtos não lecionados (OpenBao, Authentik, Supabase, MinIO) levam um parágrafo de justificação cada.
5. **Nunca afirmar mais do que o desenho dá** (ver "armadilhas de terminologia" no fim).

### Os cinco requisitos do enunciado

| ID | Frase do enunciado (resumida) | Decisão da equipa |
| --- | --- | --- |
| R-A | Segurança por defeito; troca segura e armazenamento seguro na cloud | DEC-01 cifragem no cliente, DEC-02 gestão de chaves, DEC-07 infraestrutura |
| R-B | Ficheiros eliminados não podem ser recuperados, de forma criptográfica | DEC-04 crypto-shredding com chave KMS por ficheiro |
| R-C | O ficheiro só abre quando se junta um número mínimo de utilizadores (professor: "superior ou igual", Shamir) | DEC-03 Shamir k-de-n |
| R-D | Autenticação unificada para uns; anonimato com rastreabilidade para outros | DEC-05 OIDC + identidades pseudónimas ECDSA |
| R-E | Todos os ficheiros e operações rastreáveis e auditáveis com imutabilidade, para ambos os modelos | DEC-06 hash chain + checkpoints externos assinados |

---

## 1. Entregável (i) — Descrição técnica

**Coordenação: Benedita.** Objetivo: descrever o sistema proposto com precisão suficiente para que (ii)–(iv) possam apontar para as suas partes.

### Benedita — visão geral, atores, arquitetura, fronteiras de confiança
- **O quê:** objetivo do sistema (agência de informação, ficheiros sensíveis), atores, diagrama de componentes, fronteiras de confiança, e um parágrafo por R-A..R-E a dizer que decisão responde.
- **Porquê:** o professor lê o (i) primeiro; se a estrutura não for clara, nada do resto passa. As fronteiras de confiança são o que o modelo de ameaças do (ii) ataca.
- **Como:** atores = utilizador institucional, utilizador pseudónimo (fonte confidencial), proprietário, destinatário direto, participante coletivo, auditor, administrador, KMS. Fronteiras: *browser (confiável para o seu utilizador)* | *rede/ngrok (não confiável)* | *backend (honesto mas curioso)* | *armazenamento/BD (não confiável para confidencialidade)* | *KMS (confiável para destruir chaves)* | *armazenamento externo da auditoria (independente)*.
- **Justificação a explicar:** a ideia central é **"o servidor nunca vê o conteúdo em claro nem as chaves dos ficheiros"**. Tudo deriva daqui: a cifragem tem de ser no browser (DEC-01), as chaves têm de ser encapsuladas para os utilizadores (DEC-02), a partilha faz-se com chaves encapsuladas ou partes Shamir (DEC-03), e a eliminação tem de destruir chaves em vez de confiar na eliminação do armazenamento (DEC-04).
- **Perguntas na defesa:** "Porque não cifra o servidor?" → então um servidor ou administrador comprometido lê tudo; a agência lida com dados sensíveis, logo segurança por defeito significa não confiar o conteúdo ao fornecedor.

### Alessandra — fluxos de ficheiros (upload, download, partilha direta, abertura coletiva, eliminação)
- **O quê:** fluxos passo a passo, cada um com o que é enviado, o que é guardado e quem tem cada chave.
- **Como (upload):** o browser gera DEK aleatória de 256 bits e nonce de 96 bits → AES-256-GCM sobre o conteúdo, com AAD = ID do ficheiro + revisão + versão do formato → nome/MIME cifrados à parte → DEK encapsulada com a chave pública RSA-OAEP-3072 do proprietário → manifesto assinado (ECDSA) → o servidor acrescenta uma camada exterior com uma chave KMS por ficheiro (KE) → criptograma para o armazenamento de objetos, metadados para a BD.
- **Como (download):** autenticação → autorização → o KMS retira a camada KE → o cliente recebe o criptograma + DEK encapsulada com RSA → a chave privada desencapsula a DEK localmente → decifra e verifica a tag.
- **Porquê duas camadas (RSA + KE):** o RSA dá *confidencialidade face ao servidor*; a camada KE dá *eliminabilidade* (destruir uma chave no KMS torna inúteis todas as cópias da DEK encapsulada, incluindo em backups). Cada camada resolve um requisito diferente (R-A vs R-B).

### Matilde — fluxos de identidade
- **O quê:** login institucional (OIDC Authorization Code + PKCE) e registo e login pseudónimos (convite, chave ECDSA, desafio assinado).
- **Porquê dois modelos:** o R-D exige literalmente ambos. Uma agência real tem funcionários conhecidos (responsabilização pelo nome) e fontes confidenciais (não podem revelar a identidade civil).
- **Ponto-chave a explicar:** rastreabilidade para utilizadores pseudónimos = **todas as ações ficam ligadas a uma identidade pseudónima persistente** (ex.: `anon-7F42`), provada pela sua chave de assinatura. O sistema consegue dizer "a mesma identidade fez estas 4 operações"; não consegue dizer quem é a pessoa. É uma escolha deliberada (ver (iii)).

### Daniel — fluxo da auditoria
- **O quê:** que eventos são registados (login, upload, download, partilha, aprovação coletiva, pedido e confirmações de eliminação, recusas), o que cada registo contém (IDs opacos, nunca nomes de ficheiros), como os registos são encadeados e checkpointados, quem verifica.

### Fábio — infraestrutura
- **O quê:** componentes e onde correm, o que está exposto (só a entrada HTTPS), redes internas, TLS, segredos, localização do KMS, armazenamento externo da auditoria.
- **Porquê:** problema da DEC-07: serviços como PostgreSQL/MinIO diretamente na internet são superfície de ataque. Um único ponto de entrada público; tudo o resto interno e com privilégio mínimo.
- **Nota:** dizer explicitamente que o deployment é um **ambiente de demonstração** (um PC + ngrok), e o que mudaria em produção.

### Chloe — visão do utilizador/cliente
- **O quê:** o que o utilizador vê e faz em cada fluxo, e o que nunca sai do browser (conteúdo em claro, DEK, chaves privadas, partes Shamir em claro). Os prints da demo entram aqui, com legendas.

---

## 2. Entregável (ii) — Requisitos, modelo de ameaças, cenários de ataque

**Coordenação: Matilde.** É a base de tudo; fazer primeiro.

### Matilde — requisitos funcionais e de segurança
- **O quê:** lista de FR (upload, download, partilha direta, partilha coletiva, abertura coletiva, eliminar, login institucional, login pseudónimo, ver/verificar auditoria) e lista de SR.
- **Como:** para cada SR: ID, enunciado ("O sistema deve…"), propriedade (C/I/D, autenticidade, não-repúdio, anonimato, rastreabilidade, eliminação segura, auditabilidade), origem (frase do enunciado ou ID da ameaça), prioridade. Exemplos:
  - *SR-01* O servidor nunca deve receber o conteúdo nem as chaves dos ficheiros em claro. Origem: R-A ("segurança por defeito"). Propriedade: confidencialidade.
  - *SR-07* Um ficheiro partilhado coletivamente só pode ser decifrado quando ≥ k participantes autorizados distintos contribuírem. Origem: R-C + esclarecimento do professor.
  - *SR-09* Um ficheiro eliminado deve ser irrecuperável a partir de qualquer cópia controlada pelo sistema, incluindo backups. Origem: R-B.
  - *SR-11* As operações de utilizadores pseudónimos devem ser ligáveis a uma identidade pseudónima persistente sem revelar a identidade civil. Origem: R-D.
  - *SR-13* Qualquer alteração, eliminação ou truncagem de registos de auditoria deve ser detetável. Origem: R-E.
- **Porquê:** os requisitos são o primeiro critério do professor ("elicitação de requisitos de segurança"). As ambiguidades têm de ser resolvidas explicitamente.
- **Obrigatório:** o esclarecimento do professor sobre o limiar, com **data**, e porque "inferior ou igual" no texto não é uma política viável (qualquer grupo menor abriria o ficheiro, logo o limiar não protegeria nada).

### Daniel — modelo de ameaças + ataques à auditoria/identidade (papel de atacante)
- **O quê:** ativos (conteúdo, DEKs, chaves privadas, partes, log de auditoria, ligação pseudónimo-pessoa), adversários, pressupostos e cenários de ataque.
- **Adversários:** atacante externo na rede; armazenamento cloud curioso/comprometido; administrador malicioso; participante interno malicioso; dispositivo do utilizador comprometido; participantes em conluio (< k).
- **Cenários a escrever (cada um: objetivo, caminho/árvore de ataque, SR atacado, mitigação M-xx, risco residual):**
  1. Um administrador edita/apaga um registo para esconder um download → a hash chain parte; apagar o fim da cadeia só é detetado pelo checkpoint externo. *Residual:* eventos depois do último checkpoint.
  2. Um administrador apaga os checkpoints externos → mitigado pela identidade só-de-inserção e por um administrador independente. *Residual:* confiança nesse administrador.
  3. Desanonimização de um utilizador pseudónimo por correlação (IP via ngrok, tempos, conteúdo) → *Residual:* o desenho dá pseudonimato ao nível da aplicação, não anonimato de rede. **Dizer isto com honestidade.**
  4. Repúdio: um utilizador nega ter pedido a eliminação → mitigado por pedidos assinados com ECDSA guardados na auditoria.
  5. Roubo de sessão / CSRF → cookies HttpOnly/Secure/SameSite + token CSRF.
- **Porque importa:** o enunciado sugere explicitamente atacantes como "advogado do diabo". A tua contribuição tem de ser visível e tem de *desafiar* o desenho, não repeti-lo.

### Alessandra — ataques criptográficos (papel de atacante)
1. **Menos de k participantes em conluio** → Shamir: k-1 partes não revelam nada sobre o segredo. *Residual:* nenhum matematicamente, se bem implementado.
2. **Participante malicioso submete uma parte errada** → a reconstrução dá uma chave errada; a tag GCM falha, logo é detetado mas não atribuído. Mitigação: contribuições assinadas; repetir com outros. *Residual:* negação de serviço por um interno.
3. **Cabeçalhos de partes forjados (limiar/índice)** → validar limiar, índice, duplicados e versão da distribuição.
4. **Recuperação após eliminação a partir de backups** → crypto-shredding: os backups só têm material protegido pela KE. *Residual:* backups/snapshots do próprio KMS; cópias que um utilizador já decifrou e guardou.
5. **Reutilização de nonce no AES-GCM** → catastrófico (revela o XOR dos textos e permite falsificação). Mitigação: nonce aleatório de 96 bits por cifragem, com DEK nova por ficheiro.
6. **Adulteração do criptograma ou rollback para versão antiga** → tag GCM + AAD ligam o conteúdo ao ID/revisão; o rollback exige o manifesto assinado ancorado na auditoria.
7. **Fuga de metadados** → nomes/MIME cifrados, mas tamanho, tempos, ID do proprietário e grafo de partilhas continuam visíveis. Indicar como residual.
8. **"Harvest now, decrypt later" (quântico)** → RSA/ECDSA são vulneráveis; referir futura migração híbrida com ML-KEM.

### Benedita — decisões em aberto
Listar o que continua em aberto (ex.: política de backups do KMS, administrador externo) e o impacto em cada SR.

---

## 3. Entregável (iii) — Mecanismos, com justificação

**Coordenação: Alessandra.** O núcleo: *requisito → mecanismo → porquê este → alternativas rejeitadas → limites*.

### Alessandra — mecanismos criptográficos
| Requisito | Mecanismo | Porquê este | Alternativa rejeitada e porquê |
| --- | --- | --- | --- |
| Confidencialidade + integridade do conteúdo (SR-01) | AES-256-GCM, DEK aleatória de 256 bits por ficheiro, nonce 96 bits, tag 128 bits, AAD = ID+revisão+versão | AEAD: uma primitiva dá confidencialidade e deteção de adulteração; nativo na Web Crypto | AES-CBC/CFB: sem integridade por si só, exigem Encrypt-then-MAC (mais complexidade, mais risco de erro). ChaCha20-Poly1305: propriedades equivalentes, mas não disponível na Web Crypto |
| Proteção / recuperação da chave (SR-02) | RSA-OAEP-SHA-256, 3072 bits, a encapsular a DEK | Dado nas aulas; o servidor só guarda chaves encapsuladas; ~128 bits de segurança | ECDH P-256 + HKDF: mais compacto mas exige outro protocolo de encapsulamento; rejeitado por simplicidade e coerência didática |
| Chave privada guardada no browser | PBKDF2-HMAC-SHA-256, 600 000 iterações | Nativo na Web Crypto, sem dependências extra | Argon2id é mais forte contra GPUs mas exige WASM; registado como compromisso conhecido |
| Autoria / não-repúdio | Assinaturas ECDSA P-256 em manifestos e pedidos | O GCM prova integridade, não *quem*; as assinaturas ligam ações a uma chave | HMAC: chave partilhada, logo sem não-repúdio |
| Abertura coletiva (SR-07) | Shamir's Secret Sharing k-de-n sobre a DEK; cada parte encapsulada com RSA por participante; 2 ≤ k ≤ n ≤ 10; o proprietário é participante | Segurança teórica da informação: < k partes não revelam nada; limiar flexível | Cifrar o ficheiro k vezes em cadeia: conjunto fixo de pessoas, não "quaisquer k de n". Dar a chave completa a um servidor de confiança: ponto único de compromisso e viola SR-01 |
| Sem contornar o limiar | Ficheiros coletivos **não** têm DEK completa recuperável por uma só pessoa | Caso contrário uma pessoa abre sozinha e o R-C deixa de fazer sentido | — |
| Eliminação segura (SR-09) | Crypto-shredding: chave KMS por ficheiro (KE) protege a DEK/partes já encapsuladas com RSA; eliminar destrói a KE (não exportável) | A eliminação no armazenamento não chega a backups, snapshots ou versões antigas; destruir uma chave pequena torna inúteis todas as cópias | Sobrescrever/"apagar de forma segura" os objetos: impossível de garantir em cloud com versões e backups |
| Eliminação coletiva | O proprietário + k-1 outros participantes assinam a eliminação | Mesma lógica de quórum da abertura, para que uma pessoa sozinha não destrua prova partilhada | — |

**§10 Alinhamento com as aulas:** para cada primitiva, citar a aula/laboratório onde foi dada. O enunciado espera isto explicitamente.

### Matilde — mecanismos de identidade e acesso
- **OIDC Authorization Code + PKCE (Authentik):** delega a autenticação institucional num fornecedor de identidade em vez de construirmos o nosso sistema de passwords. O PKCE impede a interceção do código de autorização; o `state` impede CSRF no callback; o `nonce` impede replay do ID token. *Rejeitado:* password própria + JWT em localStorage → reinventa a autenticação e expõe os tokens a XSS.
- **Sessões:** do lado do servidor, cookie `Secure; HttpOnly; SameSite`, mais token CSRF. Porquê: o JavaScript não consegue ler o cookie, logo um XSS não o rouba.
- **Identidade pseudónima:** o browser gera uma chave ECDSA P-256; registo controlado por convite; login = assinar um desafio de uso único e curta duração (2 min) ligado à sessão; tentativas limitadas. Porquê: prova a posse da chave sem identidade civil, e todas as ações ficam ligadas a essa chave → rastreabilidade (R-D).
- **Porquê pseudonimato e não anonimato total:** o acesso totalmente anónimo e sem autenticação não satisfaz "rastreabilidade". O pseudonimato é o ponto que satisfaz as duas metades do R-D.
- **Escolha a defender:** **não** existe mecanismo reversível de "desmascarar". Guardar as identidades reais em custódia enfraqueceria o anonimato e criaria um alvo valioso. Se o professor esperar desanonimização legal, explicá-la como extensão opcional (identidade guardada em custódia com controlo por limiar) e o seu custo.
- **Autorização:** o proprietário é derivado da sessão, nunca do que o cliente envia; negar por defeito.

### Daniel — mecanismos de auditoria
- **Hash chain:** `H_i = SHA-256(i ‖ H_{i-1} ‖ R_i)` sobre um registo canónico. Alterar ou remover qualquer registo parte todos os hashes seguintes.
- **Checkpoints assinados (ECDSA):** assinar periodicamente (ID da cadeia, sequência, H_i). Prova que o servidor produziu aquele estado.
- **Checkpoints externos (Supabase, identidade só-de-inserção, administrador independente):** um administrador que reescreva toda a cadeia localmente continua sem conseguir alterar as cópias guardadas noutro sítio.
- **O que NÃO garante:** é *tamper-evident* (deteta adulteração), não *tamper-proof*; eventos depois do último checkpoint podem perder-se; a confiança passa para o administrador externo; não se afirma WORM/object lock nativo.
- **Porque não blockchain:** a mesma deteção de adulteração com hash chain + âncora externa, sem custo nem complexidade de consenso; não há um grupo de escritores que desconfiem uns dos outros que o justifique.

### Fábio — controlos de infraestrutura e produtos não lecionados
- TLS em todas as ligações; um único ponto de entrada público; bases de dados/armazenamento/KMS só internos; uma identidade por serviço com privilégio mínimo; segredos fora do Git (scanning na CI).
- Justificar os produtos: **OpenBao** (KMS com chaves não exportáveis e eliminação real de chaves, necessário para o crypto-shredding); **Authentik** (fornecedor OIDC open-source, alojável localmente); **MinIO** (armazenamento de objetos compatível com S3, local); **Supabase** (armazenamento externo, com administração independente, para os checkpoints da auditoria); **ngrok** (só para acesso à demo; vê metadados depois de terminar o TLS, mas nunca ficheiros em claro nem chaves, porque estão cifrados no browser).

### Chloe — controlos do lado do cliente
- A cifragem acontece antes do upload; as chaves privadas ficam cifradas (chave derivada com PBKDF2) no browser; dados não confiáveis (nomes de ficheiros) mostrados como texto, nunca como HTML (XSS); o conteúdo decifrado fica em memória.
- Porquê: neste desenho **o browser é a base de computação confiável**. Se o cliente estiver comprometido, a criptografia não ajuda. Escrever este limite.

---

## 4. Entregável (iv) — Testes de validação

**Coordenação: Daniel.** Os testes são **desenhados** (procedimento + resultado esperado). Resultados executados na demo e prints são um bónus, marcados como tal.

Formato: `V-xx | SR testado | ameaça tentada | pré-condições | passos | resultado esperado | critério de aprovação`.

### Daniel — matriz e testes de auditoria
- Matriz requisitos→testes: cada SR tem ≥1 teste; cada ameaça tem ≥1 teste negativo.
- Auditoria: alterar um registo → a verificação falha nesse registo; apagar os últimos registos → detetado contra o checkpoint externo; as operações do utilizador pseudónimo aparecem sob o mesmo pseudónimo; substituir/apagar um checkpoint com a identidade de upload é recusado.

### Alessandra — testes criptográficos
- Alterar um byte do criptograma → decifragem rejeitada (tag). Alterar o AAD (outro ID de ficheiro) → rejeitada.
- 3-de-5: partes {1,2} falham; {1,2,3}, {2,4,5} e as 5 funcionam; parte duplicada rejeitada; parte de outra distribuição rejeitada.
- Depois da eliminação: KE destruída no KMS; repor um backup antigo da BD/armazenamento continua sem permitir decifrar.
- Inspeção do armazenamento: o objeto não tem conteúdo legível; a BD não tem nome de ficheiro nem DEK em claro.

### Matilde — testes de identidade e acesso
- OIDC: `state`/`nonce` errados, código reutilizado, token inválido → rejeitados.
- Pseudónimo: desafio expirado, desafio reutilizado, assinatura com outra chave → rejeitados; mais de 5 tentativas falhadas → desafio consumido.
- Download/eliminação por quem não é proprietário → negado e auditado. Pedido que altera estado sem token CSRF → rejeitado.

### Fábio — testes de infraestrutura
- Só o ponto de entrada público é alcançável de fora; PostgreSQL/MinIO/KMS não alcançáveis; todo o tráfego em TLS; a identidade do serviço web não consegue destruir chaves no KMS (só a identidade de eliminação consegue); o secret scan da CI bloqueia um segredo em commit.

### Chloe — testes do cliente
- Uma captura de rede durante o upload não mostra conteúdo em claro nem a DEK; o nome de ficheiro `<script>` aparece como texto; a chave privada não fica guardada sem cifra.

---

## 5. Entregável (v) — Prompts de IA, resultados e discussão crítica

**Coordenação: Benedita e Fábio.** O enunciado quer prova de uso **crítico**: prompts, resultados e contributo humano antes e depois.

- **Fábio e Benedita:** escolher os prompts principais (não todos). Para cada: contexto, prompt, resumo do resultado, decisão (aceite/alterado/rejeitado), **razão**. Já existem bons exemplos: remoção do Shamir revertida; índice da BD rejeitado com base no EXPLAIN; afirmação sobre CBC corrigida nas decisões; revisão R01–R06 das decisões consolidadas.
- **Matilde, Chloe, Alessandra, Daniel:** criticar os outputs de IA que *receberam* (requisitos, ameaças, texto dos mecanismos, testes). Escrever o que estava errado, em falta ou exagerado e o que mudaram. Mínimo de duas entradas cada. Isto prova que a divisão de papéis funcionou (o segundo objetivo do enunciado: revisão independente, sem enviesamento).
- **Parágrafo de análise crítica:** onde a IA foi útil (estrutura, testes de casos limite), onde errou (código plausível mas incorreto, garantias exageradas, desvio dos requisitos para a infraestrutura), e como a divisão de papéis reduziu o enviesamento.

---

## 6. Apresentação (Benedita, ≤ 12 diapositivos, ~10 min)

Título/membros → declaração de IA → papéis → (v) → (i) → (ii) requisitos → (ii) modelo do sistema e de ataque → (iii) → (iv) → alterações às sugestões dos chatbots → análise crítica → "Bem haja pela atenção. Perguntas?". Prints em vez de demo ao vivo (ou como plano B). Cada membro tem de conseguir defender as decisões do seu diapositivo com as respostas "porque não a alternativa" acima.

### Plano dos 10 minutos: quem fala, quanto tempo, que decisão

Dez minutos é pouco: **uma ideia por diapositivo, uma decisão por orador**, dita como "problema → a nossa escolha → porque não a alternativa". O resto fica para as perguntas. A Chloe apresenta em inglês; os restantes em português.

| # | Diapositivo | Orador | Tempo | A decisão a defender (~2 frases) |
| --- | --- | --- | --- | --- |
| 1 | Título e membros | Benedita | 0:15 | — |
| 2 | Declaração de uso de IA | Benedita | 0:30 | Só a Benedita e o Fábio usaram IA; ferramentas, modelos e onde foi usada. |
| 3 | Papéis | Benedita | 0:45 | Papéis fixos todo o semestre: porta-voz, 2 utilizadores de IA, 2 atacantes, 2 revisores, para que a crítica fosse independente das conversas com a IA. |
| 4 | (v) Registos de IA | Fábio | 1:00 | Como os prompts foram registados e revistos; um exemplo de output errado da IA apanhado por humanos (módulo Shamir removido pela IA, reposto porque o R-C o exige). |
| 5 | (i) Sistema | Benedita | 1:00 | **O servidor nunca vê o conteúdo nem as chaves**: cifragem no browser, chaves encapsuladas por utilizador. Porque não cifrar no servidor: um servidor/administrador comprometido leria tudo. |
| 6 | (ii) Requisitos de segurança | Matilde | 1:00 | Os cinco requisitos do enunciado → SRs; o limiar "superior ou igual" esclarecido pelo professor (porque "inferior ou igual" não protegeria nada). Dois modelos de identidade: OIDC e pseudónimo, e porquê pseudonimato e não anonimato total (anonimato sem rastreabilidade falha o R-D). |
| 7 | (ii) Modelo do sistema e de ataque | Daniel + Alessandra | 1:30 | Daniel (0:45): administrador malicioso edita a auditoria → detetado pela hash chain + checkpoint externo; risco residual. Alessandra (0:45): menos de k participantes em conluio não obtêm nada (Shamir); a recuperação a partir de backups depois da eliminação é bloqueada pelo crypto-shredding. |
| 8 | (iii) Mecanismos | Alessandra | 1:00 | AES-256-GCM e não CBC (integridade incluída); encapsulamento RSA + chave KMS por ficheiro: duas camadas para dois requisitos (confidencialidade vs eliminação). |
| 9 | (iv) Testes | Daniel | 1:00 | Cada SR tem um teste; mostrar 2: k-1 partes falham / k funcionam, e adulteração da auditoria detetada. Prints como evidência. |
| 10 | Alterações às sugestões dos chatbots | Fábio | 0:45 | 2–3 linhas da tabela "rejeitado/alterado", cada uma com a razão. |
| 11 | Análise crítica | Chloe (EN) | 1:00 | Como revisora independente: onde a IA ajudou, onde exagerou garantias, o que a equipa corrigiu, limites honestos (pseudonimato não é anonimato de rede; a auditoria deteta adulteração mas não a impede). |
| 12 | Obrigado / perguntas | Benedita | 0:15 | — |
| | **Total** | | **10:00** | |

### Mostrar que a decisão foi tua

O professor vai perguntar "quem decidiu isto, vocês ou a IA?". Cada orador apresenta a sua decisão na primeira pessoa e aponta para a prova: **"Eu propus / escolhi / rejeitei X, porque Y. Está em Z."** Se a prova ainda não existir, tem de ser criada antes da apresentação (a tua linha no Entregável 5 §6, com data).

| Orador | Decisão apresentada como sua | Prova de que foi uma decisão humana |
| --- | --- | --- |
| Benedita | Arquitetura DEC-01 a DEC-07 (cifragem no cliente, encapsulamento de chaves, Shamir, crypto-shredding, pseudonimato, hash chain) | Os documentos dela: `docs/history/architecture/decisoes.docx` → `Decisoes_Consolidadas.docx` → `docs/architecture/DEC*-corrigido.pdf`; foi ela que perguntou ao professor sobre o limiar (resposta nas notas do sprint 01, M04). Deve também mostrar que pontos R01–R06 da revisão da IA aceitou ou rejeitou. |
| Fábio | Aprovou/escolheu OIDC + Authentik, OpenBao, Supabase, política de partilha e limites de upload; repôs o Shamir; rejeitou o índice da BD; recusou que a IA fizesse o frontend da Chloe | Notas do sprint 01, "Confirmed decisions"; tabela §5.1 do Entregável 5 com as razões |
| Matilde | Limite de 5 tentativas falhadas no desafio do login pseudónimo; sessões com CSRF; retirada do login por password/JWT | Os commits dela (`fcebedc`, commits de sessões/CSRF, `password-jwt-retirement.md`), escritos sem IA. Tem de descrever no §6 o que recebeu e o que mudou. |
| Alessandra | Parâmetros criptográficos e módulo Shamir; análise de ataques | Os commits dela em `frontend/crypto` ("Added params…", Shamir/política coletiva). **A análise de ataques ainda não existe:** tem de a escrever (relatório 2) antes de a apresentar. |
| Daniel | Cenários de ataque à auditoria e matriz de testes | **Ainda sem prova** (0 commits). Tem de escrever os cenários e testes (relatórios 2 e 4) e a sua linha do §6; caso contrário não os pode reclamar. |
| Chloe | Análise crítica dos outputs da IA | **Ainda sem prova.** Antes de apresentar tem de escrever a sua própria revisão (linha do §6): pelo menos dois outputs de IA que recebeu (ex.: o contrato de integração do frontend, as 4 correções da IA ao código dela), o que estava errado e o que decidiu. O diapositivo dela cita então as conclusões *dela*, não texto da IA. |

Importante: as correções que a IA fez ao código da Alessandra e da Chloe **não** são decisões delas. Não as apresentar como tal.

Regras para a apresentação:
- **Não explicar a aplicação.** No máximo um print por diapositivo, como prova.
- **Ensaiar com cronómetro.** Se passar dos 10 minutos, cortam-se palavras, não diapositivos.
- **Perguntas:** cada membro responde pela sua área usando as secções 1–4 deste guia. A Matilde cobre também OIDC/PKCE e sessões; o Fábio cobre a infraestrutura e os produtos não lecionados; a Chloe cobre os controlos do lado do cliente (em inglês).

---

## Armadilhas de terminologia (o professor vai reparar)

| Não dizer | Dizer |
| --- | --- |
| "O GCM prova quem fez o upload" | O GCM prova integridade; a autoria precisa de assinatura digital |
| "O log é imutável" | O log deteta adulteração; alterações são detetáveis pela hash chain e pelos checkpoints externos |
| "Os utilizadores são anónimos" | Os utilizadores são pseudónimos ao nível da aplicação; não há anonimato ao nível da rede |
| "Os ficheiros apagados desaparecem de todo o lado" | Os ficheiros apagados tornam-se criptograficamente irrecuperáveis a partir das cópias controladas pelo sistema; cópias que um utilizador já decifrou ficam fora do âmbito |
| "A cifragem esconde tudo" | O conteúdo e os nomes ficam escondidos; tamanho, tempos, proprietário e relações de partilha continuam visíveis como metadados |
| "O Shamir tem a segurança do AES" | O Shamir tem segurança teórica da informação para < k partes, se bem implementado |
| "A aplicação prova que o desenho é seguro" | A demo mostra que os mecanismos funcionam nos casos testados; a segurança é argumentada em (ii)–(iv) |
