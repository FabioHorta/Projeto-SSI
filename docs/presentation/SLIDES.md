# Slides (12, ~10 min)

Owner: Benedita (porta-voz). Ordem do guia: [REPORT-GUIDE.md](../sprints/REPORT-GUIDE.md) secção 6. Texto dos slides em português, termos técnicos em inglês; o slide 11 é em inglês (Chloe). Slides 1, 2, 3 e 12 não têm imagem. Cada orador fala na primeira pessoa ("propus / escolhi / rejeitei X, porque Y; vê-se em Z"). Itens marcados [CONFIRMAR] não têm evidência no repositório e têm de ser fechados antes da apresentação.

| # | Slide | Orador | Tempo |
| --- | --- | --- | --- |
| 1 | Título e membros | Benedita | 0:15 |
| 2 | Declaração de uso de IA | Benedita | 0:30 |
| 3 | Papéis | Benedita | 0:45 |
| 4 | (v) Registos de IA | Fábio | 1:00 |
| 5 | (i) Sistema | Benedita | 1:00 |
| 6 | (ii) Requisitos de segurança | Matilde | 1:00 |
| 7 | (ii) Sistema e modelo de ataque | Daniel + Alessandra | 1:30 |
| 8 | (iii) Mecanismos | Alessandra | 1:00 |
| 9 | (iv) Testes | Daniel | 1:00 |
| 10 | Alterações às sugestões do chatbot | Fábio | 0:45 |
| 11 | Análise crítica | Chloe (EN) | 1:00 |
| 12 | Obrigado / perguntas | Benedita | 0:15 |
| | **Total** | | **10:00** |

---

## Slide 1 — Perdeu-se na Cloud

Speaker: Benedita · Time: 0:15

- Armazenamento seguro de ficheiros com partilha avançada.
- Segurança de Sistemas Informáticos, UBI, 2026/27.
- Membros: Benedita, Fábio, Matilde, Alessandra, Chloe, Daniel.

Speaker notes: Apresento o projeto e a equipa. A demonstração é feita com capturas de ecrã, não ao vivo. [CONFIRMAR] nomes completos e números de aluno, se o docente os exigir.

---

## Slide 2 — Declaração de uso de IA

Speaker: Benedita · Time: 0:30

- Usámos IA generativa, como o enunciado permite.
- Só Benedita e Fábio usaram IA.
- Benedita: ChatGPT e Codex (arquitetura). Fábio: Codex e Claude Code (Claude Opus 5.5).
- Usos: infraestrutura, testes, contratos, revisão, redação.
- Daniel não usou IA; o Codex do Fábio redigiu a análise dele.

Speaker notes: Cada decisão de Daniel foi confirmada por ele a 2026-12-01; o Codex só escreveu o texto a partir da análise dele (registo em Deliverable 5). Não declaramos mais do que está registado: a versão exata dos modelos antigos não está confirmada. [CONFIRMAR] o AI-SLIDES.md ainda diz que Daniel usou Codex: corrigir antes de usar.

---

## Slide 3 — Papéis

Speaker: Benedita · Time: 0:45

- Papéis fixos todo o semestre.
- Benedita: porta-voz e IA (arquitetura). Fábio: IA (infraestrutura).
- Alessandra e Daniel: atacantes (criptografia; auditoria).
- Matilde e Chloe: revisoras (backend/autenticação; frontend).

Speaker notes: Separámos papéis para a crítica ser independente das conversas com a IA: quem reviu não usou IA na sua parte. Alternativa rejeitada: todos usarem IA, o que tira independência à revisão. [CONFIRMAR] uma linha por membro, a pedir a cada um.

---

## Slide 4 — (v) Registos de IA

Speaker: Fábio · Time: 1:00

- Por prompt principal: contexto, prompt, resumo, decisão, razão.
- Registos datados; respostas resumidas, prompts não são exportação completa.
- Exemplo de erro da IA: removeu o módulo Shamir como "não usado".
- Revertemos: R-C exige partilha por limiar.

Speaker notes: Eu escolhi os prompts principais e registei a decisão e a razão de cada um. A IA removeu o módulo da Alessandra por parecer sem uso; eu repus, porque o enunciado exige Shamir. Alternativa: confiar na análise estática; não prova que o código é morto (Deliverable 5, 5.1).

---

## Slide 5 — (i) Sistema

Speaker: Benedita · Time: 1:00

- Ideia central: o servidor nunca vê texto limpo nem chaves de ficheiro.
- Cifra no browser (AES-256-GCM); chaves embrulhadas por utilizador.
- Cifra exterior com chave por ficheiro no KMS (OpenBao).
- Ciphertext em MinIO; metadados em PostgreSQL.

![Storage só com ciphertext](../deliverables/04-validation-plan/evidence/2026-12-01-demo-ui/30-storage-only-ciphertext.png)

Caption: R-A / SR-01 — o armazenamento guarda apenas ciphertext.

Speaker notes: Propus DEC-01: cifrar no browser. Porque não cifrar no servidor: um servidor ou administrador comprometido leria tudo (SR-01). Tudo o resto decorre disto: chaves embrulhadas, partilha por shares, eliminação por destruição de chaves.

---

## Slide 6 — (ii) Requisitos de segurança

Speaker: Matilde · Time: 1:00

- Cinco requisitos do enunciado (R-A a R-E) deram SR-01 a SR-26.
- R-C: o docente esclareceu "superior ou igual" ao limiar.
- Dois modelos de identidade: OIDC e pseudónimo.
- Pseudonimato com rastreabilidade, não anonimato total.

![Identidade pseudónima](../deliverables/04-validation-plan/evidence/2026-12-01-final-demo/03-anonymous-identity.png)

Caption: R-D / SR-21 — utilizador pseudónimo sem identidade civil.

Speaker notes: "Inferior ou igual" não protegeria nada; por isso o limiar é r ≥ k (SR-20). Anonimato sem rastreabilidade falha R-D e R-E, por isso o pseudónimo é persistente e sem escrow. Escolhi o limite de 5 tentativas falhadas no desafio pseudónimo (SR-25); [CONFIRMAR] Matilde confirma a sua formulação e os commits.

---

## Slide 7 — (ii) Sistema e modelo de ataque

Speaker: Daniel (0:45) + Alessandra (0:45) · Time: 1:30

- Daniel: administrador malicioso altera o log de auditoria (AT-08).
- Deteção: hash chain e checkpoints externos assinados.
- Risco residual: o log é tamper-evident, não tamper-proof.
- Alessandra: menos de k participantes não aprendem nada (Shamir).
- Backups após eliminação: bloqueados por crypto-shredding.
- AT-20: chave efémera trocada pelo backend; o browser recusa.

![AT-20: troca de chave recusada](../deliverables/04-validation-plan/evidence/2026-12-06-at20-ephemeral/01-db-swap-refused.png)

Caption: SR-02 / AT-20 — assinatura inválida no pedido de abertura; 0 aprovações enviadas.

Speaker notes: Daniel: escolhi detetar e não impedir, porque uma blockchain traria dependências sem justificação (Deliverable 3, 10.2); a imagem de auditoria está em ../deliverables/04-validation-plan/evidence/2026-12-01-complete-demo/71-audit-tampering-detected.png. Alessandra: Shamir dá segurança teórica abaixo de k; sobrescrever ficheiros não é fiável em SSD e backups. AT-20 residual: com 3 ou mais participantes, trocar a chave no diretório continua possível (Deliverable 2). [CONFIRMAR] Daniel e Alessandra escrevem as suas análises (guia: sem evidência própria registada).

---

## Slide 8 — (iii) Mecanismos

Speaker: Alessandra · Time: 1:00

- AES-256-GCM: integridade incluída, ao contrário de CBC.
- RSA-OAEP 3072 para embrulhar a DEK por utilizador.
- Chave KE por ficheiro no KMS: dá a eliminação.
- Duas camadas para dois requisitos: confidencialidade e eliminação.

![Ficheiro adulterado rejeitado](../deliverables/04-validation-plan/evidence/2026-12-01-final-demo/12-direct-tampered-rejected.png)

Caption: R-A / SR-02 — ciphertext adulterado é rejeitado antes de mostrar o ficheiro.

Speaker notes: Escolhi parâmetros e a biblioteca Shamir revista em vez de código próprio. Porque não CBC: sem integridade, exigiria autenticação separada. Porque não só apagar: sobrescrever não funciona em SSD, object stores e backups; destruir a chave não depende de encontrar cada cópia.

---

## Slide 9 — (iv) Testes

Speaker: Daniel · Time: 1:00

- Cada SR tem pelo menos um teste (Deliverable 4).
- Teste 1: k-1 shares são recusadas; k abrem o ficheiro.
- Teste 2: alteração do log de auditoria é detetada.
- Corrida final no browser: 26 passos, todos passam.

![k-1 shares recusadas](../deliverables/04-validation-plan/evidence/2026-12-01-final-demo/21-collective-2-one-share-refused.png)

Caption: R-C / SR-20 — uma share de duas é recusada.

Speaker notes: Os testes provam que os mecanismos funcionam nos casos testados; a segurança argumenta-se em (ii) a (iv). Não afirmo conformidade total com DEC-06: custódia externa e frescura exigem outra evidência. [CONFIRMAR] Daniel escreve os seus cenários e testes e a sua linha §6 (o guia regista 0 commits dele). Imagem da auditoria: 71-audit-tampering-detected.png (complete-demo).

---

## Slide 10 — Alterações às sugestões do chatbot

Speaker: Fábio · Time: 0:45

- IA removeu o módulo Shamir: revertido (R-C exige limiar).
- IA propôs índice extra na BD: rejeitado (0,2–0,3 ms medidos).
- IA usaria o OpenBao do projeto: mudado para instância isolada.
- IA a escrever o frontend: rejeitado, é da Chloe.

Speaker notes: Eu rejeitei o índice porque o EXPLAIN ANALYZE mostrou 0,2–0,3 ms com o índice existente. Usei uma instância isolada para não manusear as shares reais de unseal. A IA otimiza o pedido imediato; quem conhecia o enunciado e os donos do código apanhou os erros (Deliverable 5, 5.1).

---

## Slide 11 — Critical analysis

Speaker: Chloe (EN) · Time: 1:00

- AI helped: structure, many failure paths, negative tests.
- AI overstated: "solid", "26/26" while negative cases were untested.
- Team corrected: restored Shamir; checked the 4 merge fixes in the frontend.
- Limits: pseudonymity is not network anonymity; the log is tamper-evident, not tamper-proof.

Speaker notes: As a reviewer I accepted the frontend updates and the four fixes the AI made to my code, but those corrections were the AI's, not my decisions. [CONFIRMAR] Chloe has to add at least two AI outputs she received and her own findings in Deliverable 5 section 6; this slide must quote her findings, not AI text. Alternative rejected: trusting AI summaries without tests.

---

## Slide 12 — Obrigado

Speaker: Benedita · Time: 0:15

- Bem haja pela atenção. Perguntas?

Speaker notes: Cada membro responde pela sua área com as secções 1 a 4 do guia. Matilde cobre OIDC/PKCE e sessões; Fábio, infraestrutura e produtos não lecionados; Chloe, controlos do cliente (em inglês).
