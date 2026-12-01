# Perdeu-se na Cloud — Divisão final de tarefas (entregáveis)

Data: 2026-11-30. A parte de código fica com o Fábio. Todos os outros focam-se **apenas nos entregáveis**. Usar o guia [REPORT-GUIDE-PT.pdf](REPORT-GUIDE-PT.pdf) (Chloe: [REPORT-GUIDE-EN.pdf](REPORT-GUIDE-EN.pdf)) para saber o porquê, o como e as alternativas rejeitadas.

## Ordem de trabalho

| Passo | O quê | Porquê |
| --- | --- | --- |
| 1 | **(ii) Requisitos e ameaças** | É a base: os SR-xx definidos aqui são os que (iii) e (iv) têm de cobrir |
| 2 | (i) Descrição técnica e (v) IA, em paralelo | Não dependem dos IDs |
| 3 | (iii) Mecanismos e (iv) Testes | Usam os SR-xx da Matilde |
| 4 | Diapositivos e ensaio com cronómetro | 12 diapositivos, 10 minutos |

## Tarefas por pessoa

### Matilde — coordenadora do (ii)
- [ ] **(ii)** Fechar a lista de FR e SR, cada um com a frase do enunciado de onde vem. **Primeira entrega para o grupo.**
- [ ] **(iii)** Mecanismos de identidade: OIDC + PKCE, sessões/CSRF, login pseudónimo.
- [ ] **(iv)** Testes de identidade e acesso.
- [ ] **(v)** Linha própria na tabela §6, descrevendo o commit `fcebedc` (o que recebeu, o que mudou e porquê).

### Daniel — coordenador do (iv)
- [ ] **(ii)** Modelo de ameaças (ativos, adversários) e 3–5 cenários de ataque à auditoria e à identidade.
- [ ] **(iii)** Secção da auditoria, incluindo o que **não** garante.
- [ ] **(iv)** Matriz em que cada SR tem um teste, mais os testes da auditoria.
- [ ] **(v)** Linha própria na tabela §6.
- **É quem tem mais em falta e o que mais arrisca a nota do grupo.**

### Alessandra — coordenadora do (iii)
- [ ] **(iii)** Tabela requisito → mecanismo → alternativa rejeitada → aula onde foi dado.
- [ ] **(ii)** Ataques criptográficos: Shamir forjado, reutilização de nonce, backups depois de eliminar, fuga de metadados.
- [ ] **(iv)** Testes de cripto: k-1 partes falham e k funcionam, adulteração rejeitada.
- [ ] **(i)** Fluxos de upload, download, partilha e eliminação.
- [ ] **(v)** Linha própria na tabela §6.

### Benedita — coordenadora do (i) e porta-voz
- [ ] **(i)** Visão geral, atores, arquitetura e fronteiras de confiança.
- [ ] **(v)** Os seus prompts, e o que fez com cada ponto R01–R06 da revisão da IA.
- [ ] **Apresentação:** 12 diapositivos e ensaio com cronómetro.
- [ ] **(v)** Linha própria na tabela §6.

### Chloe — reviewer (presents in English)
- [ ] **(i)** User view, with demo screenshots and captions.
- [ ] **(iii)** Client-side controls. **(iv)** Browser tests.
- [ ] **(v)** **Write your own critical review** of at least 2 AI outputs you received (e.g. the frontend handoff contract and the 4 AI fixes to your code): what was wrong and what you decided. This is the basis of your critical analysis slide.
- [ ] **(v)** Your own row in table §6.

### Fábio — código e evidência
- [ ] Pôr a demo estável e tirar os prints que provam cada requisito (com legenda a dizer qual SR demonstram).
- [ ] **(i)/(iii)** Infraestrutura e justificação dos produtos não lecionados (OpenBao, Authentik, MinIO, Supabase, ngrok).
- [ ] **(iv)** Testes de infraestrutura e resultados reais (só os executados, com data).
- [ ] **(v)** Confirmar a tabela §5.1 com as razões; escolher os prompts principais.
- [ ] Juntar o email do professor com a data; atualizar o README.

## Regras para todos

1. Cada membro escreve a sua parte **sem usar IA**, exceto a Benedita e o Fábio (regra dos papéis do enunciado).
2. Usar os IDs da Matilde (SR-xx) em todos os relatórios.
3. Para cada decisão: o que é, porquê, alternativa rejeitada e o que **não** garante.
4. Cada membro apresenta a sua decisão na primeira pessoa e aponta a prova ("Eu escolhi X porque Y; está em Z").
5. A tabela §6 do Entregável 5 não pode ficar com nenhuma linha *Pending*.
