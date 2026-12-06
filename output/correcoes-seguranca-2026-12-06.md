# Revisão de segurança — 6 de dezembro de 2026

## Alterações implementadas

### AT-21 — eliminação sem prova verificada pelo worker

Antes: o pedido do proprietário era validado na API, mas o worker confiava no estado
persistido e não voltava a validar a assinatura.

Agora: a API guarda o pedido canónico e a assinatura; antes de destruir a KE ou
limpar o ciphertext, o worker verifica a assinatura ECDSA com a chave pública
registada, o proprietário, o ficheiro, a revisão, o hash do manifesto e a janela de
validade no instante de aceitação. A ausência ou adulteração da prova bloqueia a
operação. Pedidos antigos sem prova não são automaticamente autorizados.

Ficheiros: `backend/app/files/{service,repository,deletion,owner_deletion_proof,persistence_models}.py`.
Migração: `backend/alembic/versions/d8a21c064001_owner_deletion_proof.py`.

Prova: testes com ECDSA real e PostgreSQL descartável recusam assinatura ausente,
alterada e manifesto substituído, mantendo a chave e o ciphertext. O E2E com
PostgreSQL, MinIO e OpenBao reais utiliza agora a API de eliminação assinada.

Limite: esta alteração não cria um diretório de chaves independente de um administrador
que consiga alterar simultaneamente os dados e as chaves públicas de confiança.

### AT-08 — verificação de auditoria

Antes: IDs repetidos podiam passar a verificação da cadeia; verificar apenas o
checkpoint podia aceitar conteúdo alterado com hashes guardados intactos; certas
estruturas malformadas provocavam exceções.

Agora: IDs têm de ser inteiros positivos e estritamente crescentes; o checkpoint
tem estrutura validada; a sua verificação também recalcula a cadeia dos eventos.
IDs não precisam de ser consecutivos, pois uma transação abortada pode deixar
intervalos legítimos na sequência PostgreSQL.

Ficheiro: `backend/app/audit_verify.py`.
Prova: os novos testes reproduziram quatro falhas antes da correção e passaram depois.

Limite: sem uma referência externa confiável e suficientemente recente, não se
deteta necessariamente a remoção de eventos após o último checkpoint.

### AT-20 — armazenamento de pinning indisponível

Antes: a ausência de armazenamento local permitia aceitar a entrada do diretório
sem guardar a chave para comparação futura.

Agora: a operação é recusada com `KEY_PIN_UNAVAILABLE`.
Ficheiro: `frontend/api/client.js`.
Prova: teste adversarial com armazenamento indisponível e regressão do frontend.

Limite: trust-on-first-use não autentica por si só o primeiro contacto. Confirmar
uma impressão digital por canal independente continua necessário para esse adversário.

### AT-24 — evidência adicional, sem alteração da lógica de sessões

Novos testes percorrem as rotas OIDC e confirmam que um novo login altera o cookie,
revoga a sessão anterior e não promove um cookie escolhido pelo atacante.
Ficheiro: `backend/tests/test_oidc.py`.

### AT-07/T10 — ensaio parcial de restauração

No E2E descartável, depois da eliminação, restauraram-se os bytes do ciphertext e
tentou-se usar o envelope guardado anteriormente na base. O OpenBao recusou o
unwrap porque a KE já não existia.

Isto valida esse subconjunto da restauração de dados da aplicação. Não demonstra
restauração integral de backups nem impede recuperar uma snapshot anterior do KMS.
Ficheiro: `infra/e2e-owner-flow.py`.

### Coerência entre modelos e migrações

Declararam-se nos modelos os índices já presentes nas migrações e removeu-se uma
restrição única redundante com a chave primária composta de participantes.
`alembic upgrade head` e `alembic check` passaram numa base vazia descartável.

## Verificação executada

- Backend: 451 testes e 25 subtestes passaram.
- Frontend: 162 testes passaram.
- Infraestrutura: 78 testes passaram. Um servidor TLS de teste escreveu uma
  exceção de ligação abortada durante o ensaio; o runner terminou com OK.
- E2E com PostgreSQL/MinIO/OpenBao reais e descartáveis: 31/31 verificações passaram,
  incluindo falha de escrita na auditoria, bloqueio de leitura/eliminação e recuperação.
- Regressão no browser na stack atualizada: 26/26 verificações passaram, sem erros
  de página, com contas novas, partilhas diretas/coletivas, tampering, eliminação,
  password local errada e replay da sessão após logout.
- Ruff e ESLint: passaram após remover o script temporário de montagem de vídeo.
- Migrações: aplicadas desde zero e sem diferenças face aos modelos.
- Stack local: migração aplicada e serviços reconstruídos; `/` respondeu 200 e
  `/auth/session` respondeu 401 sem autenticação.

## Pontos que continuam abertos

- Contingência durável e ensaio completo de indisponibilidade da auditoria (AT-15).
  O bloqueio de leitura/eliminação por falha de INSERT e a recuperação já foram
  demonstrados no E2E; não equivalem a uma fila durável independente.
- Publicação automática/frescura independente dos checkpoints (AT-08/12).
- Confirmação independente das chaves no primeiro contacto (AT-20).
- Custódia independente do material KMS e restauração integral de backups (AT-07/26).
- MFA/configuração e comprometimento do IdP (AT-17/27).
- Recuperação/revogação/migração de dispositivo (AT-18).

Não é possível garantir apagar cópias já descarregadas (AT-22), impedir uma
coligação de k participantes autorizados de guardar o segredo (AT-06), ou proteger
um vault desbloqueado de código malicioso executado na mesma origem (AT-13/23)
apenas com estas alterações. Estes limites continuam a exigir uma garantia
explicitamente delimitada.

O resultado não deve ser apresentado como «os 27 ataques estão resolvidos».
