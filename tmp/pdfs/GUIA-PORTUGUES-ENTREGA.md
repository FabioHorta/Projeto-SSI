# Guia em portugues para a entrega

Este documento e uma traducao-resumo de apoio para leitura rapida. Os cinco PDFs oficiais da entrega continuam em ingles e nao foram alterados.

## Estado da entrega

- Demo e codigo: validados.
- E2E final: 26/26 testes passaram, sem falhas nem erros de pagina.
- Os PDFs finais oficiais sao os cinco relatorios em `docs/latex/out/`.
- Ainda existem confirmacoes humanas pendentes no Deliverable 5, secao 6.

## Deliverable 1 - Descricao tecnica

O sistema e uma plataforma de armazenamento seguro de ficheiros. O browser cifra o ficheiro antes do upload. O servidor guarda ciphertext, metadados cifrados e chaves embrulhadas, mas nao recebe o texto limpo nem a DEK em claro.

Componentes principais: browser, backend FastAPI, PostgreSQL, MinIO, OpenBao Transit, Authentik/OIDC, Nginx com TLS e checkpoints externos de auditoria.

## Deliverable 2 - Requisitos e ameacas

Os requisitos cobrem confidencialidade, eliminacao criptografica, abertura coletiva por limiar, autenticacao institucional ou pseudonima e auditoria.

Principais ameacas:

- substituicao de ciphertext, manifest ou chave publica;
- replay de callback OIDC, desafios ou aprovacoes;
- menos de k participantes tentarem abrir um ficheiro;
- adulteracao ou reordenacao do log;
- restauracao de uma chave KMS depois de uma eliminacao;
- comprometimento do IdP ou perda do material de recuperacao.

Limites assumidos: nao se revoga plaintext ja descarregado, nao se protege contra JavaScript malicioso servido ao browser, e a custodia independente das shares do KMS ainda nao esta demonstrada.

## Deliverable 3 - Mecanismos

### Criptografia

- AES-256-GCM cifra conteudo e metadados no browser.
- Cada cifra usa nonce de 96 bits e tag de 128 bits.
- RSA-OAEP de 3072 bits, com SHA-256, embrulha a DEK para cada utilizador.
- ECDSA P-256 com SHA-256 assina manifests e provas.
- PBKDF2-HMAC-SHA-256 protege a vault local, com 600 000 iteracoes e salt aleatorio.
- SHA-256 produz digests de conteudo, metadados, wrappers e cadeia de auditoria.
- JCS/RFC 8785 garante os mesmos bytes canonicos em JavaScript e Python.

### Identidade e transporte

- OIDC usa Authorization Code com PKCE, state, nonce, issuer, audience e assinatura do token.
- TLS verifica certificado, nome do servidor e CA confiavel.
- OIDC, PKCE, JCS e AES-GCM sao escolhas tecnicas adicionais; nao aparecem explicitamente nas aulas fornecidas.

### Aulas relevantes

- SHA-256: Aula teorica 1, PDF pp. 14-15; Lab 1, p. 5.
- AES e modos de cifra: Lab 1, pp. 2-4.
- Derivacao de chaves/PBKDF2: Lab 3, pp. 1-2.
- TLS, certificados e HTTPS: Lab 3, pp. 2-4.
- AES-GCM, OIDC, PKCE e JCS/RFC 8785: nao ensinados explicitamente nos PDFs fornecidos; estao justificados como escolhas do projeto.

## Deliverable 4 - Validacao

Foram definidos 27 cenarios. A evidencia executada mostra resultados positivos para login OIDC, registo de chaves, upload/download cifrado, negacao a outros utilizadores, partilha direta, partilha coletiva 2-of-3 e 3-of-3, tampering, CSRF, logout/replay e crypto-shredding.

O E2E final tem 26 verificacoes passadas. Isto nao significa que todos os cenarios planeados estejam completos: T10, T16 e T25 continuam como nao executados, e varios requisitos permanecem PARTIAL.

## Deliverable 5 - Uso de IA

So Benedita e Fabio usaram IA diretamente. Daniel nao usou IA; o texto da analise dele foi redigido com apoio do Fabio e confirmado por Daniel. A tabela de revisao humana deve ter uma entrada confirmada para cada membro.

## Antes de submeter

1. Obter a confirmacao de Alessandra e de Fabio no D5, secao 6.
2. Chloe confirmar a analise critica dos outputs de IA.
3. Daniel confirmar a sua linha e os cenarios apresentados.
4. Remover ou resolver os marcadores `[CONFIRMAR]` nos slides.
5. Manter as limitacoes PARTIAL/NOT EXECUTED explicitas; nao as apresentar como testes completos.
