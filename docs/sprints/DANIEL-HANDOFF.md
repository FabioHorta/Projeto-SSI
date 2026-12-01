# Entrega do Daniel para revisão do grupo

Data: 1 de dezembro de 2026. Código e evidências avaliados a partir da base 8e5a703. A divisão mais recente atribui a implementação ao Fábio. A documentação desta entrega usa os identificadores dos relatórios do grupo.

| Responsabilidade | Onde rever |
| --- | --- |
| (i) Fluxo da auditoria, eventos, registo, checkpoints e verificação | [Descrição técnica §5.7](../deliverables/01-technical-description/REPORT.md#57-audit-and-checkpoints) |
| (ii) Ameaças, adversários e cinco cenários focados, com riscos residuais | [Modelo de ameaças §5.2](../deliverables/02-requirements-threat-model/REPORT.md#52-audit-and-identity-scenarios-reviewed-for-validation) |
| (iii) Mecanismos, alternativas, pressupostos, limites e recomendação sobre a rota de metadados | [Mecanismos §6 e §8](../deliverables/03-security-mechanisms/REPORT.md) |
| (iv) Matriz dos 19 SR, ligação dos 16 AT, plano de auditoria e leitura das evidências | [Plano](../deliverables/04-validation-plan/REPORT.md) · [Matriz](../deliverables/04-validation-plan/TRACEABILITY.md) · [Evidências](../deliverables/04-validation-plan/EVIDENCE-REVIEW.md) |
| (v) Dois outputs reais analisados e linha pessoal preparada | [Análise](../deliverables/05-ai-usage/2026-12-01-daniel-documentation-review.md) · [Tabela §6](../deliverables/05-ai-usage/REPORT.md#6-human-review-register) |

## Para o Fábio

1. **Primeiro, resolver T11 (SR-05).** O teste arquivado de reutilização da sessão depois do logout falhou. Confirmar no ambiente isolado se a autoridade antiga é efetivamente rejeitada, guardar o estado/resposta sanitizados, corrigir a aplicação ou o teste conforme a causa e repetir na revisão final. A [evidência original](../deliverables/04-validation-plan/EVIDENCE-REVIEW.md#e2--later-browser-and-access-control-evidence) sustenta a prioridade, mas não diagnostica a causa.
2. **Validar T13/T15/T16/T25 em conjunto.** O verificador demonstra integridade local e assinatura. Falta evidência conjunta de retenção do checkpoint confirmado e da referência mais recente numa fronteira independente, permissões do uploader, deteção de rollback, contingência durável, suspensão/retoma e alertas. A branch local anterior dani/audit-finalization em 285df69 pode servir para comparar a implementação DEC6. É uma base divergente e terá de ser conciliada com a demo atual antes de reaproveitar código ou evidência. Rever também a minimização de rótulos/IP/metadados das fontes, alvo de SR-14.
3. **Fechar a recolha da revisão de demonstração.** Quando o Docker estiver disponível, usar o coletor do repositório sobre o commit final escolhido e guardar observações e limitações. O plano identifica as dependências de restauro, revogação, eliminação e autorizações que permanecem por evidenciar. Só colocar como executados os casos realmente observados. [Plano e evidências](../deliverables/04-validation-plan/EVIDENCE-REVIEW.md).
4. **Alinhar o formulário e a verificação de PR com a autorização atual.** A verificação .github/workflows/pr-declaration.yml mantém a condição histórica sobre quem pode usar IA. A declaração desta contribuição identifica Daniel como utilizador direto. A condição antiga não pode ser confirmada. A atualização cabe aos responsáveis pelo processo com a autorização do grupo.

## Confirmações pessoais e externas

- **Daniel** lê as duas comparações, regista as decisões e a data na linha §6. A declaração de uso direto de IA já está preenchida com o que aconteceu.
- **Daniel e Alessandra** registam a decisão conjunta sobre a rota de metadados na revisão testada. A proposta é manter a separação, condicionada à verificação em cada entrega de conteúdo e à comunicação de falhas detetadas na abertura. O contrato ainda assinala as duas confirmações como pendentes.
- **Fábio e Benedita** mantêm a responsabilidade pela justificação da qualidade do produto com apoio de IA. Os revisores confirmam as secções e os nomes/datas quando tiverem efetivamente revisto. Validar o pacote final em Overleaf ou no ambiente LaTeX partilhado antes da entrega académica.
- **Responsáveis pelo ambiente de demonstração** disponibilizam o armazenamento administrado independentemente, as identidades de teste e o ambiente Docker para a execução final. A presença do adaptador a Supabase não prova que o serviço configurado satisfaça as políticas.

## Apresentação

Para o diapositivo 7, Daniel pode explicar o que se detetou ao mudar um evento, por que motivo a última referência independente faz diferença e o limite imposto pelos eventos ainda sem checkpoint. Para o diapositivo 9, pode mostrar a cobertura dos SR, o teste de adulteração com controlo válido e o caso de 3 participantes em que dois não chegam para abrir. [Evidências](../deliverables/04-validation-plan/EVIDENCE-REVIEW.md).

## Mensagem para o grupo

A contribuição documental do Daniel para os entregáveis (i) a (v) está pronta para revisão. A matriz cobre os 19 SR e os 16 cenários de ataque, com ligações às evidências e aos casos ainda em aberto. Fábio, o primeiro ponto técnico é validar a falha de logout do teste T11. A confirmação da linha §6 pelo Daniel e a decisão sobre metadados com a Alessandra continuam pendentes.
