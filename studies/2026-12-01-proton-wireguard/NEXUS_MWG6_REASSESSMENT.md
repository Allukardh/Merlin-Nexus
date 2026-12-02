# Questões para deliberação — Nexus, MWG6 e a engenharia já acumulada

**Status: APENAS MATERIAL DE ESTUDO. Nenhuma decisão arquitetural, autorização técnica, alteração de prioridade, implementação, promoção ou retomada.** O operador explicitamente pediu que o Nexus permanecesse intocado, inclusive seus Markdown, e que este estudo fosse lido e analisado no contexto do Nexus 10 quando ele decidir. A autonomia anteriormente concedida para desenvolvimento não se aplica a esta documentação como instrução de trabalho futuro. Não modificar cursor, START_HERE, README raiz, WORKING_AGREEMENT, código, CI, branches técnicas, hardware ou projetos legados em decorrência deste documento. Nenhuma recomendação abaixo tem força normativa.

## 1. Contexto e valor do projeto

AVP Legacy (shell) e AVP-vNext (Go) investigaram seleção de túnel/qualidade; MWG6 é a referência existente de complemento de IPv6 WireGuard seletivo em Merlin. Nexus unificou ideias de qualidade, IPv4/IPv6, identidade de dispositivo, recuperação e controle. Ao longo dos chats Nexus 01–10 houve substancial engenharia de modelos de capacidade, isolamento, segurança, estados/journals, prova de rotas, recuperação, CI e continuidade entre chats. Essas conquistas não deixam de existir quando se descobre que a configuração Proton pode explicar parte do sintoma original. Nexus é o maior projeto do operador até aqui, nas suas palavras, e constitui uma base de engenharia muito importante. Seu valor independe de ser executado como controlador final.

Na elaboração foi lido o estado documental do repositório e as diretrizes de continuidade; não se fez auditoria de código, CI técnico, refs candidatas ou reaproveitamento nesta tarefa. A base documental main imediatamente antes da publicação foi 3806ef2684cbf2b1dec56f1b96a4e426204ff8c5 (commit "docs: confirm B49 CI and preserve paused seamless B50 handoff", de acordo com metadados Git). Esse hash é proveniência da publicação, NÃO é base técnica, novo cursor ou ordem de iniciar B50. Estado e refs técnicas pertencem exclusivamente à documentação original, que deve ser consultada naquela análise se autorizada. A fronteira não é alterada.

## 2. O que o estudo muda na pergunta de engenharia

A hipótese original: múltiplos túneis candidatos relativamente equivalentes e degradação/saturação justificam um controlador inteligente para selecionar o melhor caminho por dispositivo. O novo estudo mostra:
- cinco clientes podem ter somente dois ingressos nacionais diferentes; seleção de número lógico não garante diversidade de caminho;
- opções por perfil têm semântica: Moderate NAT e port forwarding incompatíveis; DNS e tipo de serviço variam;
- medir ingresso é útil para topologia, mas não mede saúde da sessão, egress ou CDN real;
- configuração correta e MTU conservador produziram experiência significativamente melhor na percepção de uso, sem Nexus como controlador;
- isolamento/IPv6 ainda é uma limitação concreta a tratar, independentemente da seleção de rota;
- failover automático que muda política DNS, NAT, port forwarding, egress/região, identidade ou família pode ser regressão, mesmo com ping menor;
- P2P com porta encaminhada não tem backup equivalente nesta distribuição; uma troca de IP/porta pode exigir reanúncio e interromper sessões;
- Gaming e streaming têm critérios de saúde diferentes; baixa latência não é substituto de throughput sustentado ou estabilidade.

Não foi demonstrado que a saturação nunca ocorreu, que as cinco sessões são equivalentes internamente, que a nova configuração elimina degradação futura ou que todo o trabalho de controle adaptativo é redundante. O estudo apenas enfraquece a justificativa de assumir que toda lentidão deve ser resolvida alternando WGCs. Antes de escolher arquitetura, confirmar qual problema remanescente realmente requer engenharia.

## 3. Reflexão explícita do operador

No diálogo, após melhora da PS5 e reconfiguração, operador disse que estava repensando Nexus, talvez permanecer apenas com MWG6. Relatos subsequentes de melhora geral, 188→167 ms em Genshin, Netflix muito rápida reforçaram a reflexão. Solicitou relatório quase transcrição técnica para discutir no Nexus 10. Rejeitou qualquer modificação dos MD existentes do Nexus, mesmo links para este estudo. Aprovou uma pasta isolada na raiz.

Em sua última manifestação, ressaltou que Nexus é seu maior projeto, que o trabalho feito é singular e que talvez se possa aperfeiçoar muito o MWG6 usando tudo o que foi desenvolvido. Cogitou antecipadamente que Nexus, como AVP Legacy, AVP-vNext e o próprio MWG6, se torne uma base para um novo MWG6. Esta é uma **hipótese expressa pelo operador, ainda não deliberação**. Não chamar projeto de fracasso, não aposentá-lo, não converter repositório, não arquivar, não criar branch de implementação, não substituir MWG6 atual. A análise no Nexus 10 deverá levar em conta todos esses quatro predecessores e comparar requisitos com o que existe de fato.

## 4. Alternativas para discussão (não ranking ou escolha)

| Alternativa | Ideia | Benefício possível | Perguntas em aberto |
|---|---|---|---|
| A. Merlin + MWG6 existente | VPN Director e WireGuard nativos, só complemento IPv6 seletivo | simples, pouca sobreposição, comportamento previsível | recuperação, contenção dual-stack e compatibilidade com firmware/perfis atuais de MWG6 foram validadas? |
| B. Nexus como referência ou diagnóstico | reaproveitar diagnósticos/observação/read-only, sem controlador adaptativo | descobrir configuração ruim, drift, problemas de caminho, evidências reproduzíveis | quais componentes realmente independentes, custo, não interferência, separação de ownership? |
| C. Novo MWG6 (hipótese do operador) | partir de MWG6 e extrair/generalizar lições dos três projetos AVP Legacy, AVP-vNext e Nexus | complemento IPv6 com robustez de estado/recuperação sem complexidade desnecessária | escopo exato, linguagem, ownership, migração, compatibilidade e provas físicas; qual código realmente reutilizável? |
| D. Nexus reduzido | manter somente recursos comprovadamente necessários, delegar ao Merlin | preserva benefício de controle onde existe necessidade | que requisitos concretos não atendidos pela combinação simples? |
| E. Nexus adaptativo revisto | se demanda real comprovada, seleção por compatibilidade de serviço/capacidade antes de qualidade | resiliente a degradação recorrente real | como garantir egress/política, sessão, custo operacional, correlação dos ingressos, rollback? |
| F. Preservar sem execução | manter todo o desenvolvimento e histórico recuperáveis | decisão reversível, evita trabalho especulativo | gatilhos para voltar a investigar, não calendário obrigatório |

Essas alternativas podem coexistir como objetos de estudo, não como controladores concorrentes. Não presumir que C significa reescrever tudo em Go ou portar todos os subsistemas do Nexus. Não duplicar controles nativos só para reutilizar código. Não equiparar MWG6 existente à futura versão hipotética; não se verificou implementação atual de todas as funcionalidades nesta tarefa.

## 5. Matriz de questões técnicas para eventual análise do novo MWG6

O ponto central não é "quanto código salvar", mas qual requisito merece existir. Os itens abaixo são candidatos a análise, NÃO backlog aprovado. Cruzar com código real antes de afirmar que já estão implementados ou de portá-los.

| Conhecimento do Nexus ou predecessores | Pergunta de reaproveitamento |
|---|---|
| Inventário de ferramentas Merlin/Entware e diagnóstico por versão | pode evitar dependências e comandos incompatíveis sem checks redundantes? |
| VPN Director como intenção explícita; identidade MAC/reservas | como complementar IPv6 por dispositivo respeitando política nativa e alterações de regra? |
| Modelo separado de capacidade IPv4/IPv6 | como preservar IPv4 saudável, IPv6 local e VPN IPv6 sem egress misto/vazamento quando WAN6 falha? |
| Ownership de interfaces, tabelas, NAT66 e firewall nativo | como reutilizar o que Merlin já possui sem criar NAT66, MSS ou ACCEPT duplicados? |
| Regras, marks, escopo de identidade e containment | qual menor overlay suficiente; o que se comprova via pacote real e não só forma/route get? |
| Journals, transações, recovery, rollback, identidade de boot, repair/drift | quais problemas de ciclo de vida MWG6 precisa realmente resolver; preservar atomicidade e recuperação proporcionais? |
| Ensaios físicos de forwarding/marcas/negativas | quais provas são transferíveis e quais precisam de validação específica na nova implementação? |
| Observação e métricas de qualidade de AVP/Nexus | algum diagnóstico read-only realmente útil para distinguir configuração, WAN, serviço e túnel? |
| Cache por caminho/família/destino/classe e descoberta de destinos reais | se houver necessidade, medir serviço sem inspeção de payload, sem split por fluxo e sem tratar ping de ingresso como saúde de CDN |
| CI, regressões, continuidade e checkpoints | preservar o nível de rigor e o conhecimento do projeto, sem criar burocracia ou CI desnecessário |
| Failover/killswitch e transições verificadas | é preciso seleção adaptativa? Caso não, manter proteção de egress e sem dois controladores concorrentes |
| Perfis especializados e capacidades | se houver decisão por túnel, compatibilidade antes de score; nunca substituir P2P encaminhado por perfil incompatível |

Não pressupor que todo esse conjunto deva compor um novo MWG6. Possível orientação de estudo: começar por contrato de responsabilidades, comparar escopo existente, identificar lacunas demonstradas e só então avaliar solução mínima. A generalização versus acúmulo já era princípio do Nexus, mas este relatório não o redefine.

## 6. Evidência adicional que poderia informar a escolha — somente se solicitada

Uso normal e observação de estabilidade ao longo de dias; quantificar de forma pareada Genshin, PSN e Netflix se degradação reaparecer; contraprova válida de NAT/port forwarding sem assumir causalidade; confirmar real entrega IPv6 VPN e LAN, isolamento, comportamento em queda e recuperação sem leak; testar P2P somente se necessário; avaliar se o failover por serviço tem alternativa realmente compatível. Não há autorização para executar, agendar, monitorar, criar automação, reativar MWG6, tocar roteador ou coletar novos dados. Não repetir ensaios apenas porque há um chat novo. Caso sejam solicitados, examinar evidências antigas do Nexus e requisitos do operador para evitar duplicidade.

Critérios de decisão possíveis: necessidade remanescente concreta; impacto perceptível e mensurável; manutenção e custo computacional; propriedade/segurança; falhas e recuperação; reversibilidade; compatibilidade de perfis; diferença entre ambiente deste operador e objetivo provider-independent. Sem metas numéricas inventadas. Uma arquitetura simples que satisfaça requisitos demonstrados pode ser suficiente; uma arquitetura sofisticada é justificável quando resolve problemas concretos não atendidos pela simples.

## 7. Limites e conclusão não normativa

Este estudo não é um novo handoff. É material técnico isolado para que o operador e o assistente, no Nexus 10, analisem o que aprenderam e decidam juntos o destino do Nexus e do MWG6. Nenhum arquivo preexistente foi autorizado a mudar. O operador quer preservar toda a base, independente do produto final; o relato de melhora é um dado valioso, não conclusão universal. Nenhuma alternativa deve ser executada com base somente neste arquivo.

Ver [cronologia](STUDY.md), [evidências](EXPERIMENTAL_EVIDENCE.md), [topologia](PROTON_TOPOLOGY.md) e [configuração](OPTIMIZED_CONFIGURATION.md). A publicação é apenas documental; o estado técnico preservado no repo continua pertencendo aos seus documentos originais. A pasta raiz studies/ não está coberta pelos paths-ignore atuais de CI (somente docs/**/*.md e MD raiz conhecidos). Para não alterar o workflow nem gastar CI de Go sem mudança técnica, a publicação exclusivamente de novos Markdown usa a instrução GitHub [skip ci] na mensagem do commit, sem alterar o CI de commits futuros.
