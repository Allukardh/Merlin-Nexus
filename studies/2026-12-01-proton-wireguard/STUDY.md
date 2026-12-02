# Proton WireGuard — Empirical Network Optimization and Architectural Reassessment

**Estudo independente de campo — 01/12/2026 (horário do operador).** Status: observações iniciais de uma configuração adotada; não é decisão de arquitetura, não é instrução de implementação, não é aceitação física do Nexus. Leitura e análise futura no Nexus 10 exclusivamente quando o operador solicitar. Nenhum arquivo existente do projeto, código, workflow ou cursor é alterado por este estudo.

## 1. Por que preservar esta investigação

O problema começou como uma experiência cotidiana: capas de jogos da PlayStation Plus demoravam a aparecer na PS5 Pro sob VPN, enquanto pela WAN direta apareciam quase imediatamente. Havia também percepção de lentidão na navegação e no carregamento inicial de serviços. O operador não queria simplesmente aceitar que VPN sempre é lenta. Já vinha construindo uma solução sofisticada de qualidade de rede, AVP Legacy → AVP-vNext → Merlin-Nexus, com o MWG6 como referência de IPv6 seletivo. A investigação acabou levantando uma questão anterior à seleção adaptativa: a própria configuração de cada caminho é adequada à sua finalidade?

O operador considera Nexus seu maior projeto até então, de enorme valor técnico. Nenhuma descoberta invalida automaticamente seus anos/dias de engenharia ou a necessidade de suas proteções. O estudo é base para discussão, não sentença. Em particular, o operador explicitou ao final uma possibilidade preliminar: preservar o Nexus como referência de engenharia, junto a AVP Legacy, AVP-vNext e MWG6, para conceber um novo MWG6 significativamente aperfeiçoado. Isso não é uma escolha já feita.

## 2. Ambiente, estado inicial e metodologia

ASUS RT-AX88U Pro; firmware identificado no terminal como Asuswrt-Merlin 3006.102.9_0, build de 23/09/2026. WAN PPPoE; LAN br0. Proton VPN Unlimited, cinco clientes WireGuard nativos wgc1–wgc5 e VPN Director. Equipamentos relevantes: PS5 Pro, laptop Windows, LG OLED C2 (webOS com Homebrew Channel), equipamento destinado a P2P. MWG6 e Diversion estavam desativados segundo o diálogo. Nexus não é controlador de produção. Não se presume que a configuração antiga de seleção de dispositivos descrita no handoff do Nexus seja a atual. A captura final deste estudo registra uma configuração posterior; isso é somente evidência de campo, não atualização do handoff.

Método: comparar WAN e VPN, separar IPv4/IPv6, usar comandos PowerShell de uma linha (preferência do operador), observar DNS/TCP/TLS/TTFB/tempo total, comparar endpoints, reduzir MTU como hipótese, observar interface/firewall/MSS, fazer testes DF e depois captura em pontos diferentes do caminho. Evitar modificar WAN e outras funcionalidades desnecessariamente. Ações físicas foram realizadas pelo operador, não pelo assistente. Testes de uma variável por vez foram desejados, mas a configuração final alterou várias variáveis: causalidade isolada ainda não demonstrada.

### Proveniência e honestidade da reconstrução

Foram reabertos neste trabalho os 32 anexos disponíveis: cinco .conf, onze saídas PowerShell, nove registros de terminal/captura, JSON logicals e seis imagens. Os resultados de pacotes, tempos, configurações e topologia foram extraídos ou conferidos nos arquivos; imagens foram inspecionadas. A parte inicial do diálogo não estava integralmente presente em texto literal no contexto de elaboração: a reconstrução narrativa usa a síntese disponível do chat, corroborada pelos anexos, além dos turnos finais efetivamente visíveis. Não se afirma ter transcrito literalmente todos os turnos ou cada pacote. Ver inventário, critérios e dados em [EXPERIMENTAL_EVIDENCE.md](EXPERIMENTAL_EVIDENCE.md). Os arquivos originais com dados privados permanecem fora do Git. Toda declaração de estado operacional não capturada é marcada como relato ou hipótese.

## 3. Cronologia causal — o incidente das capas

### 3.1. Primeiro diagnóstico: não confundir velocidade com latência inicial

O usuário percebia demora na abertura de páginas e no carregamento de imagens/capas, não simplesmente baixa taxa de transferência. PS5 em VPN apresentava problema em mais de um servidor (#43 e #130 segundo diálogo); em WAN melhorava. Isso já impedia atribuir tudo a um servidor isolado. Uma conexão HTTP envolve resolução, conexão, TLS, resposta inicial, transferência e eventualmente múltiplos hosts. Um ping pequeno não prova boa experiência, e um download rápido não prova abertura rápida.

O primeiro PowerShell (saida.md) testou DF a 1.1.1.1 de 1420 até 1280 bytes totais, com três tentativas por tamanho. 1420 passou 3/3; 1400 perdeu 1/3, menores passaram. Em seguida curl -4 e -6 para Cloudflare: IPv4 concluiu (2,478 s total, 1,037 s até primeiro byte); IPv6 expirou em 20 s, sem TCP/TLS. O cenário não sustentava uma simples barreira de tamanho de 1280–1420. Testes manuais com WGC reduzido para 1380 e 1280 não resolveram o sintoma segundo o diálogo; terminal confirma wgc1 1280 em um momento, os demais 1420.

### 3.2. IPv6 nativo: problema paralelo, não misturar as duas causas

O operador desejava IPv6 nativo na LAN e IPv6 Proton somente para dispositivos roteados pelo túnel. Dois testes de icanhazip separados por família tiveram IPv4 bem-sucedido e IPv6 com timeout ~8 s; o terminal mostrou endereçamento global PPPoE, prefixo LAN e rota default via RA no main. Tabelas WGC e NAT66 nativo existiam; ip -6 rule exibia local e main, sem prova de regra seletiva ativa. Encaminhamento IPv6=1. Ping6 a Cloudflare e Google diretamente por ppp0 e a partir de endereço LAN falhou 4/4 em cada caso. Curl -6 vinculado a ppp0 resolveu AAAA, vinculou socket e falhou antes da conexão TCP. Não se tratava apenas de navegador, PS5 ou política do VPN Director.

Conclusão restrita: a WAN IPv6 estava sem entrega fim a fim nos destinos/horário testados apesar de estado estrutural válido. A origem exata (ISP, upstream, CPE, caminho ou outro fator) não foi provada. Não repetir investigação ampla, trocar ISP, reconfigurar PPPoE ou instalar nada por causa deste relatório. Não presumir que IPv6 interno do Proton está sendo encaminhado seletivamente só porque o arquivo tem ::/0. A investigação IPv6 e o incidente de performance IPv4 são independentes até prova em contrário. Um timeout dual-stack pode contribuir para lentidão de alguns apps, mas não explica de forma demonstrada a diferença PS5 WAN/VPN. Proteção contra vazamento/fallback IPv6 ainda precisa de validação própria caso autorizada.

### 3.3. Curl IPv4: sinais variados, não benchmark definitivo

Foram feitos três testes por URL Cloudflare, Google e PlayStation Store; primeira bateria sem -L, segunda e terceira com -L e IP público registrado antes. Cloudflare e Google retornaram HTTP200; Store 302 sem seguir redirects e 200 com -L. DNS geralmente baixo depois da primeira tentativa, mas TCP e TLS variaram (Store TCP chegou a 1,062 s; Google TLS a 0,502 s). Não comparar total de 302 com total de 200 como mesmo trabalho. Curl não baixa todas as imagens/JS de uma página, não simula QUIC/HTTP3 ou o PS5 e não identifica a CDN de capas. As três séries completas de valores estão no anexo experimental. Endereços de saída foram omitidos por privacidade; os logs, isoladamente, não estabelecem a atribuição exata de todos os grupos às condições de rede. Não inventar mapeamento.

### 3.4. Configuração original Full: descoberta relevante

O usuário havia habilitado todas as opções possíveis em todos os cinco arquivos gerados pelo Proton: NetShield 2, Moderate NAT on, NAT-PMP on, VPN Accelerator on. Os próprios comentários dos cinco arquivos e a imagem da interface de geração para roteador confirmam essa combinação. Isso não significa que o serviço aplicava ambas simultaneamente; o cliente WireGuard não interpreta esses comentários como comandos locais. São metadados do perfil provisionado no provedor.

A documentação oficial Proton de Moderate NAT e encaminhamento manual informa que port forwarding e Moderate NAT não podem ser usados simultaneamente. Esse é um conflito de configuração/intenção documentado, não prova do mecanismo de lentidão. O fato de a interface permitir marcar ambas no momento registrado é uma observação direta do print e dos .conf; não inferir como o backend resolve o conflito, se prioriza uma flag, se ignora outra ou se altera a sessão.

Segundo o diálogo, foram testados desligar NetShield e um perfil apenas com VPN Accelerator; a demora não desapareceu satisfatoriamente. A combinação WGC2 BR#134 com NetShield 2, Accelerator on, Moderate NAT on, NAT-PMP off teve experiência de navegação semelhante à WAN. O operador indicou que faria a contraprova antiga versus nova no mesmo servidor posteriormente. **Essa contraprova não foi entregue neste estudo.** O achado muda a prioridade da hipótese, mas não prova que NAT-PMP isoladamente causou os sintomas. NetShield, NAT, IP de saída, estado de conexão, carga, caminho, cache e horário podem confundir. Não presumir que port forwarding sempre prejudica navegação ou que Moderate NAT reduz RTT em qualquer jogo.

### 3.5. Investigação profunda do MTU, mesmo após uma hipótese de configuração mais promissora

O operador quis acertar o MTU tecnicamente, não por receita pronta. Print PPPoE: MTU/MRU 1492. br0 1500. Pela WAN, pings DF de payload 1464 (IP total 1492) passaram 4/4 para Cloudflare e Google, 1465 (1493) exigiu fragmentação; 1500 também. Três endpoints originais distintos do Proton aceitaram 1492 (4/4 cada). Não houve negociação/teste RFC4638 para 1500 sobre PPPoE; não alterar WAN.

Com outer IPv4, overhead fixo de pacote de dados WireGuard=60 bytes (20 IP + 8 UDP + 32 WG). Com outer IPv6, 80 bytes. Limite nominal 1492−60=1432, ou 1412 com outer IPv6. Padding e MTU efetiva do peer/caminho também importam; cálculo não prova adequação bidirecional. Todos os cinco exports selecionavam transporte IPv4 (a linha de endpoint IPv6 era comentada); o nome de um arquivo dizia IPv6 Only, mas seu transporte efetivo não era IPv6-only.

O teste elevou apenas wgc2 a 1432 e verificou wg show endpoints. Regras MSS clamp foram inicialmente procuradas em mangle (sem retorno); revisão do filter encontrou TCPMSS --clamp-mss-to-pmtu em FORWARD e WGCF para os cinco WGCs em ambas as famílias. Não adicionar regras duplicadas por falsa ausência. MSS atua em TCP SYN, não corrige UDP/ICMP/fragmentação interna.

Pings DF a 1433 geraram indicações de fragmentação (Windows pode contabilizar mensagem ICMP de erro como recebido, por isso 1/10 não é sucesso de eco). 1432 passou com algumas perdas; 1431, 1424 e 1420 também perderam. Uma bateria 20 por tamanho para 1.1.1.1 teve 17/20 tanto em 1432 quanto em 1420, 20/20 em 60. Outra teve 17/20 a Cloudflare e 20/20 a Google em 1432. Depois 30 rodadas intercaladas de cinco tamanhos mostraram perda também em tamanhos pequenos e 1420, sem relação monotônica. Logo, não atribuir toda perda ICMP a MTU, não confundir taxa de resposta ICMP com perda TCP/UDP.

A captura decisiva foi separar o tráfego externo de encapsulamento (ppp0) e interno (wgc2). Captura filtrada por comprimento >=1490 ou fragmentação registrou 40 datagramas de saída com IP total 1492, UDP payload 1464, offset zero, flags none, zero drops de captura. Portanto o ASUS efetivamente enviava 1432 internos dentro de 1492 externos, sem evidência de fragmentação externa naquele conjunto. A ausência de retorno de 1492 nesse filtro não significa ausência de retorno: pacotes menores não correspondem ao filtro.

A captura interna em wgc2 para 8.8.8.8 revelou que os retornos de 1432 vinham em duas partes: primeiro fragmento IP 1420, offset 0, MF; último IP 32, offset 1400. 10 pedidos, 8 primeiros fragmentos, 10 últimos; duas respostas incompletas coincidiram com as duas falhas do ping. Para 1420 e 60, dez pedidos e dez respostas sem fragmentação interna no recorte. Os dois fragmentos carregam 1400+12 bytes de payload IP; com cabeçalho de 20, equivalem a datagrama original 1432. Isso localiza a manifestação no tráfego interno recebido; não prova quem na infraestrutura remota fragmentou nem por que exatamente dois primeiros fragmentos faltaram. É compatível com limite de 1420 no lado remoto/caminho. Capturas de PPPoE mais amplas também continham tráfego concorrente de outros perfis que usam o mesmo endpoint; não atribuir todos os pacotes a wgc2.

Decisão do operador: retornar e padronizar **1420** nos cinco túneis com outer IPv4. A otimização adicional de 12 bytes no limite teórico não justifica a fragmentação observada no retorno. Não é garantia universal de ausência de perdas ou MTU ótimo para todos os destinos; nenhum teste de throughput foi feito para escolher entre 1420 e 1432. Se outer IPv6 for efetivamente utilizado no futuro, 1412 é teto nominal nesse PPPoE; exige nova prova de caminho e padding.

### 3.6. Infraestrutura Proton: não tomar nomes de servidores por caminhos independentes

Os cinco arquivos originais revelaram BR#130/#134/#138 compartilhando IP, chave pública do peer e endpoint IPv6; Bouncing 0/4/8. BR#43 outro endpoint; BR#47 terceiro. O operador havia escolhido três P2P/IPv6, um Smart Routing e um apenas com ícone IPv6 por intuição; esclareceu que não queria viés ou apego a seus números originais. Buscou-se entender o provedor antes de selecionar.

Para isso, o operador obteve o corpo da resposta JSON logicals no Firefox DevTools, em vez de HAR com cookies. O estudo reabriu o JSON: 2381 registros lógicos, 149 países de saída, 15 registros com ExitCountry BR, dos quais 12 de entrada direta BR e três Secure Core com entrada IS/SE/CH. Os 12 diretos, que correspondem ao print do seletor, agrupam-se em cinco endpoints distintos. Dois grupos anunciados como nacionais sem HostCountry alternativo (BR#43 e BR#130/134/138); três grupos HostCountry US, com Smart Routing e saída anunciada brasileira. RTT observado ~43–46 ms versus ~160–171 ms corrobora a diferença de caminho, não geolocalização independente de hardware. A carga era instantânea e divergente entre print e JSON, sem base para concluir capacidade sustentada.

Bateria final de 30 pings por cada um dos cinco endpoints, laptop instruído a ficar fora da VPN; 149 de 150 respostas. Dois caminhos nacionais muito melhores em RTT local. Isso mede alcançabilidade/latência ao ingresso do provedor, não o serviço real dentro do túnel, nem RTT de game server, nem throughput, nem IP público de saída. Distintos IPs de entrada não garantem falhas independentes; o mesmo IP também não prova uma única máquina física nem mesma política NAT/egress. A unidade relevante de redundância deve considerar ingresso, região física, capacidades, serviço e falhas compartilhadas, além da identidade lógica.

### 3.7. Especialização dos cinco perfis: primeira proposta e revisão

Com os dados, a primeira distribuição proposta foi WGC1 P2P BR#138 (NAT-PMP on, Moderate off); WGC2 Gaming BR#134 (Moderate on, NAT-PMP off); WGC3 General/Privacy BR#43 (ambos off); WGC4 Gaming Backup BR#43 (Moderate on, NAT-PMP off); WGC5 contingência internacional/P2P BR#12 ou #16 (EUA físico, saída BR anunciada). Todos NetShield2, Accelerator on, MTU1420, keepalive25, outer IPv4. O quinto permaneceu provisório; considerou-se investigar outros países fisicamente na América do Sul, sem executar. Operador adotou a configuração e perguntou sobre streaming para OLED C2. Inicialmente recomendou-se compartilhar WGC3 e apenas usar nível 1 de NetShield em um perfil de streaming se necessário.

O operador observou que o perfil internacional ficaria sem uso e preferiu dedicar o WGC5 à TV. Isso substituiu a proposta anterior. BR#130 foi escolhido para WGC5 com NetShield1, ambos NAT off, Accelerator on. WGC3 e WGC5 têm endpoints diferentes entre si; WGC1/2/5 continuam compartilhando ingresso. O operador questionou se Homebrew Channel poderia ser considerado malware. Foi distinguido software alternativo/gerenciador aberto de ferramentas de exploit, listas DNS e falsos positivos. NetShield filtra domínios, não escaneia aplicativos instalados; não há prova de bloqueio do repositório oficial. Nível 1 preserva proteção DNS contra domínios maliciosos sem filtragem de ads/trackers. Não confundir com proteção de código root. Se incompatibilidade ocorrer, comparar de forma controlada; não desligar preventivamente toda proteção. Não houve teste formal de Homebrew nesta rodada.

### 3.8. Configuração efetivamente adotada e observações finais

Print final VPN Director: cinco clientes habilitados, nomes WGC1 P2P-BR-138, WGC2 GAMING-BR-134, WGC3 GENERAL_PRIVACY-BR-43, WGC4 GAMING_BACKUP-BR-43, WGC5 STREAMING-BR-130. Regra P2P desabilitada, PS5 → WGC2, laptop → WGC3, OLED → WGC5, WGC4 sem cliente. Campos de IP de dispositivos omitidos. Print não é prova de handshake/estado de pacotes de todos nem de cada opção do perfil novo; operador relatou ter adotado as configurações.

O operador relatou melhora em todos os aparelhos: "tudo melhorou"; Genshin Impact passou de 188 ms para 167 ms (21 ms, redução 11,17% relativamente a 188); posteriormente, "netflix agora ta uma bala pra carregar os filmes". Relato de capinhas e navegação melhoradas integra a sequência. Não há série temporal de FPS, jitter do jogo, bitrate, tempo inicial Netflix, número de sessões ou medição pareada; não inventar. São observações operacionais valiosas que motivaram reavaliação, não benchmark controlado nem conclusão de causa única. O usuário riu da configuração Full e da origem trivial do estudo — capinhas lentas — diante da profundidade da engenharia envolvida.

### 3.9. A reflexão sobre Nexus e MWG6

Após observar as melhorias, o operador disse que estava repensando o Nexus e a possibilidade de permanecer apenas com MWG6. O assistente sugeriu como hipótese uma arquitetura nativa Merlin/VPN Director + MWG6, preservar Nexus e reavaliar após uso real, além de ferramenta diagnóstica ou simplificação. O operador enfatizou que nada deve ser decidido neste chat, que Nexus é seu maior projeto, e que a base acumulada pode permitir aperfeiçoar muito o MWG6. Ele pausou o desenvolvimento no Nexus 10 e pediu um relatório amplo para deliberar naquele contexto. **A hipótese do novo MWG6 não autoriza uma linha de código, mudança de documento normativo, migração ou ação no roteador.** Não reinterpretar liberdade offline antiga como permissão sobre este estudo.

O assistente inicialmente sugeriu referenciar o estudo em README, START_HERE, CHAT_HANDOFF, CONTINUITY_LOG; o operador rejeitou expressamente essa integração. Aprovação restrita à pasta independente studies/ na raiz, sem editar qualquer arquivo existente. A proposta de estudo é somente material para leitura quando explicitamente solicitado no Nexus 10. A decisão estratégica pertence ao operador. Pausa não é abandono, retirada de gates ou aposentadoria de código.

## 4. Síntese epistemológica

| Constatação | Nível de evidência |
|---|---|
| Cinco exports Full com flags simultâneas; gerador permitiu as duas | Direta, arquivos e print |
| Incompatibilidade documentada Moderate NAT × port forwarding | Documentação oficial Proton |
| Combinação nova WGC2 melhor na percepção | Relato operacional; causalidade isolada pendente |
| WAN MTU/MRU 1492; DF 1492 passa e 1493 não | Print, interfaces e testes, escopo observado |
| WGC2 1432 gera outer 1492 sem fragmentação observada na saída | Captura seletiva ppp0 |
| Retorno interno 1432 fragmentado, 1420 íntegro no ensaio final | Captura wgc2 e ping correspondente |
| IPv6 WAN não conecta apesar de estrutura | Teste direto ppp0; causa desconhecida |
| 12 diretos BR agrupados em 5 ingressos, 3 US anunciados | JSON e print |
| RTT 43–46 ms vs 160–171 ms | 30 pings por endpoint |
| Genshin −21 ms, Netflix e demais melhoraram | Relato do operador; sem controle de confusão |
| Nexus talvez não necessário como controlador adaptativo | Hipótese para discussão, não decisão |
| Novo MWG6 usando Nexus e predecessores como base | Reflexão preliminar do operador, não mandato |

## 5. O que NÃO foi concluído

Não foi provada saturação histórica do provedor nem eliminação dela; não se conhece a política efetivamente aplicada pelo Proton à antiga combinação contraditória. Não foi concluído teste de NAT-PMP controlado, port forwarding real, throughput, IPv6 seletivo ou ausência de vazamento, estabilidade longa, NAT Type do console, compatibilidade de todos os apps nem independência física dos nós. A melhoria em vários dispositivos não demonstra que a automação adaptativa é inútil em outros cenários. O Nexus não está aprovado para produção e este estudo não altera nenhuma de suas validações.

## 6. Como utilizar esta documentação

Ler [evidências](EXPERIMENTAL_EVIDENCE.md), [topologia](PROTON_TOPOLOGY.md), [configuração](OPTIMIZED_CONFIGURATION.md) e [questões arquiteturais](NEXUS_MWG6_REASSESSMENT.md). Na próxima discussão explícita do operador, cruzar com o estado técnico verificado do Nexus e com os repositórios AVP Legacy, AVP-vNext e MWG6; não tratar este relato como handoff nem executar seus ensaios novamente de forma autônoma.

Lição de engenharia proposta para discussão: antes de introduzir um controlador que compense degradação, medir se uma configuração inadequada está criando a degradação. Preservar todo o trabalho acumulado; complexidade e valor de um projeto não se confundem com a necessidade de colocá-lo em produção.
