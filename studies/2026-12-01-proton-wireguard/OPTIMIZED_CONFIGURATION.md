# Configuração operacional adotada — não é instalador ou autorização

Estado relatado em 01/12/2026. Nenhuma configuração foi aplicada pelo assistente durante a elaboração. Não incluir chaves ou arquivos de importação; não reconfigurar roteador a partir desta nota.

## 1. Antes

Cinco .conf originais, todos com:
- NetShield = 2 (malware, anúncios, trackers)
- Moderate NAT = on
- NAT-PMP (Port Forwarding) = on
- VPN Accelerator = on
- Address = 10.2.0.2/32, 2a07:b944::2:2/128
- DNS = 10.2.0.1, 2a07:b944::2:1
- AllowedIPs = 0.0.0.0/0, ::/0
- PersistentKeepalive = 25
- Endpoint ativo IPv4:51820; alternativa IPv6 comentada
- MTU inicial mostrado 1420 (Merlin; não linha MTU do export); WAN PPPoE MTU/MRU1492; LAN1500.

Esses valores de endereço/DNS são internos genéricos do serviço nos exports, não credenciais. Todos os arquivos possuem credenciais privadas, não publicados. Comentários de flags não são instruções interpretadas pelo wg; o que importa é provisionamento do perfil pelo Proton. Print de BR#130 original mostra NAT local habilitado, inbound firewall Block, killswitch sim. Não extrapolar para todos os WGCs ou para estado final; não houve auditoria final desses switches. Killswitch IPv4 nativo não prova proteção IPv6.

## 2. Após especialização

| Slot / descrição final literal | Lógico | Finalidade | NetShield | Moderate NAT | NAT-PMP | Accelerator | MTU |
|---|---|---|---:|---|---|---|---:|
| WGC1 P2P-BR-138 | BR#138 | torrent/P2P |2|off|on|on|1420|
| WGC2 GAMING-BR-134 | BR#134 | PS5 Pro |2|on|off|on|1420|
| WGC3 GENERAL_PRIVACY-BR-43 | BR#43 | navegação/privacidade |2|off|off|on|1420|
| WGC4 GAMING_BACKUP-BR-43 | BR#43 | contingência Gaming |2|on|off|on|1420|
| WGC5 STREAMING-BR-130 | BR#130 | OLED C2 |1|off|off|on|1420|

Todos: keepalive25 e outer IPv4, perfis próprios; endereço interno/DNS/AllowedIPs conforme serviço. Os números de flags são decisão relatada como adotada, não inspeção de cinco novos .conf (apenas antigos disponíveis). Print final mostra nomes e regras, não revalida todos os switches/MTU. Usar arquivos próprios por perfil, não reutilizar uma identidade/chave local indiscriminadamente em vários túneis ativos. Não transferir chave pública/privada de um peer a outro.

Mapa de VPN Director na captura: WGC1 habilitado mas regra do equipamento P2P desativada; WGC2 habilitado com regra PS5 ativa; WGC3 habilitado com regra laptop ativa; WGC4 habilitado e reserva sem regra de dispositivo mostrada; WGC5 habilitado com regra OLED ativa. Remote IP vazio nas quatro regras. IPs locais e identificadores pessoais omitidos. Verde significa habilitado naquela UI, não prova de transferência efetiva ou todos os handshakes.

Ingressos:
- WGC1/2/5 → node-br-08, 95.177.96.177 (média 45.63ms).
- WGC3/4 → node-br-04, 149.102.251.97 (43.00ms).
- Cinco perfis úteis, dois ingressos nacionais distintos; correlação de falha/carga possível. Não há três rotas independentes em WGC1/2/5. BR#138 não provado superior em throughput a #130/134; escolha inicial baseada na capacidade P2P e distribuição de carga observada, não vantagem garantida.

## 3. Racional das opções

P2P: NAT-PMP somente se necessidade de conexão entrante, P2P suportado. A flag Proton por si só não entrega porta a dispositivo atrás de roteador. A documentação manual requer solicitação NAT-PMP no túnel apropriado, lease com renovação (exemplo Proton 60s, renovar antes de expirar), verificar IP/porta pública atribuída e configurar app. Se o cliente está atrás do roteador, encaminhamento local/ DNAT e filtro explícito ao destino certo exigem projeto e validação, TCP/UDP conforme necessidade. Respeitar kill-switch e evitar exposição de outros hosts. Não houve implementação, lease ou teste de conexão entrante neste estudo; a regra P2P está desativada no print. Torrent funciona em muitos casos sem porta aberta, embora conectividade entrante possa melhorar. Moderate NAT e NAT-PMP incompatíveis segundo Proton.

Gaming: Moderate NAT para facilitar conectividade peer-to-peer/NAT traversal quando útil; não é promessa de NAT Type 2 do PS5, menor RTT ou matchmaking melhor. Accelerator on; NetShield2 mantido se compatível. Backup BR#43 utiliza ingresso distinto, não anuncia P2P para torrent; compatibilidade específica de jogos não comprovada. Troca de egress pode quebrar sessões, não assumir failover transparente.

General: sem NAT especial; menor superfície de exposição desnecessária, DNS nível 2 como preferência do operador. Isso não impede todos rastreadores e depende de DNS efetivo do cliente.

Streaming: inicialmente WGC3 compartilhado, posteriormente WGC5 dedicado por decisão expressa do operador, substituindo proposta de perfil internacional sem uso. NetShield1 (malware-only) para diminuir possibilidade de bloquear domínios de ads/trackers necessários a apps/CDN, mantendo proteção DNS básica. Não é antivírus, não inspeciona código ou arquivos do Homebrew Channel nem impede comunicação direta por IP ou via DNS alternativo. O Homebrew Channel [webosbrew/webos-homebrew-channel](https://github.com/webosbrew/webos-homebrew-channel) é gerenciador de aplicativos; ferramentas de exploit/hosts terceiros podem ser sinalizados. Não há prova de bloqueio do projeto pelo Proton. Teste Homebrew/repos/apps foi sugerido, não confirmado pelo operador. Não desabilitar preventivamente toda proteção ou alterar jailbreak a partir deste estudo.

## 4. Contingências propostas, não automatizadas

| Classe | Primário | Alternativa conceitual | Restrições |
|---|---|---|---|
| Gaming | WGC2 | WGC4 | mesma intenção NAT, ingresso diferente; validar sessão, jogo, IPv6 |
| Streaming | WGC5 | WGC3 | nível 2 em vez de 1; validar app/CDN |
| General | WGC3 | WGC5 | DNS menos restritivo; não relaxar política sem consentimento |
| P2P com porta aberta | WGC1 | nenhuma na distribuição atual | exige perfil compatível, lease/porta válidos; não migrar para Gaming |
| WAN | política nativa, se escolhida explicitamente | não inferir | WAN IPv6 falha observada; evitar escape silencioso |

Contingências são possibilidades, não autorização de fallback nem alteração automática. Em especial, downgrade NetShield ou saída sem VPN exige política expressa, não seleção por ping. No cenário atual, operador deseja avaliar arquitetura simples sem Nexus ativo.

## 5. Resultados

- Relato inicial após WGC2 Moderate on / NAT-PMP off: navegação semelhante à WAN.
- Após especialização, operador: todos os aparelhos melhoraram; capas PSN e navegação melhor percebidas.
- Genshin Impact: antes 188ms, depois 167ms, −21ms (21/188 × 100=11,17%). Observação em jogo, não medição de endpoint ou teste isolado.
- OLED C2/Netflix: operador observou carregamento de filmes muito rápido. Não há tempos de startup/bitrate, nem ensaio de rebuffer.
- Não medidos: longo prazo, throughput em 4K, Homebrew, port forwarding, NAT Type real, IPv6 seletivo, egress/DNS leak, proteção no caso de queda. Não atribuir toda melhoria ao MTU (1420 já era inicial em parte), ao NAT-PMP isolado ou à mudança do servidor.
- Sem novo código Nexus, novo hardware ou mudança de operadora para esta melhoria.

## 6. Referências oficiais verificadas na elaboração

[Moderate NAT](https://protonvpn.com/support/moderate-nat), [port forwarding manual](https://protonvpn.com/support/port-forwarding-manual-setup), [port forwarding](https://protonvpn.com/support/port-forwarding), [WireGuard configs](https://protonvpn.com/support/wireguard-configurations), [NetShield](https://protonvpn.com/support/netshield), [streaming troubleshooting](https://protonvpn.com/support/streaming-troubleshooting-guide), [VPN Accelerator](https://protonvpn.com/support/how-to-use-vpn-accelerator), [Smart Routing](https://protonvpn.com/support/how-smart-routing-works). Proton informa incompatibilidade Moderate NAT/port forwarding e recomenda investigar bloqueadores em problemas de streaming. Não informa que esta configuração causou o problema deste usuário. Links sujeitos a atualização.
