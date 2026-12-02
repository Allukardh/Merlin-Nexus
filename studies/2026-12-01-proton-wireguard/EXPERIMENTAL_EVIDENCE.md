# Evidências experimentais — registro sanitizado e reprodutibilidade

Parte do estudo independente de 01/12/2026. Comandos abaixo documentam o que foi feito, NÃO instruem execução automática. Nenhuma nova medição física foi efetuada para produzir esta documentação. Todos os números são da sessão histórica ou cálculo sobre seus arquivos. Segredos, credenciais PPPoE, IP WAN/egress do assinante, endereços LAN/MAC, nomes de usuário, chaves WireGuard e logs integrais excluídos. Endpoints públicos Proton e destinos públicos de teste são infraestrutura do provedor. Valores internos Proton comuns aos exports são descritos no documento de configuração, não identificam o assinante.

## E01 — inventário de fontes reabertas

| Fonte privada original | Conteúdo relevante |
|---|---|
| saida.md | DF até 1.1.1.1 e curl IPv4/IPv6 Cloudflare |
| saida(1).md | duas séries curl -4/-6 icanhazip |
| saida(2).md | 9 curls IPv4 sem seguir redirects |
| saida(3).md | 18 curls IPv4 com -L, dois grupos e egress registrado |
| saida(4).md | DF WAN até Cloudflare/Google |
| saida(5).md | DF WAN até 3 endpoints Proton |
| saida(6).md | DF interno WGC2 1433–1420, 10 por tamanho/destino |
| saida(7).md | 20 por tamanho 1432/1420/60 |
| saida(8).md | 20 pings 1432 por dois destinos; 30 rodadas intercaladas de 5 tamanhos |
| saida(9).md | ensaio final 10 por tamanho, 8.8.8.8 |
| saida(10).md | 30 pings por 5 endpoints |
| RT-AX88U_Pro-5EE0(2).local | endereçamento, rotas, ip6tables filter/NAT |
| RT-AX88U_Pro-5EE0(3).local | forwarding, route get, três ping6 |
| RT-AX88U_Pro-5EE0(4).local | curl IPv6 ppp0, stats e endereço |
| RT-AX88U_Pro-5EE0(5).local | MTUs, busca MSS em mangle |
| RT-AX88U_Pro-5EE0(6).local | WGC2 1432, endpoint, MSS filter/mangle |
| RT-AX88U_Pro-5EE0(7).local | captura PPPoE ampla, final 3918/3918/0 |
| RT-AX88U_Pro-5EE0(8).local | captura PPPoE seletiva >=1490 ou fragmentos; 40/40/0 |
| RT-AX88U_Pro-5EE0(9).local | captura PPPoE ampla contemporânea à captura interna; 1473/1473/0 |
| RT-AX88U_Pro-5EE0.local_2.cfg | captura wgc2 ICMP/frags; 68/68/0; banner firmware |
| 5 exports Asus_RT-AX88U_Pro_BR-*_Full*.conf | comentários de flags, endpoint, Bouncing, Address/DNS/AllowedIPs e keepalive |
| logicals | resposta JSON completa, 2381 logicals |
| imagem {ABAF5CBA…}.webp | WGC1 BR#130 conectado, NAT sim, inbound Block, killswitch sim (estado original de um cliente) |
| imagem {F68AEF4D…}.webp | MTU 1420 e configuração dual-stack inicial |
| imagem {99698617…}.webp | PPPoE MTU/MRU 1492, credenciais omitidas |
| imagem {3BF29E5F…}.webp | gerador Proton, roteador, Full com flags simultâneas |
| imagem {C1F9D838…}.webp | seletor Proton 12 BR, ícones Plus/P2P/Smart/IPv6 e cargas |
| imagem {7D009CA4…}.webp | VPN Director final; cinco nomes e quatro regras (uma desativada) |

32 fontes (11 PowerShell, 9 terminais, 5 configs, 1 JSON, 6 imagens). Arquivos brutos não publicados. Capturas amplas são exportações textuais, não pcap integral; número de linhas disponível e contador do tcpdump não são equivalentes. A captura (7)/(9) tem 2037 linhas cada, menos que todos os pacotes declarados; não inferir cobertura de todos os pacotes. A captura seletiva (8) e interna .cfg têm linhas e contagens compatíveis. Não há export literal completo do diálogo inicial disponível nesta elaboração; reconstrução dos relatos distinguida de evidência direta.

## E02 — primeiras medidas e IPv6

PowerShell (uma linha, como preferência do operador):
```powershell
foreach ($s in 1392,1384,1372,1352,1332,1252) { Write-Host "`n=== Payload $s / MTU $($s+28) ==="; ping.exe -4 -f -l $s -n 3 1.1.1.1 }
```
Tamanho total IPv4 = payload ICMP + 8 ICMP + 20 IP, sem opções.

| IP total | Recebidos/enviados | min–max ms |
|---:|---:|---:|
| 1420 | 3/3 | 45–45 |
| 1412 | 3/3 | 44–45 |
| 1400 | 2/3 | 42–45 |
| 1380 | 3/3 | 44–45 |
| 1360 | 3/3 | 44–45 |
| 1280 | 3/3 | 44–45 |

```powershell
foreach ($ip in '-4','-6') { Write-Host "`n=== $ip ==="; curl.exe $ip -sS -o NUL --max-time 20 -w 'DNS: %{time_namelookup}s | TCP: %{time_connect}s | TLS: %{time_appconnect}s | TTFB: %{time_starttransfer}s | TOTAL: %{time_total}s\n' https://www.cloudflare.com/ }
```
IPv4 DNS .059179, TCP .104383, TLS .763675, TTFB 1.036510, TOTAL 2.478115 s. IPv6 DNS .059580, TCP/TLS 0, TTFB 20.013044, TOTAL 20.013049, curl 28; TTFB mostrado em falha não é recebimento de byte.

```powershell
foreach ($ip in '-4','-6') { Write-Host "`n=== $ip ==="; curl.exe $ip -sS --connect-timeout 8 --max-time 15 https://icanhazip.com/ }
```
Duas séries: IPv4 respondeu em ambas; IPv6 curl 28 após 8014 e 8013 ms. Omitidos os egress IPv4.

Terminal: consulta ip -6 addr show; ip -6 rule show; ip -6 route show table all; ip6tables -S; ip6tables -t nat -S. Resultado: ppp0 MTU1492, br0 1500, wgc1–5 1420 inicialmente; endereço WAN global dinâmico /64, prefixo LAN, default via link-local RA ppp0; tabelas WGC com rotas IPv6 públicas e NAT66 MASQUERADE em POSTROUTING por interface (mais ULA para ppp0). ip -6 rule: local e main; não provar policy routing seletivo com isso. FORWARD policy DROP, RELATED/ESTABLISHED ACCEPT, br0→ppp0 ACCEPT, WGCF por WGC com MSS clamp/ACCEPT de saída, DROP de entrada não solicitada, WGCI DROP. Registros mostram forma, não todo fluxo nem ausência de leak.

```sh
cat /proc/sys/net/ipv6/conf/all/forwarding
ip -6 route get 2606:4700:4700::1111
ping6 -I ppp0 -c 4 2606:4700:4700::1111
ping6 -I ppp0 -c 4 2001:4860:4860::8888
# terceiro ping6 usou endereço global LAN como fonte (omitido)
curl -6 --interface ppp0 -v --connect-timeout 8 --max-time 15 https://ipv6.icanhazip.com/
ip -s link show dev ppp0
ip -6 addr show dev ppp0
```
forwarding=1; route get mostrou default via ppp0, proto ra, src global. Ping6 WAN Cloudflare, WAN Google, fonte LAN: cada 0/4. Curl resolveu dois AAAA, socket bound ppp0, duas tentativas TCP expiraram, erro 28 após 3357 ms; stats PPPoE sem erros/drops reportados naquele instante. Falha fim a fim real; diagnóstico exato não fechado. Não relacionar automaticamente com a causa de performance IPv4.

## E03 — Curl por serviço (todos os dados numéricos)

Séries A (saida(2)) sem -L; B e C (saida(3)) com -L. Cada linha DNS/TCP/TLS/TTFB/TOTAL em segundos, HTTP. Valores cumulativos do curl: diferença TCP−DNS é aproximação do connect; TLS−TCP é aproximação de handshake em conexão simples; redirects e reutilização complicam interpretação. Em erros não interpretar zero/timeout como fase concluída.

| Série | Destino | n | DNS | TCP | TLS | TTFB | Total | HTTP |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| A | Cloudflare | 1 | .063629 | .108210 | .164651 | .392612 | 2.305723 | 200 |
| A | Cloudflare | 2 | .011884 | .056608 | .112686 | .335763 | 1.416226 | 200 |
| A | Cloudflare | 3 | .010449 | .056460 | .115948 | .352321 | 1.487446 | 200 |
| A | Google | 1 | .056903 | .101924 | .291138 | .685101 | .873574 | 200 |
| A | Google | 2 | .016290 | .061075 | .171391 | .561257 | .890106 | 200 |
| A | Google | 3 | .010124 | .072632 | .502461 | .858607 | 1.328098 | 200 |
| A | PS Store | 1 | .118428 | .161984 | .787411 | 1.049804 | 1.049992 | 302 |
| A | PS Store | 2 | .017634 | .078888 | .249035 | .559469 | .559615 | 302 |
| A | PS Store | 3 | .015234 | 1.062106 | 1.196623 | 1.593907 | 1.594124 | 302 |
| B | Cloudflare | 1 | .022147 | .064752 | .130260 | .363918 | 2.224671 | 200 |
| B | Cloudflare | 2 | .009173 | .054077 | .110069 | .383852 | 2.543056 | 200 |
| B | Cloudflare | 3 | .024982 | .273047 | .331760 | .611339 | 2.151869 | 200 |
| B | Google | 1 | .062156 | .105645 | .273866 | .628097 | .773376 | 200 |
| B | Google | 2 | .019027 | .063547 | .168498 | .559522 | .744122 | 200 |
| B | Google | 3 | .007325 | .050923 | .217894 | .641593 | .856384 | 200 |
| B | PS Store | 1 | .118073 | .161130 | .367015 | 1.271544 | 1.396127 | 200 |
| B | PS Store | 2 | .010412 | .054695 | .303537 | 1.207432 | 1.382897 | 200 |
| B | PS Store | 3 | .007816 | .070186 | .187233 | 1.022673 | 1.147879 | 200 |
| C | Cloudflare | 1 | .022869 | .065274 | .120460 | .351356 | 1.929104 | 200 |
| C | Cloudflare | 2 | .008661 | .255334 | .310857 | .560592 | 1.488507 | 200 |
| C | Cloudflare | 3 | .012748 | .076677 | .192630 | .384560 | 1.428667 | 200 |
| C | Google | 1 | .007154 | .051178 | .158762 | .542714 | .782715 | 200 |
| C | Google | 2 | .011891 | .074172 | .183203 | .547128 | .743910 | 200 |
| C | Google | 3 | .010959 | .056534 | .161032 | .519408 | .686398 | 200 |
| C | PS Store | 1 | .081100 | .173722 | .275444 | 1.175797 | 1.420970 | 200 |
| C | PS Store | 2 | .009638 | .094223 | .191103 | 1.003986 | 1.609782 | 200 |
| C | PS Store | 3 | .014979 | .106034 | .210597 | 1.308508 | 1.486907 | 200 |

Comando representativo exato da série A:
```powershell
foreach ($url in 'https://www.cloudflare.com/','https://www.google.com/','https://store.playstation.com/') { foreach ($i in 1..3) { Write-Host "`n=== $url | Teste $i ==="; curl.exe -4 -sS -o NUL --connect-timeout 8 --max-time 20 -w 'DNS: %{time_namelookup}s | TCP: %{time_connect}s | TLS: %{time_appconnect}s | TTFB: %{time_starttransfer}s | TOTAL: %{time_total}s | HTTP: %{http_code}\n' $url } }
```
B/C prefixo curl -4 -sS --max-time 10 https://icanhazip.com/; trocar para -4 -L e max-time 30 na série. IPs egress distintos devem permanecer privados, não há rótulos WAN/WGC nos grupos do arquivo. Comparação descritiva, não pareamento de causa.

## E04 — PMTU externa PPPoE (saida(4), saida(5))

```powershell
foreach ($dst in '1.1.1.1','8.8.8.8') { foreach ($s in 1472,1465,1464,1463,1452,1444,1424) { Write-Host "`n=== $dst | MTU $($s+28) ==="; ping.exe -4 -f -l $s -n 4 -w 1500 $dst } }
```

| IP total | Cloudflare | Google |
|---:|---|---|
| 1500 | 1/4 contabilizado; erros DF | 1/4 contabilizado; erros DF |
| 1493 | 0/4, erros DF | 0/4, erros DF |
| 1492 | 4/4 43–44ms | 4/4 40–43ms |
| 1491 | 4/4 44ms | 4/4 40–43ms |
| 1480 | 3/4 43–45ms | 3/4 41–43ms |
| 1472 | 4/4 40–43ms | 4/4 40–43ms |
| 1452 | 3/4 43–44ms | 4/4 40–43ms |

Windows contabiliza certas respostas de erro ICMP como recebidas; não há prova de echo reply de 1500. PPPoE limita MTU efetivo observado a 1492. Não medir throughput a partir desses pings.

```powershell
foreach ($dst in '95.177.96.177','149.102.251.97','146.70.98.162') { foreach ($s in 1464,1452,1444,1432,1392,1200) { Write-Host "`n=== Endpoint $dst | MTU $($s+28) ==="; ping.exe -4 -f -l $s -n 4 -w 1500 $dst } }
```
Cada célula recebido/4; média recalculada em ms (respostas, não zeros por timeout).

| IP total | node-br-08 | node-br-04 | node-br-05 |
|---:|---|---|---|
| 1492 | 4/4;45.50 | 4/4;41.75 | 4/4;162.25 |
| 1480 | 4/4;45.50 | 3/4;43.33 | 4/4;162.25 |
| 1472 | 3/4;45.33 | 4/4;43.50 | 4/4;162.00 |
| 1460 | 4/4;45.25 | 4/4;43.25 | 4/4;161.75 |
| 1420 | 3/4;45.67 | 4/4;43.50 | 4/4;161.50 |
| 1228 | 3/4;45.33 | 3/4;43.67 | 4/4;161.75 |

## E05 — overhead, MSS e testes internos

IP total externo nominal = IP interno + 32 WG + 8 UDP + 20 (IPv4) ou 40 (IPv6), mais padding quando aplicado. WireGuard data header 16 (tipo/receiver/counter) + tag 16. PPPoE 1492 já exclui overhead da camada PPPoE; não subtrair 8 duas vezes. 1432/1412 tetos nominais, não promessas. MSS nominal sem opções para 1420: IPv4 1380 e IPv6 1360; para 1432: IPv4 1392, IPv6 1372. MSS clamp conforme PMTU e regras efetivas; não é substituto de PMTU para UDP. A implementação pode limitar padding ao MTU; captura real tem precedência sobre arredondamento teórico a 16. Referências técnicas: [WireGuard protocol](https://www.wireguard.com/protocol/), [overhead](https://lists.zx2c4.com/pipermail/wireguard/2017-December/002201.html), [RFC2516 PPPoE](https://www.rfc-editor.org/rfc/rfc2516), [RFC4638](https://www.rfc-editor.org/rfc/rfc4638), [RFC1191 PMTUD IPv4](https://www.rfc-editor.org/rfc/rfc1191), [RFC8201 IPv6](https://www.rfc-editor.org/rfc/rfc8201). RFCs são referências de fundamento; não se afirma ter inspecionado implementações remotas.

```sh
for i in ppp0 br0 wgc1 wgc2 wgc3 wgc4 wgc5; do printf '%s: ' "$i"; cat /sys/class/net/$i/mtu 2>/dev/null; done
iptables -t mangle -S | grep TCPMSS
ip6tables -t mangle -S | grep TCPMSS
# depois, com WGC2 já alterado pelo operador:
cat /sys/class/net/wgc2/mtu
wg show wgc2 endpoints
for t in filter mangle; do iptables -t "$t" -S | grep TCPMSS; ip6tables -t "$t" -S | grep TCPMSS; done
```
Primeiro: ppp0 1492, br0 1500, wgc1 1280, wgc2–5 1420. mangle vazio. Segundo: wgc2 1432, endpoint 95.177.96.177:51820; em filter IPv4 e IPv6: FORWARD SYN/RST SYN TCPMSS clamp, WGCF -o wgc1–5 TCPMSS clamp; mangle vazio. Não reimplementar regra existente; contadores/packet delivery não provados por listagem.

saida(6):
```powershell
foreach ($dst in '1.1.1.1','8.8.8.8') { foreach ($s in 1405,1404,1403,1396,1392) { Write-Host "`n=== $dst | MTU $($s+28) ==="; ping.exe -4 -f -l $s -n 10 -w 1500 $dst } }
```

| IP total | Cloudflare | Google |
|---:|---|---|
|1433| 1/10 contabilizado, DF; sem RTT de echo | 1/10 contabilizado, DF; sem RTT de echo |
|1432|9/10;46.22ms|9/10;45.56ms|
|1431|8/10;45.88ms|8/10;45.62ms|
|1424|8/10;45.50ms|8/10;45.62ms|
|1420|9/10;45.78ms|9/10;45.89ms|

saida(7): payload 1404,1392,32; 20 cada até 1.1.1.1. 1432 17/20 (45.94ms), 1420 17/20 (45.59), 60 20/20 (45.45).
saida(8): 1432 17/20 (46.18ms) Cloudflare e 20/20 (45.70) Google. Depois 30 rodadas intercaladas com payloads 32,700,1200,1392,1404; 150 testes unitários até 1.1.1.1, não confundir com os 150 pings dos endpoints. Agregação recalculada:

| IP total | Recebidos | Perdas |
|---:|---:|---:|
| 60 | 28/30 | 2 |
| 728 | 28/30 | 2 |
| 1228 | 27/30 | 3 |
| 1420 | 24/30 | 6 |
| 1432 | 27/30 | 3 |

Faltas variam no tempo e tamanho; 1420 perdeu mais que 1432 nesta série. Não esconder resultados inconvenientes. Amostra pequena, ordem de tamanhos fixa, possíveis rate-limit, interferência de tráfego, congestionamento, ICMP de baixa prioridade. Não estimar perda real de aplicações a partir disso.

## E06 — capturas externa/interna, evidência decisiva

Captura (8) no ASUS:
```sh
tcpdump -ni ppp0 -s 96 -vv 'ip and host 95.177.96.177 and (ip[2:2] >= 1490 or (ip[6:2] & 0x3fff != 0))'
```
40 packets captured / 40 received by filter / 0 dropped by kernel. Todos os 40 registros IP length1492, offset0, flags none, UDP length1464, saída para endpoint:51820. Exemplo normalizado sem IP/porta de assinante:
```text
IP (offset 0, flags [none], proto UDP (17), length 1492)
  WAN > 95.177.96.177.51820: UDP, length 1464
```
Zero fragmentos exteriores correspondentes ao filtro na captura, não prova ausência universal. UDP length do tcpdump é payload UDP (WG 32+1432=1464). Outer DF não aparece setado (flags none). Snaplen96, não análise de payload criptografado. Capturas amplas (7)/(9) continham UDP de diversos comprimentos, por exemplo IP1484/UDP1456; contadores finais 3918/3918/0 e 1473/1473/0. Exportações não contêm a totalidade de todas as linhas. Zero dropped by kernel é contador de captura, não zero perda da rede.

Captura .cfg em wgc2:
```sh
tcpdump -ni wgc2 -s 96 -vv 'ip and host 8.8.8.8 and (icmp or (ip[6:2] & 0x3fff != 0))'
```
68 captured / 68 received by filter / 0 dropped by kernel. Comando Windows pareado (saida(9)):
```powershell
foreach ($s in 1404,1392,32) { Write-Host "`n=== IP Length $($s+28) ==="; ping.exe -4 -f -l $s -n 10 -w 1500 8.8.8.8 }
```

| Grupo | Seq originais | Requests | Replies/fragmentos primeiros | Fragmentos finais | Echo recebido Windows |
|---|---|---:|---:|---:|---:|
| 1432 | 6587–6596 |10|8, length1420 MF offset0|10, length32 offset1400|8/10; 45–48ms |
| 1420 | 6597–6606 |10|10, length1420 não fragmentado|0|10/10;44–46ms |
| 60 | 6607–6616 |10|10, length60 não fragmentado|0|10/10;44–46ms |

Duas respostas com primeiro fragmento faltante: seq6587 e 6590 (último fragmento não contém ICMP sequence, associação por proximidade temporal e sequência de requests; não prova absoluta de pareamento pelo ID, que aparece zero em vários retornos). Os oito primeiros fragmentos presentes correspondem a 6588,6589,6591–6596. Todos dez pedidos 1432 DF aparecem no wgc2. Contagem total 30 pedidos + 8 primeiros + 10 finais + 20 respostas inteiras =68. Esta consistência dá forte evidência de fragmentação interna e de respostas incompletas, não identifica o ponto remoto de fragmentação ou perda. Sem inferir que 1420 sempre perde zero; outros ensaios mostraram perdas. Nenhuma captura do servidor remoto. Mesmo endpoint usado por outros WGCs: captura ppp0 ampla sem demux não é prova específica de sessão. Relação entre capturas é evidência de comportamento, não correlação completa de cada datagrama criptografado.

## E07 — latência dos ingressos

```powershell
foreach ($dst in '95.177.96.177','149.102.251.97','188.241.177.226','146.70.98.162','146.70.98.195') { Write-Host "`n=== ENDPOINT $dst ==="; ping.exe -4 -n 30 -w 1500 $dst }
```
Veja [topologia](PROTON_TOPOLOGY.md) para tabela recalculada com média, extremos, desvio-padrão populacional e média de diferença absoluta sucessiva. 150 enviados, 149 recebidos. Teste instruído fora da VPN, arquivo não confirma por si só a regra Director naquele segundo. Não traduzir diferença sucessiva de RTT diretamente para jitter RTP.

## E08 — evidência não numérica e pendências

Cinco configs antigas + print gerador: flags simultâneas. Testes de NetShield off / Accelerator only / nova combinação Gaming são relatos históricos, não logs com todas as variáveis controladas. Print final nomes e alocação de interfaces (sem dados pessoais) está transcrito no documento de configuração. Genshin 188→167 ms e Netflix rápida são observações do operador, não telemetria coletada pelo assistente. Não existe no conjunto anexado contraprova NAT-PMP no mesmo perfil, captura das capas, teste de taxa sustentada, logs de DNS de Homebrew, teste WAN IPv6 recuperada ou teste de NAT-PMP/entrada real.

Possível protocolo de contraprova, **somente para discussão futura e se autorizado**: registrar horário, mesma identidade de destino e servidor lógico/endpoint, estados NAT/NetShield/Accelerator, MTU 1420, egress de forma privada, DNS, rota efetiva; comparar perfis válidos com ordem alternada e múltiplas repetições, mantendo caches/estado de sessão e janela comparáveis. Não recomendar reprovisionar combinação incompatível em produção apenas para testar. Medir separadamente cold/warm HTTP, tempo de capa no PS5, RTT/jitter/perda de game server, tempo de início/rebuffer Netflix. Para port forwarding, validar lease e alcance de entrada de forma independente. Para IPv6, validar origem/egress e contenção por dispositivo/família. Sem autorização, nenhum desses testes é ação atual.
