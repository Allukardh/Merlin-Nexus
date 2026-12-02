# Topologia Proton — snapshot 01/12/2026

Dados do JSON original logicals (corpo da resposta obtido no Firefox DevTools/Network, sem HAR, cookies ou credenciais), cinco exports iniciais e print do seletor. Reabertos na elaboração. Snapshot, não catálogo atualizado nem compromisso do provedor.

## 1. Universo e escopo

2381 objetos LogicalServers; 149 valores distintos de ExitCountry. ExitCountry BR: 15 registros, dos quais 12 com EntryCountry BR e nomes BR#; outros três Secure Core IS-BR#1, SE-BR#1 e CH-BR#2, Features=1, não fazem parte dos cinco ingressos diretos aqui comparados. Corrige a formulação resumida anterior "12 brasileiros": são 12 diretos, não todos os registros de saída BR. Os 12 diretos têm City São Paulo, Entry/Exit BR, Status ativo no snapshot; HostCountry null para grupos nacionais sem Smart, US nos três grupos Smart Routing. O null não é comprovação independente de endereço físico; print/RTT corroboram interpretação. Referência: [Smart Routing](https://protonvpn.com/support/how-smart-routing-works).

## 2. Agrupamento real dos diretos

| Lógico | Nó | HostCountry | Features | Label/Bouncing | Load JSON | Load print | Ícones |
|---|---|---|---:|---|---:|---:|---|
| BR#12 | br-03b | US |28|3|25%|34%|Plus P2P Smart IPv6 |
| BR#16 | br-03b | US |28|7|24%|34%|Plus P2P Smart IPv6 |
| BR#43 | br-04 | null |24|9|24%|21%|Plus IPv6 |
| BR#47 | br-05 | US |28|1|17%|30%|Plus P2P Smart IPv6 |
| BR#130 | br-08 | null |28|0|58%|45%|Plus P2P IPv6 |
| BR#134 | br-08 | null |28|4|50%|37%|Plus P2P IPv6 |
| BR#138 | br-08 | null |28|8|49%|38%|Plus P2P IPv6 |
| BR#161 | br-09 | US |12|1|18%|23%|Plus P2P Smart |
| BR#165 | br-09 | US |12|5|25%|26%|Plus P2P Smart |
| BR#169 | br-09 | US |12|9|18%|23%|Plus P2P Smart |
| BR#182 | br-09 | US |12|22|19%|31%|Plus P2P Smart |
| BR#186 | br-09 | US |12|26|25%|32%|Plus P2P Smart |

Features values recorded literally, not a permanent bitmask schema. Icons P = Plus, double arrows = P2P, globe = Smart Routing, IPv6 = IPv6. BR#43 name of export "IPv6 Only" means user selection of icon; file is dual stack inside, outer IPv4 selected. #12/#16/#47 support v6; #161 etc have no EntryIPv6 in snapshot. IPv6 support of a server and active outer IPv6 transport, inner IPv6 addresses, and working client IPv6 forwarding are different capabilities. Bouncing values from config match Label for original five; plausible selection mechanism, no reverse-engineering guarantee of server internals.

| Domain suffix .protonvpn.net | EntryIP | EntryIPv6 | Direct logicals |
|---|---|---|---|
| node-br-08 |95.177.96.177|2a02:6ea0:d012:8577::10|130/134/138|
| node-br-04 |149.102.251.97|2a02:6ea0:d012:2078::10|43|
| node-br-03b |188.241.177.226|2a0d:5600:35:3::10|12/16|
| node-br-05 |146.70.98.162|2a0d:5600:35:9::10|47|
| node-br-09 |146.70.98.195|absent|161/165/169/182/186|

Every EntryIP equals ExitIP in these JSON direct records, but this metadata is NOT proof of observed public egress. Screenshot original BR#130 showed a public egress different from EntryIP (private observation omitted). Do not use these fields as an egress test or assume a user-observed exit IP from them. Do not infer provider hardware topology or physical independence from IP/key equality.

## 3. Cinco exports originais

| Arquivo (nome abreviado) | Bouncing | IPv4 endpoint ativo | Endpoint IPv6 comentado | Peer key equality group |
|---|---:|---|---|---|
| BR-130_Full-BR-130.conf |0|95.177.96.177:51820|br-08 IPv6 acima|A|
| BR-134_Full-BR-134.conf |4|95.177.96.177:51820|br-08 IPv6 acima|A|
| BR-138_Full-BR-138.conf |8|95.177.96.177:51820|br-08 IPv6 acima|A|
| BR-43_Full_IPV6_Only-BR-43.conf |9|149.102.251.97:51820|br-04 IPv6 acima|B|
| BR-_Full_EUA-BR-47.conf |1|146.70.98.162:51820|br-05 IPv6 acima|C|

Peer public key values omitted; equality verified. Private keys never copied. Same peer/entry IP means common ingress exposure; logical selection might give separate logical egress/load/NAT behavior. Distinct entry IPs can still share ASN, datacenter, upstream, failure domain. No proof of physical node count from JSON.

## 4. RTT empírico — 30 pings por ingresso

Recalculado de saida(10).md a partir dos RTT inteiros de respostas válidas, sem imputar valores aos timeouts. Desvio padrão populacional (não amostral); média absoluta de diferença entre respostas consecutivas bem-sucedidas, não jitter one-way e pode atravessar gap de perda. PowerShell por padrão usa payload 32; timeout1500ms. Teste instruído fora da VPN, não verificado independentemente. Windows mostra média truncada inteira; aqui média aritmética decimal.

| Endpoint | Recebidos/30 | Perda | min–max ms | Média ms | DP ms | Média abs Δ RTT ms |
|---|---:|---:|---|---:|---:|---:|
| 95.177.96.177 |30|0%|44–46|45.63|.55|.48|
| 149.102.251.97 |29|3.33%|42–44|43.00|.59|.57|
| 188.241.177.226 |30|0%|158–162|160.07|1.03|1.10|
| 146.70.98.162 |30|0%|159–163|161.67|.75|.72|
| 146.70.98.195 |30|0%|169–173|171.17|.78|.90|

Nacionais: 43–46ms; Smart US: 160–171ms. Uma perda isolada de 30 no BR#43 não autoriza descartá-lo ou alegar perda constante. Ausência de perda em 30 não significa rede perfeita. RTT até ingresso não é caminho pelo VPN até Netflix/Genshin. Score/load também não mede o destino real.

## 5. Implicações candidatas, não projeto aprovado

A seleção de cinco slots não equivalentes deve respeitar finalidade, política NAT, proteção DNS, requisitos de localização, família e ingressos compartilhados. BR#43 sem ícone P2P não significa que todo tráfego de jogo P2P seja bloqueado; verificar se o jogo funciona, sem inferência de compatibilidade. Para torrent com encaminhamento, apenas alternativas suportadas e lease válido são equivalentes. Um perfil Gaming não é contingência funcional de P2P com port forwarding. Um Smart BR nos EUA não é acesso comprovado a catálogo EUA. Perfil internacional inicialmente sugerido pelo assistente foi descartado por baixa utilidade declarada pelo operador; não houve teste dos países sul-americanos alternativos.

Se um dia houver avaliação adaptativa, não ranquear apenas número lógico e carga, evitar medições duplicadas de mesmo ingresso quando apropriado, porém nunca compartilhar prova de saúde de serviço/egress entre perfis diferentes sem evidência. Ver [reavaliação](NEXUS_MWG6_REASSESSMENT.md).
