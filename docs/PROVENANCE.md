# Frozen references (before succession notices)

- AVP-Legacy (behavior/profile oracle): 10fd662b2a2af6467e951f9cf177eba5a9320561
- AVP-vNext (Go IPv4 decision, scoring, state, tests): 0c00a4d5c5c8496425b1ce16c56e94f83e10515e
- Merlin-WireGuard-IPv6 (Go strict inventory, MAC policies, shadow chains, tests): 7361daee97d24065c0d75cd2ae8f8aafd6bbe1b3

Port selected files with import namespace changes; MWG6 merlin -> inventory, kernel -> ipv6; AVP /tmp path -> /tmp/nexus. Source adapters retain historical behavior and legacy ownership labels until adapted, not called for live mutation. Original tests do not establish integrated acceptance. Legacy shell scripts not ported. Document adaptations and test deltas.
