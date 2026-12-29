# Security Suite & AI Advisor (Network Scanner + Wireshark)

Ferramenta desktop/web local em **Go** (binário único com interface embutida) **100% independente de programas externos** — não exige Npcap, WinPcap, Wireshark/`dumpcap`, `libpcap`, Nmap nem compilador C (CGO).

- **Analisador de pacotes (estilo Wireshark):** captura em tempo real em goroutine assíncrona usando APIs nativas do sistema operacional, dissecação de protocolos em camadas, filtro de captura BPF-like em Go puro, filtro de exibição estilo Wireshark, dump Hex/ASCII e exportação `.pcap`.
- **Scanner de rede e portas (estilo Zenmap):** descoberta automática (ping sweep paralelo + tabela ARP), identificação de fabricante (OUI), DNS reverso, detecção heurística de SO, scan de portas TCP (`common`, `1-1024`, `1-65535` ou personalizado) e mapeamento de vulnerabilidades.
- **Recursos extras:** mapa interativo de topologia, dashboard SOC, tráfego ao vivo por dispositivo (alimentado pela captura), monitor DNS (`Sites`), histórico por sala em SQLite (`security-history.db`), ping individual/geral, nomes amigáveis, relatório executivo (PDF/impressão) e consultoria de remediação por IA.

---

## Motores de Captura (100% Nativos — Zero Programas Externos)

| SO | Prioridade | Motor Embutido | Recursos |
| --- | --- | --- | --- |
| Windows (10/11 x64) | 1º | **NDIS Packet Capture nativo via ETW (`ndiscap.sys` + `advapi32.dll`)** | L2 completo (Ethernet II, MACs, 802.1Q, ARP, IPv4/IPv6, TCP, UDP, DNS, HTTP, TLS, DHCP, ICMP), timestamps reais do kernel e filtro de captura nativo em Go |
| Windows | 2º (fallback automático) | **Socket Raw (`SIO_RCVALL`)** | Fallback automático nativo do Windows caso o ETW falhe (apenas IPv4, sem ARP/Ethernet/IPv6/Loopback) |
| Linux | Único | **`AF_PACKET` (`SOCK_RAW`) nativo** | L2 completo com `poll` + pipe de cancelamento instantâneo, estatísticas do kernel e filtro de captura nativo em Go |

---

## Privilégios Necessários

Nenhuma instalação adicional é necessária. Apenas privilégio do sistema operacional para capturar pacotes da interface de rede:

### Windows
- Execute `netscan.exe` **como Administrador** (clique direito → *Executar como administrador*, ou em um PowerShell elevado).

### Linux
- Execute com `sudo` **ou** conceda as capabilities ao binário:
  ```bash
  sudo setcap cap_net_raw,cap_net_admin=eip ./netscan
  ```

---

## Compilação, Testes e Execução

Requer apenas **Go 1.26+** (sem GCC / CGO / `libpcap-dev`).

```bash
# Rodar testes unitários (dissecação, ETW ABI, filtro nativo, buffer, .pcap e API)
go test -v ./...

# Verificar código
go vet ./...

# Compilar para Windows
go build -o netscan.exe .

# Compilar para Linux (amd64)
GOOS=linux GOARCH=amd64 go build -o netscan .
```

### Executar
```bash
# Windows (PowerShell como Administrador)
.\netscan.exe -addr 127.0.0.1:8080 -data .

# Linux
sudo ./netscan -addr 127.0.0.1:8080 -data .
```

Depois abra **http://127.0.0.1:8080** no navegador e clique em **🦈 Wireshark**.

> Para encerrar com segurança, pressione `Ctrl+C`: o servidor para a captura, desativa e encerra a sessão ETW/socket e faz flush do histórico DNS no SQLite.

---

## Filtros

### Filtro de captura nativo (aplicado em Go puro antes do buffer)
Aceita sintaxe clássica BPF **e** expressões estilo Wireshark em qualquer SO:
- `tcp port 443`
- `udp port 53`
- `host 192.168.15.1`
- `net 192.168.15.0/24`
- `portrange 80-443`
- `not port 22 && (tcp || udp)`
- `arp || dns`
- `len > 100`

### Filtro de exibição (aplicado em tempo real na interface)
Suporta parênteses `(...)`, `&&`/`and`, `||`/`or`, `!`/`not`, aspas e:
- **Protocolos:** `eth`, `vlan`, `arp`, `ip`, `ipv4`, `ipv6`, `tcp`, `udp`, `icmp`, `icmpv6`, `igmp`, `dns`, `mdns`, `llmnr`, `dhcp`, `http`, `tls`, `ssh`, `quic`, `ntp`, `ssdp`, `nbns`, `ftp`, `smtp`, `pop3`, `imap`, `telnet`, `smb`, `stun`
- **IP / CIDR / MAC:** `ip.addr == 192.168.15.0/24`, `ip.src == 192.168.15.4`, `ip.dst != 8.8.8.8`, `ipv6.addr == ::1`, `eth.addr == aa:bb:cc:dd:ee:ff`
- **Portas:** `port == 443`, `tcp.port == 443`, `udp.dstport == 53`, `tcp.srcport == 80`
- **Tamanho:** `len > 500`, `frame.len >= 60`, `len <= 128`
- **Conteúdo:** `info contains "google"`, `dns.qry.name contains "github"`, `tls.sni contains "api"`, `http.host contains "example"`
- **Expressão combinada:** `(tcp.port == 443 || udp.port == 443) && ip.addr == 192.168.15.0/24 && !arp`
