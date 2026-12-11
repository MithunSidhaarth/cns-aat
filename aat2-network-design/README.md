# AAT 2 · XYZ company network (Cisco Packet Tracer)

Each WAN link needs **4 IP addresses** (a /30: network, two router interfaces, broadcast).

| Subnet | Network | Mask | Usable range | Broadcast | Gateway |
| --- | --- | --- | --- | --- | --- |
| Development (76 PCs, VLAN 10) | 192.168.10.0/25 | 255.255.255.128 | .1 to .126 | .127 | .1 |
| Production (54 PCs, VLAN 20) | 192.168.10.128/26 | 255.255.255.192 | .129 to .190 | .191 | .129 |
| Administrative (18 PCs, VLAN 30) | 192.168.10.192/27 | 255.255.255.224 | .193 to .222 | .223 | .193 |
| WAN 1 R-DEV to R-PROD | 192.168.10.224/30 | 255.255.255.252 | .225 to .226 | .227 | |
| WAN 2 R-PROD to R-ADM | 192.168.10.228/30 | 255.255.255.252 | .229 to .230 | .231 | |
| WAN 3 R-DEV to R-ADM | 192.168.10.232/30 | 255.255.255.252 | .233 to .234 | .235 | |

Three Cisco 2911 routers (HWIC-2T serial modules) in a full mesh run OSPF area 0. Each department has a 2960 switch with one access VLAN and DHCP served by its router. `configs.txt` holds the complete configuration of all six devices.
