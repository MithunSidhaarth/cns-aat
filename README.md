# CNS AAT 1 and AAT 2 · Computer Networks (24AM5PCCNS)

**Live simulations:** https://cns-aat.vercel.app ([AAT 1](https://cns-aat.vercel.app/aat1/) · [AAT 2](https://cns-aat.vercel.app/aat2/))

| Folder | What it contains |
| --- | --- |
| [`aat1-secure-client-server`](aat1-secure-client-server) | AAT 1: encrypted multi-client TCP client and server in **Java** and **C** (interoperable), with attack, loss and stress demos |
| [`aat2-network-design`](aat2-network-design) | AAT 2: VLSM plan and the Cisco IOS configurations for the XYZ company network built in Packet Tracer |
| [`web`](web) | Interactive browser simulations of both assignments (deployed at cns-aat.vercel.app) |
| [`docs`](docs) | Reports (DOCX + PDF) and presentations (PPTX + PDF) for both AATs |

## AAT 1 in two commands (Java 11 or newer)

```bash
cd aat1-secure-client-server/java
javac *.java && java Server            # terminal 1
java Client --demo                     # terminal 2 (same folder)
```

## AAT 2

Paste each block of [`aat2-network-design/configs.txt`](aat2-network-design/configs.txt) into the matching device in Cisco Packet Tracer 8.x. The addressing plan is in that folder's README.
