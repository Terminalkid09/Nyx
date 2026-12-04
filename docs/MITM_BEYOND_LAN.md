# MITM oltre LAN — analisi tecnica (4 strategie)

> Documento tecnico preliminare richiesto prima di pianificare la **Fase G**.
> Non implementa nulla. Obiettivo: capire **se serve un altro dispositivo**,
> **cosa è gratis senza problemi**, **cosa Nyx può/non può vedere**, e
> **come mantenere scope/RoE** quando si esce dalla LAN. Non si promette
> "100% senza problemi".

**Stato oggi.** Nyx intercetta sul **segmento in cui gira**. MITM locale
(`backend/api/routes/mitm.py`, `backend/core/proxy/engine.py`, `modules/arp_spoof.py`,
`dns_spoof`, `dhcp_spoof`, `ndp_spoof`, `modules/wifi_ap.py`, `modules/mitm_admin.py`,
`core/proxy/engine.py`, `modules/ca_portal.py`): `Auto`/`ARP-classic`/`ARP-reactive`/
`DHCP`/**WiFi AP**, `RA IPv6`, transparent **WinDivert/iptables/pf**, IP forwarding,
firewall, CA portal, **RoE + scope**, `MITM_SESSION_ID`. Funziona **LAN**; non
esiste ancora nulla per **WAN/GAN/oltre LAN**. `docs/NYX_REVIEW_v1.0.0.md` §13
"Nyx AP Range" e §12 `F-05 Nyx Sensor`, §4.4. 

**Regola di base.** Nyx deve comunque **girare da qualche parte** e terminare
il traffico. Evitiamo un **device in più *oltre* a Nyx + target + router
esistente**. Evitiamo costi. Non possiamo evitare **admin**, **routing**, **CA
trust sul target**. Nulla è "gratis senza problemi".

---

## Le 4 strategie

### (a) Remote sensor / agent (`F-05 Nyx Sensor`)
- **Cosa.** Binario **Go** leggero su una seconda macchina/Pi in un altro
  segmento; capture/probe; invia eventi (`collaborator`-style) al controller
  Nyx. Nyx **non** deve fare spoofing lì. 
- **Serve un altro dispositivo?** **Sì**, un sensor extra (o un agent sul
  target/router esistente, non un device dedicato). 
- **Gratis / no problem?** Gratis OSS, ma **richiede installazione**, rete al
  controller, **mTLS**, versioni, store/forward. **No "100% no problem".** 
- **Cosa vede.** Ciò che il sensor cattura nel suo segmento; **non** decifra
  TLS se il target non installa la CA. 
- **Scope/RoE.** `RoE` firmato; allowlist; il sensor **filtra prima di
  inviare**; no capture fuori scope. 
- **Effort L.** Riusa `collaborator` (Go). **Backlog**, non NOW se "no device".

### (b) VPN / TUN overlay con Nyx come server (WAN)
- **Cosa.** **Nyx = WireGuard server**; il **router/OS remoto esistente** o il
  target si connette come peer. Una volta in overlay, Nyx fa MITM in-band o
  transparent. **Niente device Nyx in più.** 
- **Serve un altro dispositivo?** **No**, non *oltre* a Nyx + target + router;
  serve un endpoint remoto **WireGuard-capable** (spesso il router). 
- **Gratis / no problem?** WireGuard è **gratis/OSS**, ma serve **routing,
  chiavi, admin, firewall, MTU, CA trust**. **No "100% no problem".** 
- **Cosa vede.** Traffico dei peer nel tunnel che indirizzano a Nyx; **non**
  vede chi non è peer; **non** decifra TLS senza CA. 
- **Scope/RoE.** `AllowedIPs`, `RoE`, `target scope`, no intercettazione fuori
  allowlist. 
- **Effort M/L.** 

### (c) Upstream router / AP esistente (WAN, no extra device)
- **Cosa.** SSH/API al router (**OpenWrt/UniFi/Fritz/ASUS/MikroTik**); **port
  mirroring/SPAN**, `redir`, DHCP/DNS, transparent forwarding **verso l'IP di
  Nyx**. Nyx **orchestra** il router, no spoofing locale. **Niente device in
  più.** 
- **Serve un altro dispositivo?** **No** (oltre a Nyx + router esistente). 
- **Gratis / no problem?** **Gratis** (firmware), ma serve **admin router**,
  firmware compatibile, **non** tutti i router hanno SPAN; su router gestito
  non si può. **No "100% no problem".** 
- **Cosa vede.** Ciò che il router mirrora/redirige; **non** tutto se SPAN
  parziale; **non** decifra TLS senza CA. 
- **Scope/RoE.** `RoE` + allowlist; regole router scope-only; no forwarding
  fuori scope. 
- **Effort M.** 

### (d) Cloud relay / orchestrator (WAN/GAN, multi-sito)
- **Cosa.** Controller cloud; sensori remoti registrano; comandi fan-out; Nyx
  locale riceve; scalabile multi-sito. **GAN** tuo. 
- **Serve un altro dispositivo?** **Sì**, infrastruttura cloud + sensori. 
- **Gratis / no problem?** **No**: account cloud, connettività, **mTLS**, data
  residency, costi scala. **No "100% no problem".** 
- **Cosa vede.** Ciò che i sensori inviano; **non** decifra TLS senza CA. 
- **Scope/RoE.** `RoE`; no data fuori scope; retention. 
- **Effort L.** **Backlog**, non NOW se "no device/no cloud". 

---

## Se "no altro dispositivo" + "gratis 100% no problem"

**Non esiste** una tecnica che soddisfi **entrambi** + no config + no admin +
no CA. Il minimo onesto per restare **(b)+(c)** (niente device in più, niente
cloud, niente sensor):

1. **Nyx host** (una volta) + target + router esistente. 
2. **(c)** SSH/API router → SPAN/`redir` verso Nyx; o **(b)** Nyx WireGuard
   server + peer router/OS remoto. 
3. **CA trust** sul target per decifrare; altrimenti **Activity Monitor**/
   **Packets** (no decryption). 
4. **admin router**, **routing**, **firewall**, **`RoE`**, **no scope = no
   start**. 

**(a)** e **(d)** richiedono device/cloud → **non** se confermi "no extra
device + no cloud". 

---

## Scope / RoE (non negoziabile)

- `docs/NYX_REVIEW_v1.0.0.md` §12 **F-01 Authorization Firewall** + §13. 
- `core/authorization`, `core/scope`, `core/roe`. 
- **`RoE` firmato**; allowlist target; finestra temporale; rate cap; esclusioni;
  audit. 
- **Hard enforcement** ovunque (proxy/scanner/MITM/DHCP/AP + ora anche router
  forwarding + VPN `AllowedIPs` + sensor filtering). 
- **`Nyx AP Range`**: `macaddr_acl=1`, DHCP allowlist, nftables drop, **AP non
  parte con allowlist vuota**, `ap_isolate`, audit, auto-teardown, lease
  healing. Stessa logica estendibile a (a-d). 
- **No intercettare dispositivi non autorizzati.** Legalità/scope prima di
  tecnica. 

## Cosa resta bloccante tecnico (non promettere)

- **TLS**: senza CA sul target no decifratura; Android 7+/iOS app ignorano CA
  utente; mTLS/pinning; QUIC/HTTP3. 
- **Network**: routing asimmetrico; NAT; `SPAN` parziale; `WireGuard` MTU;
  `iptables/pf/WinDivert`; `nftables`. 
- **Privilegi**: admin router; `requireAdministrator`/sudo; Npcap/WinDivert. 
- **Legal**: `RoE`; no target fuori scope; `threat-model`. 

## Decisione suggerita

Se confermi **"no extra device + no cloud + gratis no-problem"**, implementa
**Fase G = (b)+(c)** con **Nyx host esistente**, **router esistente**, **CA
trust**, **RoE**. **(a)** e **(d)** restano backlog. 

**Dopo questo doc, serve scegliere** se fare **(b)**, **(c)**, entrambi, o
richiedere una seconda chiarificazione sulle "4 strategie" che intendevi.
