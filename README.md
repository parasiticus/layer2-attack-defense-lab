# Layer 2 Attack & Defense Lab — DTP VLAN Hopping, ARP MITM, and Switch Hardening

A hands-on GNS3 lab in which an attacker starts isolated in its own VLAN, **hops into a protected VLAN by abusing DTP**, bypasses an inter-VLAN ACL, and escalates to a **bidirectional ARP-spoofing man-in-the-middle**. Each attack is then shut down with the matching switch control — **DTP hardening, Dynamic ARP Inspection (DAI), and port-security** — and every fix is verified by re-running the attack against it.

> ⚠️ **Scope & ethics.** Everything here was done in an **isolated, private GNS3 lab on virtual devices I control**. No production or third-party networks were involved. The purpose is defensive: understanding how these Layer 2 attacks work so they can be prevented and detected.

---

## At a glance

| # | Attack | Result | Control applied | Result after control |
|---|---|---|---|---|
| 1 | DTP spoofing → VLAN hopping (VLAN 99 → VLAN 10) | Trunk formed; inter-VLAN ACL bypassed | `switchport mode access` + `switchport nonegotiate` | Port stays access; VLAN 10 unreachable |
| 2 | ARP cache poisoning → MITM inside VLAN 10 | Bidirectional MITM against a Linux host | Dynamic ARP Inspection with a static ARP ACL | Forged ARP dropped at the switch |
| 3 | MAC + IP impersonation to get past DAI | Passed DAI's binding check, but DAI still blocked the poisoning | Port-security (`maximum`, `sticky`, `violation shutdown`) | Port err-disabled on the spoofed MAC |

## Skills demonstrated

- Layer 2 attack techniques: DTP negotiation abuse, 802.1Q VLAN hopping, ARP cache poisoning, MAC/IP impersonation
- Cisco switch hardening: DTP control, Dynamic ARP Inspection, port-security
- Inter-VLAN ACLs and why Layer 3 controls don't stop a Layer 2 attack
- Packet analysis in Wireshark (802.1Q tags, DTP, ARP, duplicate-address detection)
- Root-cause troubleshooting when an attack or a control doesn't behave as expected
- GNS3 lab design with Cisco IOSv / IOSvL2, VPCS, Kali Linux, and TinyCore Linux

## Table of contents

- [Lab environment](#lab-environment) · [Methodology](#methodology)
- [Baseline: segmentation and the inter-VLAN ACL](#baseline-segmentation-and-the-inter-vlan-acl)
- [Phase 1 — VLAN hopping via DTP spoofing](#phase-1--vlan-hopping-via-dtp-spoofing)
- [Phase 1 fix — DTP hardening](#phase-1-fix--dtp-hardening)
- [Phase 2 — ARP spoofing / MITM](#phase-2--arp-spoofing--mitm)
- [Phase 2 fix — Dynamic ARP Inspection](#phase-2-fix--dynamic-arp-inspection)
- [Phase 3 — Impersonation vs. port-security](#phase-3--impersonation-vs-port-security)
- [Lessons learned](#lessons-learned)
- [Repository contents](#repository-contents)
- [References](#references)

---

## Lab environment

![Starting GNS3 topology: IOSv router, IOSvL2 switch SW1, Kali attacker on Gi0/0, V10PC in VLAN 10, V20pc in VLAN 20](screenshots/00-starting-topology.png)
*Starting topology. A TinyCore Linux victim is added in [Phase 2](#second-attempt-a-real-linux-victim) after the VPCS host proves impossible to ARP-spoof.*

| Device | Role | Switch port | VLAN | IP address | MAC |
|---|---|---|---|---|---|
| Kali | Attacker | Gi0/0 | 99 (access) | `192.168.99.21`; later `192.168.10.30` on `eth0.10` | `0c:4e:34:f3:00:00` |
| SW1 | Cisco IOSvL2 switch | — | SVI 99: `192.168.99.15` | — | — |
| Router | Cisco IOSv, router-on-a-stick | Gi0/1 (trunk) | 10 / 20 / 99 | `.10.1`, `.20.1`, `.99.1` | `0c:53:84:ac:00:00` |
| V10PC | VPCS host | Gi0/3 | 10 | `192.168.10.21` | `00:50:79:66:68:00` |
| TinyCore | Linux victim (added in Phase 2) | Gi1/0 | 10 | `192.168.10.22` | `0c:4b:42:2e:00:00` |
| V20pc | VPCS host | Gi0/2 | 20 | `192.168.20.x` | — |

**Tools:** GNS3, Yersinia, iproute2 (802.1Q sub-interfaces), dsniff `arpspoof`, macchanger, Wireshark.

### Methodology

Each phase follows the same loop: **attack → apply the control → re-run the attack to verify it fails → roll the control back** so the next escalation can be explored. Rolling back was deliberate. The DTP fix, for example, had to come off again so the attacker could get back into VLAN 10 and test the ARP attacks. Each phase below notes which controls were active.

| Stage | DTP hardening on Gi0/0 | Notes |
|---|---|---|
| Baseline & Phase 1 attack | Off (`dynamic auto`) | Inter-VLAN ACL active on the router |
| Phase 1 fix | **On** | Hop verified as blocked |
| Phase 2 (ARP MITM), DAI, impersonation tests | Rolled back | Attacker re-enters VLAN 10 via the hop |
| Port-security | **On** (port-security needs a static port mode) | Final hardened port configuration |

---

## Baseline: segmentation and the inter-VLAN ACL

The attacker's port starts as an ordinary access port in VLAN 99 ("Attack-Machine-VLAN"), and the attacker's MAC is learned only in VLAN 99:

![show vlan brief, show interface status with Gi0/0 in VLAN 99, and the VLAN 99 MAC table](screenshots/01-baseline-switch-state.png)

![Kali eth0 with 192.168.99.21/24](screenshots/02-baseline-kali-vlan99.png)

To make the segmentation explicit, the router also has an ACL that **denies all traffic from VLAN 99 to VLAN 10**:

```
ip access-list extended NO99TO10
 10 deny   ip 192.168.99.0 0.0.0.255 192.168.10.0 0.0.0.255
 20 permit ip any any
!
interface GigabitEthernet0/0.99
 ip access-group NO99TO10 in
```

![show access-list NO99TO10](screenshots/03-acl-config.png)

The ACL works. (The target, `192.168.10.22`, is the TinyCore host from Phase 2. The ACL demonstration was captured on the final topology.) Kali's ping into VLAN 10 gets **"Packet filtered"** — an ICMP administratively-prohibited message sent back by the router at `192.168.99.1` — and the deny line's counter rises to **5 matches**:

![Kali ping to 192.168.10.22 returns Packet filtered; ACL shows 5 deny matches](screenshots/04-acl-blocks-vlan99.png)

---

## Phase 1 — VLAN hopping via DTP spoofing

### Background

**Dynamic Trunking Protocol (DTP)** lets Cisco switch ports negotiate trunking automatically. A port in `dynamic auto` or `dynamic desirable` mode will form a trunk with any neighbor that sends the right DTP frames — including an attacker. Once the link is a trunk, the attacker can send 802.1Q-tagged frames into any VLAN the trunk allows. This is the **switch-spoofing** form of VLAN hopping (the other form, double-tagging, abuses the native VLAN instead).

### Attack

Yersinia sends spoofed DTP frames requesting a trunk:

```bash
sudo yersinia dtp -i eth0 -attack 1
```

![Yersinia starting the DTP non-DoS "enabling trunking" attack](screenshots/05-yersinia-dtp-attack.png)

Gi0/0, previously an access port, is now a **trunk**:

![show interface status: Gi0/0 is now trunk](screenshots/06-port-now-trunk.png)

`show interfaces trunk` identifies the root cause. Gi0/0's mode is **`auto`** (`dynamic auto`), and its encapsulation is **`n-802.1q`** — the `n-` means *negotiated*. Yersinia advertises "desirable", and **auto + desirable = trunk**. The statically configured uplink Gi0/1 shows plain `802.1q` for comparison.

![show interfaces trunk: Gi0/0 mode auto, encapsulation n-802.1q](screenshots/07-trunk-negotiated-dynamic-auto.png)

With the trunk up, Kali creates an 802.1Q sub-interface tagged for VLAN 10 and gives itself an address in that subnet:

```bash
sudo modprobe 8021q
sudo ip link add link eth0 name eth0.10 type vlan id 10
sudo ip addr add 192.168.10.30/24 dev eth0.10
sudo ip link set eth0.10 up
```

![Creating the eth0.10 sub-interface](screenshots/08-vlan10-subinterface-config.png)

![eth0 still in VLAN 99; eth0.10 up with 192.168.10.30/24](screenshots/09-vlan10-subinterface-up.png)

### The ACL is bypassed, not defeated

The same ping that was filtered a moment ago now **succeeds**, and the ACL's deny counter is **still at 5**. The permit counter keeps climbing from other traffic, but the deny line never sees the hopped packets:

![ping -I eth0.10 192.168.10.22 succeeds; deny counter unchanged at 5 matches](screenshots/10-acl-bypassed-counter-frozen.png)

That's because the hopped traffic never reaches the router. Kali is now a **Layer 2 member of VLAN 10**, so SW1 switches its frames directly to the victim. To prove it, the router was **powered off** entirely (red in GNS3), and Kali could still reach `192.168.10.21`. The capture on the Kali–SW1 link, filtered on `vlan.id == 10`, shows the 802.1Q-tagged ICMP and ARP as well as VLAN 10's PVST+ frames (bridge ID `32768/10/…`), none of which belonged on this link before the attack:

![Ping to 192.168.10.21 succeeds with the router off; Wireshark shows tagged VLAN 10 traffic](screenshots/11-l2-reach-with-router-off.png)

The switch confirms it: Kali's MAC is now learned **in VLAN 10** on Gi0/0:

![show mac address-table vlan 10 with 0c4e.34f3.0000 on Gi0/0](screenshots/12-mac-table-attacker-in-vlan10.png)

> **Impact.** One misconfigured access port undid the VLAN design. The attacker reached a protected VLAN at Layer 2, and because the traffic never touched the router, **the inter-VLAN ACL, or any firewall policy on the Layer 3 device, was irrelevant.**
>
> **Scope note.** On a trunk the attacker sees its own traffic plus anything the switch floods in VLAN 10 (broadcast, multicast, unknown unicast). It does *not* automatically see unicast conversations between other hosts. That requires the MITM in Phase 2.

---

## Phase 1 fix — DTP hardening

The access port is set to access mode explicitly, and DTP is disabled:

```
interface GigabitEthernet0/0
 switchport mode access
 switchport access vlan 99
 switchport nonegotiate
```

![Applying switchport mode access, access vlan 99, nonegotiate on Gi0/0](screenshots/13-dtp-hardening-config.png)

- `switchport mode access` is the actual fix: a hard-coded access port will not become a trunk, whatever DTP frames arrive.
- `switchport nonegotiate` stops the port from sending DTP frames at all. On an access port this is defense in depth that documents intent.

**Re-test:** with the identical Yersinia attack running, Gi0/0 **stays an access port in VLAN 99**:

![Yersinia running again while Gi0/0 remains access VLAN 99](screenshots/14-dtp-attack-fails.png)

The VLAN 10 sub-interface now has no path. "Destination Host Unreachable" comes from Kali's own address, because it can't even resolve the target with ARP:

![Ping to 192.168.10.21 fails with Destination Host Unreachable](screenshots/15-vlan10-unreachable-after-fix.png)

---

## Phase 2 — ARP spoofing / MITM

> **Test setup.** After the Phase 1 fix was verified, it was **rolled back** and the attacker re-entered VLAN 10 through the same hop. This simulates an attacker who already has a foothold in the VLAN, which is the threat Dynamic ARP Inspection is designed for. The DTP fix stays rolled back through the DAI and impersonation tests.

The goal is to go from *reaching* VLAN 10 to *intercepting* it, by poisoning the ARP caches of a victim and its gateway so their traffic flows through the attacker. IP forwarding is enabled first, so the attacker relays the traffic instead of black-holing it (which would be a DoS, not a MITM):

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

![Enabling and confirming net.ipv4.ip_forward = 1](screenshots/16-ip-forwarding.png)

The spoofing must run on `eth0.10`, so the forged replies are tagged into VLAN 10.

### First attempt: the poison was sent but not accepted

The first target was the VPCS host V10PC (`.21`):

```bash
sudo arpspoof -i eth0.10 -t 192.168.10.21 -r 192.168.10.1
```

![arpspoof sending forged replies to V10PC and the gateway](screenshots/17-arpspoof-vs-vpcs.png)

The forged replies were on the wire, and Wireshark's **duplicate-address detection** flagged them, which is the classic ARP-spoofing signature:

![Wireshark: 192.168.10.1 and 192.168.10.21 both claimed by the attacker MAC, duplicate use detected](screenshots/18-forged-arp-on-wire.png)

…but neither victim accepted them. V10PC still mapped the gateway to the router's real MAC:

![V10PC show arp: 192.168.10.1 still at 0c:53:84:ac:00:00](screenshots/19-vpcs-cache-unchanged.png)

The router also kept V10PC's real MAC:

![Router show arp: 192.168.10.21 still at 0050.7966.6800](screenshots/20-router-cache-unchanged.png)

**Root cause.** VPCS is a minimal simulator that ignores unsolicited ARP replies, and the IOSv router didn't overwrite an existing, still-valid entry for `.21`. The attack itself was correct, as the Wireshark capture showed, but these endpoints aren't realistic victims. ARP spoofing targets general-purpose operating systems, which do update their caches from unsolicited replies. So a real Linux host was added to VLAN 10.

### Second attempt: a real Linux victim

TinyCore Linux, `192.168.10.22`, `0c:4b:42:2e:00:00`, was added on access port Gi1/0 in VLAN 10:

![Updated topology with TinyCore connected to SW1 in VLAN 10](screenshots/21-topology-with-tinycore.png)

![TinyCore eth0 configuration](screenshots/22-tinycore-victim-config.png)

Baseline: before the attack, TinyCore maps the gateway to the router's real MAC, and replies arrive with **TTL 255**, a single hop:

![TinyCore pings 192.168.10.1 with ttl=255; arp -n shows the real router MAC](screenshots/23-tinycore-baseline-arp.png)

Launch the spoof against TinyCore and the gateway:

```bash
sudo arpspoof -i eth0.10 -t 192.168.10.22 -r 192.168.10.1
```

TinyCore's cache is now poisoned: the gateway `192.168.10.1` resolves to the **attacker's MAC**:

![arpspoof running; TinyCore arp -n shows 192.168.10.1 at 0c:4e:34:f3:00:00](screenshots/24-arpspoof-tinycore-poisoned.png)

The **router's** side is poisoned too: it maps TinyCore (`.22`) to the attacker's MAC. Note the contrast with `.21` in the same table, which still has its real MAC. The router protected the long-standing `.21` entry, but the newer `.22` entry was overwritten:

![Router show arp: 192.168.10.22 at 0c4e.34f3.0000, 192.168.10.21 still at its real MAC](screenshots/25-router-cache-poisoned.png)

With both directions poisoned, the traffic flows through the attacker:

![TinyCore poisoned and pinging the gateway; Wireshark shows the traffic transiting the attacker](screenshots/26-mitm-traffic-through-attacker.png)

Evidence of the MITM in this capture:
- Each echo request appears **twice**: once at `ttl=64` as it arrives from TinyCore, and once at `ttl=63` as the attacker forwards it.
- TinyCore's replies now arrive with **TTL 254** instead of 255. There's an extra hop in the path, and it's the attacker.
- The attacker's kernel sends **ICMP Redirects** ("you can reach `.1` directly"). This happens because victim and gateway are on the same subnet. Redirects are noisy and can undo the MITM, so a stealthier attacker would disable them (`net.ipv4.conf.all.send_redirects=0`).

When `arpspoof` stops, it re-ARPs both targets with the correct mappings and repairs the caches:

![arpspoof cleaning up and re-ARPing the targets with their real MACs](screenshots/27-arpspoof-cleanup-rearp.png)

> **Impact.** A bidirectional MITM: the attacker can read and modify everything between the victim and its gateway, starting from a host that began the lab isolated in another VLAN. (MITRE ATT&CK T1557.002 — ARP Cache Poisoning.)

---

## Phase 2 fix — Dynamic ARP Inspection

DAI normally validates ARP against the **DHCP snooping** binding table. Every host in this lab uses a **static IP**, so that table is empty, and enabling DAI on its own would drop *all* ARP, legitimate traffic included. Instead, the legitimate IP-to-MAC bindings are listed in an ARP ACL:

```
arp access-list VLAN10-STATIC
 permit ip host 192.168.10.1  mac host 0c53.84ac.0000
 permit ip host 192.168.10.21 mac host 0050.7966.6800
 permit ip host 192.168.10.22 mac host 0c4b.422e.0000
!
ip arp inspection vlan 10
ip arp inspection filter VLAN10-STATIC vlan 10 static
```

![ARP access list VLAN10-STATIC](screenshots/28-dai-arp-acl.png)

![Enabling DAI on VLAN 10 with the ARP ACL filter in static mode](screenshots/29-dai-enabled-vlan10.png)

The `static` keyword tells DAI to use only the ACL, with no DHCP-snooping fallback.

**Re-test:** the attacker (`192.168.10.30 / 0c4e.34f3.0000`) is no longer an authorized binding, so DAI drops **every** ARP it sends (`%SW_DAI-4-ACL_DENY`), and it can't even reach TinyCore:

![Kali ping to .22 fails; switch logs SW_DAI-4-ACL_DENY for 0c4e.34f3.0000/192.168.10.30](screenshots/30-dai-blocks-attacker.png)

---

## Phase 3 — Impersonation vs. port-security

### Can DAI be bypassed by spoofing a MAC?

> **Test setup.** DAI active on VLAN 10; DTP fix still rolled back, so the attacker is in VLAN 10 via the hop.

**Spoofing only the MAC doesn't work.** Kali takes TinyCore's MAC but keeps its own IP. DAI checks the whole IP-to-MAC pair, and `0c4b.422e.0000 / 192.168.10.30` isn't in the ACL, so it's still denied:

![macchanger sets TinyCore's MAC; DAI still denies 0c4b.422e.0000/192.168.10.30](screenshots/31-dai-mac-only-spoof-blocked.png)

**Taking a complete identity does get past the binding check.** With V10PC powered down, Kali takes its MAC **and** IP (`00:50:79:66:68:00 / 192.168.10.21`). That pair *is* authorized, so Kali can now communicate in VLAN 10:

![Kali eth0.10 as 00:50:79:66:68:00 / 192.168.10.21 successfully pings 192.168.10.22](screenshots/32-impersonation-passes-dai.png)

**But DAI still stops the poisoning itself.** When the impersonator tries to poison the caches, its forged replies claim `192.168.10.1` (and `.22`) at V10PC's MAC. Those pairs aren't authorized, so DAI drops them:

![arpspoof as V10PC: DAI denies replies claiming 192.168.10.1 and 192.168.10.22 at 0050.7966.6800](screenshots/33-dai-still-blocks-poison.png)

> DAI can't tell a real host from an attacker wearing that host's identity, so impersonation gets an attacker **onto** the VLAN. It still can't make a host lie about **other** hosts' addresses. Closing the impersonation gap needs a control that watches which MAC addresses appear on which port.

### Port-security

> **Test setup.** The DTP hardening is **re-applied** here. Port-security can't be enabled on a `dynamic` port, so this is the final, fully hardened configuration for Gi0/0.

```
interface GigabitEthernet0/0
 switchport mode access
 switchport access vlan 99
 switchport nonegotiate
 switchport port-security
 switchport port-security mac-address sticky
 switchport port-security maximum 1
 switchport port-security violation shutdown
```

![Port-security configuration on Gi0/0](screenshots/34-port-security-config.png)

Port-security only works on a port with a static mode (access or trunk), never on a `dynamic` DTP port. That's one more reason the explicit `switchport mode access` from Phase 1 matters.

Legitimate traffic is unaffected. Kali, using its single real MAC, reaches the switch's VLAN 99 SVI normally:

![Kali pings 192.168.99.15; show port-security for Gi0/0](screenshots/35-port-security-legit-traffic.png)

### An unexpected catch: port-security stopped Yersinia

While testing, port-security err-disabled Gi0/0 because of a MAC address that didn't belong to any device in the lab:

![PSECURE_VIOLATION caused by 00f5.7f1e.3dbd; Gi0/0 err-disabled](screenshots/36-port-security-catches-yersinia.png)

Filtering the capture on `eth.src == 00:f5:7f:1e:3d:bd` traced it to **DTP frames sent by Yersinia**, which uses a randomized source MAC by default:

![Wireshark: DTP Access/Desirable frame from 00:f5:7f:1e:3d:bd](screenshots/37-yersinia-random-source-mac.png)

> To any MAC-based control, a tool that forges source MACs looks like a second device. With `maximum 1`, port-security would have shut down the **original DTP attack** as well, independent of the DTP hardening.

So that Yersinia's random MAC wouldn't keep shutting the port down during the rest of the lab, the limit was raised to 2 and the port was recovered with `shutdown` / `no shutdown`:

![switchport port-security maximum 2, shutdown, no shutdown](screenshots/38-port-security-max-2-for-test.png)

### Re-test: the impersonation is caught at the port

Kali again takes V10PC's MAC and IP, the same identity that got past DAI. The moment frames with that MAC arrive on Gi0/0, port-security raises a violation and **err-disables the port**. It acts on the source MAC alone, before any VLAN or ARP check matters, so the identity swap is stopped at the port:

![Kali as V10PC; switch logs PSECURE_VIOLATION for 0050.7966.6800 and puts Gi0/0 in err-disable](screenshots/39-impersonation-err-disabled.png)

---

## Lessons learned

1. **A convenience feature is attack surface.** DTP exists to make trunking easy; left in `dynamic auto`, it hands a trunk to anyone who asks. Set every port's mode explicitly.
2. **Layer 3 controls don't see Layer 2 attacks.** The deny counter that stayed at 5 while the "forbidden" host answered pings is the clearest proof in this lab.
3. **An attack that fails is a finding.** The first ARP attack was correct but landed on endpoints that ignore unsolicited replies. Finding that out, and seeing the router keep `.21` while giving up `.22`, taught more than a first-try success would have.
4. **Know exactly what a control checks.** DAI validates IP-to-MAC *pairs*: a MAC-only spoof fails, full impersonation passes, and lying about another host still fails. That precision is what shows which control has to cover the remaining gap.
5. **DAI fails closed.** With static addressing, every legitimate host and the gateway need a binding (ARP ACL or DHCP snooping), and uplinks should be set as trusted, or DAI drops legitimate traffic as well.
6. **Layers overlap in useful ways.** Port-security caught Yersinia's random-MAC DTP frames, an attack it wasn't configured for. Defense in depth sometimes catches what it wasn't aimed at.
7. **Tune port-security to the device.** `maximum 1` fits a single workstation. Hypervisors, container hosts, and IP phones with a PC behind them legitimately use several MACs.

## Repository contents

```
.
├── README.md
└── screenshots/   # evidence, numbered in the order it appears above
```

## References

- Cisco IOS documentation — Configuring VLAN Trunks (DTP), Dynamic ARP Inspection, Port Security
- [Yersinia](https://github.com/tomac/yersinia)
- [dsniff / arpspoof](https://www.monkey.org/~dugsong/dsniff/)
- [Wireshark documentation](https://www.wireshark.org/docs/)
- [MITRE ATT&CK T1557.002 — Adversary-in-the-Middle: ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/)

---

*Built and documented as a self-study Layer 2 security project after earning my CCNA. Feedback is welcome.*
