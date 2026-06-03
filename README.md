# NETSEC - Defense Against Man-in-the-Middle Attacks

Lab to learn how to utilize networking tools like Wireshark to identify Man-in-the-Middle attacks.

**Platform:** [TryHackMe](https://tryhackme.com/) - *Man-in-the-Middle Detection*

---

MiTM (Man-in-the-Middle) attacks are exploits carried out by attackers to intercept communication streams by taking advantage of various networking vulnerabilities. The attacker then manipulates this data to take malicious action.

For this lab, we only know the following about the network:

| | |
|---|---|
| Gateway | `192.168.10.1` |
| Domain | `corp-login.acme-corp.local` |

---

## Setup / Getting Splunk Running

The Splunk server wasn't running every time I tried to connect to it. The lab may not have been configured to have it auto-start, but did make mention of it existing. I took it upon myself to troubleshoot and fix this.

<img width="700" alt="Splunk not running" src="https://github.com/user-attachments/assets/7602f851-90f6-463f-b3b1-f1f6a9b3891a" />

After some brief research I simply needed to do the following:

```bash
sudo su - splunk    # Switch to the Splunk user
cd /opt/splunk/bin  # Change to the bin directory in the Splunk config
./splunk start      # Start the Splunk application
```

<img width="500" alt="Splunk starting" src="https://github.com/user-attachments/assets/c8b05fd1-218e-4599-ac9b-da3db4378118" />

<img width="700" alt="Splunk running successfully" src="https://github.com/user-attachments/assets/75cd4fe1-9c71-442f-8c23-7d022b6412ec" />

---

## Part 1 | ARP Spoofing

ARP spoofing is taking advantage of the Address Resolution Protocol (which maps IPs to MAC addresses locally) to pretend to be an endpoint that it is not. The attacker sends fake ARP replies claiming to be the target, so devices begin sending traffic to them. They can then intercept this data as it passes through to the true destination.

Our first order of business was to look through the `.pcap` file on the desktop. I filtered using `arp.opcode == 1` and `arp.opcode == 2` to show the various ARP requests and replies respectively. The lab notes that ARP poisoning typically uses gratuitous replies, making those a good starting point.

<img width="700" alt="ARP requests and replies" src="https://github.com/user-attachments/assets/f9602e0a-cd1e-4f93-b352-307918c7a9b1" />

We can also filter for only unsolicited ARP replies using `arp.isgratuitous`:

<img width="700" alt="Gratuitous ARP filter" src="https://github.com/user-attachments/assets/66c59b6e-483c-478b-8033-93ec142804ff" />

Since we know what the gateway is, we can search for any ARP replies claiming to be the default router at `192.168.10.1`:

```
arp.opcode == 2 && arp.src.proto_ipv4 == 192.168.10.1
```

<img width="700" alt="Two MACs claiming to be the gateway" src="https://github.com/user-attachments/assets/43418764-ce4b-4051-8810-56c6b0518b89" />

We can see two MACs claiming to be the default gateway; one ending in `CC:00:01` and one at `fe:55:55`. Filtering with `arp.duplicate-address-detected || arp.duplicate-address-frame` confirms these packets are flagged as duplicate addresses for `192.168.10.1`:

<img width="700" alt="Duplicate address detection" src="https://github.com/user-attachments/assets/83bdb326-100f-4e17-baaa-4946d9f5fd9d" />

### Lab Questions

**1. How many ARP packets from the gateway MAC address were observed?**

I just needed to combine a few filters:

```
arp.opcode == 2                    # Show replies only
&& arp.src.proto_ipv4 == 192.168.10.1  # Source IP must be the gateway
&& eth.src == 02:aa:bb:cc:00:01       # Source MAC must be the legitimate one
```

<img width="700" alt="Legitimate gateway packets" src="https://github.com/user-attachments/assets/8a08c482-fabe-42d8-99cc-b954f6abe990" />

> **Answer: 10**

---

**2. What is the attacker's MAC address?**

This was clearly visible from the duplicate address filters above:

<img width="650" alt="Attacker MAC address" src="https://github.com/user-attachments/assets/2be20f0f-bfa6-40a0-a9cf-9bca83290168" />

> **Answer: `02:fe:fe:fe:55:55`**

---

**3. How many gratuitous ARP replies were observed for `192.168.10.1`?**

```
arp.isgratuitous && arp.src.proto_ipv4 == 192.168.10.1
```

<img width="700" alt="Gratuitous ARP count" src="https://github.com/user-attachments/assets/cb4422c9-64dc-4902-abf2-2dac5ea08a92" />

> **Answer: 2**

---

**4. How many unique MAC addresses claimed the same IP (`192.168.10.1`)?**

This was shown by filtering for any packets where the ARP source IPv4 address was `192.168.10.1`. Two MACs came up: `02:fe:fe:fe:55:55` and `02:aa:bb:cc:00:01`.

<img width="700" alt="Unique MACs claiming the gateway IP" src="https://github.com/user-attachments/assets/f964d49e-ba8e-4e92-ba21-785ef201a682" />

> **Answer: 2**

---

**5. How many ARP spoofing packets were observed in total from the attacker?**

I reused the `arp.duplicate-address-detected || arp.duplicate-address-frame` filter here. I didn't want to just filter by ARP packets originating from the malicious MAC address, as that might give me an inaccurate count of how many were actually malicious.

<img width="700" alt="Total spoofing packets" src="https://github.com/user-attachments/assets/6541966e-90eb-4304-b2ae-fd8a22210ac4" />

> **Answer: 14**

---

## Part 2 | DNS Spoofing

DNS spoofing is a similar concept to ARP spoofing, where an attacker gives false information to a victim to maliciously redirect their traffic. For example:

- A victim sends a DNS query: *where is test123.com?*
- In reality, `test123.com` is at `2.2.2.2`, but the attacker responds first saying *"test123.com is at 5.5.5.5"*
- `5.5.5.5` is the attacker's MiTM machine. It starts receiving traffic meant for `2.2.2.2`
- The attacker bridges the connection to the real server and silently snoops on the session, stealing credentials or any other sensitive data

I started by filtering for all DNS query responses in Wireshark with `dns.flags.response == 1`:

<img width="700" alt="DNS responses" src="https://github.com/user-attachments/assets/2f7cf96c-edaa-4c11-a631-0a685268501b" />

We can also search for queries/responses for a specific domain. Since the lab uses `corp-login.acme-corp.local`:

```
dns && dns.qry.name == "corp-login.acme-corp.local"
```

<img width="700" alt="DNS queries for target domain" src="https://github.com/user-attachments/assets/6d2c8b49-4c67-49d6-bcac-8f746fc17c6c" />

It looked like most devices were using `8.8.8.8` for name resolution. By excluding it, we can isolate any DNS responses not coming from the expected resolver, as those would be suspicious:

```
dns.flags.response == 1 && ip.src != 8.8.8.8 && dns.qry.name == "corp-login.acme-corp.local"
```

Opening one of those packets showed the forged answer being provided by the malicious device at `.55`:

<img width="700" alt="Forged DNS response" src="https://github.com/user-attachments/assets/a984d023-7d59-4572-8085-3db90d678b02" />

### Lab Questions

**1. How many DNS responses were observed for `corp-login.acme-corp.local`?**

Filtered by DNS responses for that domain only:

<img width="700" alt="DNS response count" src="https://github.com/user-attachments/assets/8bd3d4b9-24b6-4ada-9c86-cb1e1a80320e" />

> **Answer: 211**

---

**2. How many DNS responses came from IPs other than `8.8.8.8`?**

Same query as above with the `ip.src != 8.8.8.8` exclusion:

```
dns.flags.response == 1 && ip.src != 8.8.8.8 && dns.qry.name == "corp-login.acme-corp.local"
```

> **Answer: 2**

---

**3. What IP did the attacker's forged DNS response return for the domain?**

I could see here in the malicious response packet, that the answer for the A record query to corp-log.acme-corp.local was the IP address `192.168.10.55`.

<img width="700" alt="Forged DNS answer" src="https://github.com/user-attachments/assets/a3715e8e-3ec4-487f-a6c5-d0fbf8ce0d43" />

> **Answer: `192.168.10.55`**

---

## Part 3 | SSL Stripping

SSL stripping is a MiTM technique used by attackers to step in the middle of an HTTPS connection. The attacker maintains the HTTPS connection with the web server over port 443, but relays that stream back to the victim over HTTP/port 80, therefore leaving data vulnerable in plaintext.

I started by filtering for SSL and TLS traffic:

```
tls || ssl
```

<img width="700" alt="TLS SSL traffic" src="https://github.com/user-attachments/assets/e8f0227f-8249-4bad-832f-e0f274da8e36" />

To confirm the server is using TLS for communication, I used this filter for specifying the first packet of the handshake and the server name involved:

```
tls.handshake.type == 1 && tls.handshake.extensions_server_name == "corp-login.acme-corp.local"
```

<img width="700" alt="TLS handshake confirmation" src="https://github.com/user-attachments/assets/c067d1aa-eca1-4da8-a0c3-d129f8832c25" />

In SSL stripping, the attacker first needs to establish a MiTM position through something like DNS spoofing, then configure their redirect. Once done, we can see in the packet capture that the victim's IP is sending HTTP traffic unencrypted directly to the attacker:

<img width="700" alt="HTTP traffic to attacker" src="https://github.com/user-attachments/assets/48f6d84a-96a0-4064-a7e9-506d7b807a7f" />

Two packets show up, one of them being a POST request from the victim to the attacker. Opening it up reveals the plaintext login credentials the victim was trying to send to the server. The attacker now has the victims credentails and can utilize them to login as that user directly.

### Lab Questions

**1. How many POST requests were observed for our domain?**

I'm not sure how to filter specifically for POST requests only, so I had to do some research.

A quick Google search gave me my answer, which allowed me to filter effectively: http.request.method == "POST"

Running this against my packet capture showed that there was only 1.

```
http.request.method == "POST"
```

<img width="700" alt="POST request count" src="https://github.com/user-attachments/assets/28f47d70-21df-4f75-90b0-2d84cfc31cb2" />

> **Answer: 1**

---

**2. What was the victim's password found in the plaintext data after the SSL stripping attack?**

The credentials were visible in plaintext within the POST request HTTP data.

<img width="700" alt="Plaintext credentials" src="https://github.com/user-attachments/assets/48f6d84a-96a0-4064-a7e9-506d7b807a7f" />

> **Answer: `Secret123!`**

---

## Wrap-Up

Reviewing and hunting through packet capture logs for these three attack types was a lot of fun. I came away with a much better feel for Wireshark and got more comfortable layering filters to isolate exactly what I was looking for. I also improved my understanding of ARP, DNS, and HTTP/HTTPS as protocols. Seeing what these attacks actually look like in the packets makes the theory click in a way that reading about it alone doesn't.

One thing this lab kept making me think about: how these Wireshark filters could translate into custom SIEM detection rules. Flagging duplicate ARP address claims for a known gateway, or alerting on DNS responses from unexpected resolvers, both feel like natural next steps worth exploring.
