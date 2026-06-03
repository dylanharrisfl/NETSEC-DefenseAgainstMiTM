# NETSEC-DefenseAgainstMiTM
Lab to learn about how to utilize networking tools like Wireshark to identify Man-in-The-Middle attacks.

MiTM attacks (Man-in-The-Middle) attacks are exploits carried out by attackers to intercept communication streams by taking advantage of various networking vulnerabilities. The attacker then manipulates this data to take malicious action

My lab starts off with ARP spoofing. ARP spoofing is taking advantage of the Address Resolution Protocol (maps IPs to MAC addresses locallly) to pretend to be an endpoint that it is not. The attacker will send fake ARP replies claiming to be the target so devices will begin sending traffic to them. They can then intercept this data as it passes it along to the true destination. 

In the case of this lab we only know the following information on the network:
Gateway = 192.168.10.1
Domain = corp-login-acme-corp.local

The splunk server mentioned was actually not running everytime I tried to connect to it, so it seems like the lab may have not been configured to auto-start. I took it upon myself to troubleshoot and fix this.

<img width="1216" height="655" alt="image" src="https://github.com/user-attachments/assets/7602f851-90f6-463f-b3b1-f1f6a9b3891a" />

After some brief research I simply needed to do the following:

sudo su - splunk #Switch to the splunk user
cd /opt/splunk/bin #Change over to the bin directory in the Splunk config
./splunk start #Start the Splunk application!

<img width="639" height="571" alt="image" src="https://github.com/user-attachments/assets/c8b05fd1-218e-4599-ac9b-da3db4378118" />

Success! I can now utilize this if it's needed later in the lab
<img width="1222" height="735" alt="image" src="https://github.com/user-attachments/assets/75cd4fe1-9c71-442f-8c23-7d022b6412ec" />

Our first order of business here is to look through the pcap file placed in the folder on the desktop.

Here, we can filter using arp.opcode == 1 and arp.opcode == 2 to show us the various ARP requests (1) and ARP replies (2).
The lab lets me know that ARP Posining typically uses gratuitous replies, making it a good indicator of where to start.

<img width="1229" height="731" alt="image" src="https://github.com/user-attachments/assets/f9602e0a-cd1e-4f93-b352-307918c7a9b1" />

We can also filter by only unsolicited ARP replies by filtering via arp.isgratuitous.

<img width="1230" height="776" alt="image" src="https://github.com/user-attachments/assets/66c59b6e-483c-478b-8033-93ec142804ff" />

In this case, since we know was thew gateway is, we can search for any ARP replies claiming to where the default router at 192.168.10.1 is with: arp.opcode ==2 && arp.src.proto_ipv4 == 192.168.10.1

<img width="1220" height="581" alt="image" src="https://github.com/user-attachments/assets/43418764-ce4b-4051-8810-56c6b0518b89" />

We can see here that there are two MACs claiming to be the default gateway, one at MAC ending in CC:00:01 and one at fe:55:55

We can see with the filter "arp.duplicate-address-detected || arp.duplicate-address-frme" that these packets are detected as a duplicated address for 192.168.10.1

<img width="1221" height="845" alt="image" src="https://github.com/user-attachments/assets/83bdb326-100f-4e17-baaa-4946d9f5fd9d" />


There were then some lab questions to explore and answer:

1. How many ARP packets from the gateway MAC Address were observed?

I could easily answer this one with some filtering. 

I just needed to specify:
arp.opcode == 2 #This means show replies only
arp.src.proto_ipv4 == 192.168.10.1 #This means only show packets with the source IPv4 IP address of 192.168.10.1
eth.src == 02:aa:bb:cc:00:01 #This means only show packets with the source MAC address being the legitimate MAC address

Once doing this, I could see my answer was 10

<img width="1227" height="887" alt="image" src="https://github.com/user-attachments/assets/8a08c482-fabe-42d8-99cc-b954f6abe990" />

2. How many ARP packets from the gateway MAC Address were observed?

This was showing very clearly in the above filters, for example using "arp.duplicate-address-detected || arp.duplicate-address-frme"

My answer was 02:fe:fe:fe:55🈺

<img width="1140" height="405" alt="image" src="https://github.com/user-attachments/assets/2be20f0f-bfa6-40a0-a9cf-9bca83290168" />

3. How many Gratuitous ARP replies were observed for 192.168.10.1?

This question could be answered by filtering by:

"arp.isgratuitous && arp.src.proto_ipv4 == 192.168.10.1"

This shows my any gratuitous ARP replies that came from the source IPv4 address of 192.168.10.1.

In this case, it was 2.

<img width="1229" height="185" alt="image" src="https://github.com/user-attachments/assets/cb4422c9-64dc-4902-abf2-2dac5ea08a92" />

4. How many unique MAC addresses claimed the same IP (192.168.10.1)?

This next question could be shown by filtering by any packets where the ARP protocol's source IPv4 address was 192.168.10.1.

In this case, it was the two MAC addresses of 02:fe:fe:fe:55:55 and 02:aa:bb:cc:00:01

<img width="1223" height="610" alt="image" src="https://github.com/user-attachments/assets/f964d49e-ba8e-4e92-ba21-785ef201a682" />

5. How many ARP spoofing packets were observed in total from the attacker?

In this case I reused the "arp.duplicate-address-detected || arp.duplicate-address-frme" to show me the 14 duplicate address packets. I didn't want to just filter by ARP packets originating from the malicious MAC address, as that may get me an inaccurate answer for how many actually malicious packets there were.

<img width="1226" height="884" alt="image" src="https://github.com/user-attachments/assets/6541966e-90eb-4304-b2ae-fd8a22210ac4" />



DNS Spoofing

DNS spoofing is a similar concept to ARP spoofing, where an attacker gives false information to a victim so they can intentionally and maliciously redirect where they send traffic to.

For example, a victim sends a DNS query saying, where is test123.com?
In reality, test123.com is at 2.2.2.2, but the attacker responds before the real DNS server saying "test123.com is at 5.5.5.5". 5.5.5.5 is the attackers MiTM machine, which will start receiving data meant for 2.2.2.2 from the victim.
The attacker will then bridge the connect to the real 2.2.2.2 and start snooping on the communication.
They can then steal credentials or any other sensitive data from this session.

In my lab, I can filter the packet catpure in wireshark using dns.flags.response == 1 to see 





