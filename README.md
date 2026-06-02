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





