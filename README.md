# 🔍 Net OSINT Tool

A network traffic intelligence and visibility tool for Kali Linux that analyzes network activity using metadata (DNS, SNI, IP intelligence) without decrypting HTTPS content.

---

## ⚙️ Features

* 🔎 **Host Discovery**

  * ARP sweep
  * Nmap-based device discovery

* 🖥️ **Device Profiling**

  * OS fingerprinting
  * MAC address lookup (vendor + probable device type)

* 🌐 **Traffic Intelligence**

  * Live traffic monitoring
  * DNS query capture
  * TLS SNI extraction (hostname visibility from encrypted traffic)

* 🌍 **IP Intelligence**

  * Organization / ISP detection
  * Country identification

* ⚠️ **Network Testing (Controlled Use Only)**

  * ARP spoofing (Man-in-the-Middle simulation for lab environments)

---

## 🧠 How It Works

Modern networks use HTTPS encryption, which prevents direct inspection of payload data.
This tool instead focuses on **metadata analysis**, including:

* DNS queries (domain resolution)
* TLS SNI (Server Name Indication from handshake)
* IP-level intelligence

This allows visibility into **where traffic is going**, without accessing the actual encrypted content.

---

## 📦 Requirements

```bash
sudo apt update
sudo apt install nmap python3-pip -y
pip3 install scapy rich python-nmap ipwhois requests
```

---

## 🚀 Usage

```bash
sudo python3 net_osint.py -i wlan0
```

> Root privileges are required for packet capture and network interface access.

---

## ⚠️ Legal & Ethical Use

This project is intended **strictly for educational and authorized security testing purposes**.

* Do NOT use this tool on networks without **explicit permission**
* Unauthorized interception or monitoring of network traffic may be illegal
* The author assumes **no responsibility for misuse or damage caused**

---

## 🛡️ Security Perspective

This tool also demonstrates how attackers may observe network metadata using techniques like ARP spoofing.

To defend against such attacks:

* Enable **Dynamic ARP Inspection (DAI)**
* Use **static ARP entries** in critical systems
* Deploy **Intrusion Detection Systems (IDS)**
* Monitor for unusual ARP activity

---

## ❗ Limitations

* Cannot decrypt HTTPS traffic
* Only metadata (SNI, DNS, IP info) is visible
* Accuracy depends on network conditions and traffic availability

---

## 📚 Educational Purpose

This project helps understand:

* Network traffic analysis
* TLS handshake behavior
* OSINT techniques in networking
* Basic MITM attack concepts (in controlled environments)

---

## 🤝 Contributing

Contributions, suggestions, and improvements are welcome.

---


