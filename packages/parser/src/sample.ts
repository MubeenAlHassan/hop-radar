/**
 * Browser-safe export of the flagship anonymized Nmap 7.98 XML sample scan.
 * Golden test fixtures live under `packages/parser/fixtures/` and are never exported here.
 *
 * Covers (16 nodes total):
 * - Origin (`origin`)
 * - Loopback (`127.0.0.1`, hopCount 0, no self-edge)
 * - 1-hop LAN (`192.168.1.24`, <5ms, MAC/vendor, PTR, ports/OS)
 * - Shared hop-1 gateway (`192.168.1.1`) merged as Target Host + Transit Router
 * - Multi-hop WAN targets (`203.0.113.10`, `203.0.113.80`) with shared upstream routers
 * - Multi-TTL Silent Hop gap (`silent:203.0.113.10:3`, `silent:203.0.113.10:4`)
 * - Short trace (`203.0.113.50`, `inferred` edge)
 * - Down host (`192.168.1.99`)
 * - Up host with no RTT/distance (`192.168.1.77`, unlinked)
 * - IPv6 target (`2001:db8::42`)
 * - Intra-trace routing loop (`192.0.2.20` looping back through `198.51.100.1`)
 */
export const SAMPLE_SCAN_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sS -sV -O --traceroute -oX sample.xml 127.0.0.1 192.168.1.1 192.168.1.24 192.168.1.77 192.168.1.99 2001:db8::42 203.0.113.10 203.0.113.50 203.0.113.80 192.0.2.20" start="1798550899" startstr="Tue Dec 29 18:28:19 2026" version="7.98" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
  <verbose level="0"/>
  <debugging level="0"/>
  <host starttime="1798550900" endtime="1798550904">
    <status state="up" reason="localhost-response" reason_ttl="0"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost" type="PTR"/></hostnames>
    <ports>
      <extraports state="closed" count="999"><extrareasons reason="conn-refused" count="999" proto="tcp"/></extraports>
      <port protocol="tcp" portid="8080"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="http" product="HopRadar" version="0.1"/></port>
    </ports>
    <distance value="0"/>
    <times srtt="95" rttvar="30" to="100000"/>
  </host>
  <host starttime="1798550900" endtime="1798550908">
    <status state="up" reason="arp-response" reason_ttl="0"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <address addr="02:41:42:00:00:01" addrtype="mac" vendor="LabRouter Corp"/>
    <hostnames>
      <hostname name="gw.lab.example" type="PTR"/>
      <hostname name="core-gateway" type="user"/>
    </hostnames>
    <ports>
      <extraports state="closed" count="997"><extrareasons reason="reset" count="997" proto="tcp"/></extraports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
      <port protocol="tcp" portid="53"><state state="open" reason="syn-ack"/><service name="domain" product="dnsmasq" version="2.90"/></port>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.24" tunnel="ssl"/></port>
    </ports>
    <os>
      <osmatch name="OpenWrt 23.05" accuracy="96"><osclass type="WAP" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="96"><cpe>cpe:/o:linux:linux_kernel:5</cpe></osclass></osmatch>
    </os>
    <distance value="1"/>
    <times srtt="1180" rttvar="210" to="100000"/>
    <trace proto="tcp" port="443">
      <hop ttl="1" ipaddr="192.168.1.1" rtt="1.05" host="gw.lab.example"/>
    </trace>
  </host>
  <host starttime="1798550900" endtime="1798550909">
    <status state="up" reason="arp-response" reason_ttl="0"/>
    <address addr="192.168.1.24" addrtype="ipv4"/>
    <address addr="02:41:42:00:00:24" addrtype="mac" vendor="ExampleCompute"/>
    <hostnames><hostname name="nas.lab.example" type="PTR"/></hostnames>
    <ports>
      <extraports state="closed" count="998"><extrareasons reason="reset" count="998" proto="tcp"/></extraports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.7"/></port>
      <port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" product="Samba" version="4.19"/></port>
    </ports>
    <os>
      <osmatch name="Linux 6.1" accuracy="95"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="6.X" accuracy="95"><cpe>cpe:/o:linux:linux_kernel:6</cpe></osclass></osmatch>
    </os>
    <distance value="1"/>
    <times srtt="2400" rttvar="420" to="100000"/>
    <trace proto="tcp" port="22">
      <hop ttl="1" ipaddr="192.168.1.24" rtt="2.15" host="nas.lab.example"/>
    </trace>
  </host>
  <host starttime="1798550900" endtime="1798550905">
    <status state="up" reason="user-set" reason_ttl="0"/>
    <address addr="192.168.1.77" addrtype="ipv4"/>
    <hostnames><hostname name="sensor-quiet.lab.example" type="PTR"/></hostnames>
  </host>
  <host starttime="1798550900" endtime="1798550905">
    <status state="down" reason="no-response" reason_ttl="0"/>
    <address addr="192.168.1.99" addrtype="ipv4"/>
    <hostnames><hostname name="offline.lab.example" type="PTR"/></hostnames>
  </host>
  <host starttime="1798550900" endtime="1798550910">
    <status state="up" reason="echo-reply" reason_ttl="58"/>
    <address addr="2001:db8::42" addrtype="ipv6"/>
    <hostnames><hostname name="v6-edge.example.net" type="PTR"/></hostnames>
    <ports>
      <extraports state="filtered" count="999"><extrareasons reason="no-response" count="999" proto="tcp"/></extraports>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" tunnel="ssl"/></port>
    </ports>
    <distance value="2"/>
    <times srtt="19400" rttvar="1100" to="120000"/>
  </host>
  <host starttime="1798550900" endtime="1798550912">
    <status state="up" reason="echo-reply" reason_ttl="54"/>
    <address addr="203.0.113.10" addrtype="ipv4"/>
    <hostnames><hostname name="api.example.net" type="PTR"/></hostnames>
    <ports>
      <extraports state="filtered" count="999"><extrareasons reason="no-response" count="999" proto="tcp"/></extraports>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="envoy" tunnel="ssl"/></port>
    </ports>
    <times srtt="46200" rttvar="2800" to="160000"/>
    <trace proto="tcp" port="443">
      <hop ttl="1" ipaddr="192.168.1.1" rtt="1.20" host="gw.lab.example"/>
      <hop ttl="2" ipaddr="198.51.100.1" rtt="14.60" host="isp-pop.example.net"/>
      <hop ttl="5" ipaddr="203.0.113.10" rtt="47.10" host="api.example.net"/>
    </trace>
  </host>
  <host starttime="1798550900" endtime="1798550912">
    <status state="up" reason="echo-reply" reason_ttl="56"/>
    <address addr="203.0.113.50" addrtype="ipv4"/>
    <hostnames><hostname name="bastion.example.net" type="PTR"/></hostnames>
    <distance value="4"/>
    <times srtt="38500" rttvar="1900" to="150000"/>
    <trace proto="icmp">
      <hop ttl="1" ipaddr="192.168.1.1" rtt="1.15" host="gw.lab.example"/>
      <hop ttl="2" ipaddr="198.51.100.1" rtt="15.10" host="isp-pop.example.net"/>
    </trace>
  </host>
  <host starttime="1798550900" endtime="1798550913">
    <status state="up" reason="echo-reply" reason_ttl="55"/>
    <address addr="203.0.113.80" addrtype="ipv4"/>
    <hostnames><hostname name="cdn.example.net" type="PTR"/></hostnames>
    <ports>
      <extraports state="closed" count="999"><extrareasons reason="reset" count="999" proto="tcp"/></extraports>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" tunnel="ssl"/></port>
    </ports>
    <times srtt="31800" rttvar="1400" to="140000"/>
    <trace proto="tcp" port="443">
      <hop ttl="1" ipaddr="192.168.1.1" rtt="1.30" host="gw.lab.example"/>
      <hop ttl="2" ipaddr="198.51.100.1" rtt="14.90" host="isp-pop.example.net"/>
      <hop ttl="3" ipaddr="198.51.100.9" rtt="26.40" host="ix-peer.example.net"/>
      <hop ttl="4" ipaddr="203.0.113.80" rtt="32.20" host="cdn.example.net"/>
    </trace>
  </host>
  <host starttime="1798550900" endtime="1798550914">
    <status state="up" reason="echo-reply" reason_ttl="51"/>
    <address addr="192.0.2.20" addrtype="ipv4"/>
    <hostnames><hostname name="loop-target.example.org" type="PTR"/></hostnames>
    <times srtt="92400" rttvar="5200" to="220000"/>
    <trace proto="tcp" port="80">
      <hop ttl="1" ipaddr="192.168.1.1" rtt="1.25" host="gw.lab.example"/>
      <hop ttl="2" ipaddr="198.51.100.1" rtt="15.40" host="isp-pop.example.net"/>
      <hop ttl="3" ipaddr="198.51.100.5" rtt="41.80" host="core-loop.example.net"/>
      <hop ttl="4" ipaddr="198.51.100.1" rtt="63.20" host="isp-pop.example.net"/>
      <hop ttl="5" ipaddr="192.0.2.20" rtt="94.10" host="loop-target.example.org"/>
    </trace>
  </host>
  <runstats>
    <finished time="1798550916" timestr="Tue Dec 29 18:28:36 2026" elapsed="17.12" exit="success"/>
    <hosts up="9" down="1" total="10"/>
  </runstats>
</nmaprun>`;
