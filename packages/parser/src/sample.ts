/**
 * Browser-safe export of the flagship anonymized Nmap 7.98 XML sample scan.
 * Golden test fixtures live under `packages/parser/fixtures/` and are never exported here.
 */
export const SAMPLE_SCAN_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sS -sV -O --traceroute -oX sample.xml" start="1798550899" startstr="Tue Dec 29 18:28:19 2026" version="7.98" xmloutputversion="1.05">
  <runstats><finished time="1798550900" timestr="Tue Dec 29 18:28:20 2026" elapsed="0.10" exit="success"/><hosts up="0" down="0" total="0"/></runstats>
</nmaprun>`;
