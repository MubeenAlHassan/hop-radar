import { describe, expect, it } from 'vitest';
import { buildOfflineNmapCommand } from '../src/lib/api.ts';
import { formatRttDelta } from '../src/lib/format.ts';

describe('formatRttDelta', () => {
  it('formats positive, negative, near-zero, and null deltas cleanly', () => {
    expect(formatRttDelta(null)).toBe('—');
    expect(formatRttDelta(undefined)).toBe('—');
    expect(formatRttDelta(0)).toBe('0.00 ms');
    expect(formatRttDelta(-0.002)).toBe('0.00 ms');
    expect(formatRttDelta(0.45)).toBe('+0.45 ms');
    expect(formatRttDelta(13.4)).toBe('+13.4 ms');
    expect(formatRttDelta(-2.1)).toBe('-2.1 ms');
    expect(formatRttDelta(142.6)).toBe('+143 ms');
  });
});

describe('buildOfflineNmapCommand with includeUpstream', () => {
  it('appends IPv4 upstream probe targets and deduplicates existing entries', () => {
    const cmd = buildOfflineNmapCommand('unpriv-discovery', '192.168.1.0/24 1.1.1.1', {
      noDns: false,
      skipDiscovery: false,
      includeUpstream: true,
      timing: 'T3',
      ipv6: false,
    });
    expect(cmd).toBe(
      'sudo nmap -sS -sV -O --top-ports 100 --traceroute -T3 -oX scan.xml -- 192.168.1.0/24 1.1.1.1 8.8.8.8',
    );
  });

  it('appends IPv6 upstream probe targets and deduplicates non-canonical forms', () => {
    const cmd = buildOfflineNmapCommand('service-trace', '2001:db8::/120 2606:4700:4700:0::1111', {
      noDns: true,
      skipDiscovery: false,
      includeUpstream: true,
      timing: 'T4',
      ipv6: true,
    });
    expect(cmd).toBe(
      'sudo nmap -6 -sS -sV --top-ports 100 --traceroute -n -T4 -oX scan.xml -- 2001:db8::/120 2606:4700:4700:0::1111 2001:4860:4860::8888',
    );
  });

  it('uses an IPv6 default CIDR when targets are empty in IPv6 mode', () => {
    const cmd = buildOfflineNmapCommand('ping-trace', '   ', {
      noDns: false,
      skipDiscovery: false,
      includeUpstream: true,
      timing: 'T3',
      ipv6: true,
    });
    expect(cmd).toBe(
      'sudo nmap -6 -sS -sV -O --top-ports 100 --traceroute -T3 -oX scan.xml -- 2001:db8::/120 2606:4700:4700::1111 2001:4860:4860::8888',
    );
  });
});
