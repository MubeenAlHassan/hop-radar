import { describe, expect, it } from 'vitest';
import { validateTargets } from '../src/validateTargets.js';

describe('validateTargets', () => {
  it('accepts valid IPv4, IPv4 CIDR, and RFC 1123 hostnames', () => {
    const res = validateTargets(['192.168.1.1', '10.0.0.0/25', 'router-1.local', 'localhost']);
    expect(res).toEqual({
      ok: true,
      targets: ['192.168.1.1', '10.0.0.0/25', 'router-1.local', 'localhost'],
      family: 'ipv4',
      expandedCount: 131,
    });
  });

  it('accepts exactly 256 expanded hosts via /24 or /120 or split CIDRs', () => {
    expect(validateTargets(['192.168.1.0/24'])).toEqual({
      ok: true,
      targets: ['192.168.1.0/24'],
      family: 'ipv4',
      expandedCount: 256,
    });

    expect(validateTargets(['10.0.0.0/25', '10.0.1.0/25'])).toEqual({
      ok: true,
      targets: ['10.0.0.0/25', '10.0.1.0/25'],
      family: 'ipv4',
      expandedCount: 256,
    });

    expect(validateTargets(['2001:db8::/120'])).toEqual({
      ok: true,
      targets: ['2001:db8::/120'],
      family: 'ipv6',
      expandedCount: 256,
    });
  });

  it('auto-forces ipv6 family when ipv6 is omitted, rejects explicit ipv6:false with IPv6 target, and honors ipv6 for hostnames', () => {
    expect(validateTargets(['::1'])).toEqual({
      ok: true,
      targets: ['::1'],
      family: 'ipv6',
      expandedCount: 1,
    });

    expect(validateTargets(['::1'], false)).toMatchObject({
      ok: false,
      code: 'MIXED_ADDRESS_FAMILY',
    });

    expect(validateTargets(['example.com'], true)).toEqual({
      ok: true,
      targets: ['example.com'],
      family: 'ipv6',
      expandedCount: 1,
    });

    expect(validateTargets(['example.com'])).toEqual({
      ok: true,
      targets: ['example.com'],
      family: 'ipv4',
      expandedCount: 1,
    });
  });

  it('accepts up to 16 targets and rejects 17 targets', () => {
    const sixteen = Array.from({ length: 16 }, (_, i) => `192.168.1.${i + 1}`);
    expect(validateTargets(sixteen).ok).toBe(true);

    const seventeen = [...sixteen, '192.168.1.17'];
    const res = validateTargets(seventeen);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('TARGET_LIMIT_EXCEEDED');
  });

  it('rejects empty array and non-array inputs', () => {
    for (const input of [[], '192.168.1.1', null, undefined, [123]]) {
      const res = validateTargets(input);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe('INVALID_TARGET');
    }
  });

  it('rejects mixed IPv4 + IPv6 targets and ipv6:true with IPv4 targets', () => {
    const mixed = validateTargets(['192.168.1.1', '2001:db8::1']);
    expect(mixed.ok).toBe(false);
    if (!mixed.ok) expect(mixed.code).toBe('MIXED_ADDRESS_FAMILY');

    const conflict = validateTargets(['192.168.1.1'], true);
    expect(conflict.ok).toBe(false);
    if (!conflict.ok) expect(conflict.code).toBe('MIXED_ADDRESS_FAMILY');
  });

  it('rejects overly broad CIDRs and >256 expanded hosts', () => {
    for (const target of ['10.0.0.0/23', '10.0.0.0/8', '2001:db8::/119', '::/64']) {
      const res = validateTargets([target]);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe('TARGET_LIMIT_EXCEEDED');
    }

    const overflow = validateTargets(['192.168.1.0/24', '192.168.2.1']);
    expect(overflow.ok).toBe(false);
    if (!overflow.ok) expect(overflow.code).toBe('TARGET_LIMIT_EXCEEDED');
  });

  it('rejects zone IDs, alternate IPv4 encodings, octet ranges, leading dashes, Unicode dashes, and forbidden chars', () => {
    const badTargets = [
      '',
      'fe80::1%eth0',
      '2130706433',
      '0x7f000001',
      '0x7f.0.0.1',
      '0177.0.0.1',
      '127.0.0.01',
      '127.1',
      '127.0.1',
      '10.0.0.1-50',
      '10.0.1-5.1',
      '10.0.0.*',
      '10.0.0.1,10.0.0.2',
      '10.0.0.1;id',
      '10.0.0.1 10.0.0.2',
      ' 10.0.0.1',
      '10.0.0.1 ',
      '-sC',
      '--script=vuln',
      '\u2010sS',
      '\u2013oX',
      '\u2014traceroute',
      '\u0096foo',
      '\u0097bar',
      '192.168.1.0/08',
      '192.168.1.0/33',
      '2001:db8::/129',
      'a'.repeat(254),
      '-bad.example.com',
      'bad-.example.com',
      '999.999.999.999',
    ];

    for (const target of badTargets) {
      const res = validateTargets([target]);
      expect(res.ok, `expected "${target}" to be rejected`).toBe(false);
      if (!res.ok) expect(res.code).toBe('INVALID_TARGET');
    }
  });
});
