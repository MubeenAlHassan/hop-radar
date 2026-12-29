import { describe, expect, it } from 'vitest';
import { canonicalizeIp, matchesCidr, parseCidr } from '../src/cidr.js';

describe('cidr utilities', () => {
  describe('canonicalizeIp', () => {
    it('canonicalizes valid IPv4 addresses and trims whitespace', () => {
      expect(canonicalizeIp(' 192.168.1.10 ')).toEqual({ ip: '192.168.1.10', family: 'ipv4' });
      expect(canonicalizeIp('127.0.0.1')).toEqual({ ip: '127.0.0.1', family: 'ipv4' });
    });

    it('rejects invalid IPv4 addresses', () => {
      expect(canonicalizeIp('256.1.1.1')).toBeNull();
      expect(canonicalizeIp('192.168.01.1')).toBeNull();
      expect(canonicalizeIp('192.168.1')).toBeNull();
      expect(canonicalizeIp('')).toBeNull();
      expect(canonicalizeIp('not-an-ip')).toBeNull();
    });

    it('canonicalizes IPv6 addresses to RFC 5952 lowercase compressed form', () => {
      expect(canonicalizeIp('2001:0DB8:0000:0000:0000:0000:0000:0042')).toEqual({
        ip: '2001:db8::42',
        family: 'ipv6',
      });
      expect(canonicalizeIp('FE80:0000:0000:0000:0000:0000:0000:0001')).toEqual({
        ip: 'fe80::1',
        family: 'ipv6',
      });
      expect(canonicalizeIp('0:0:0:0:0:0:0:1')).toEqual({ ip: '::1', family: 'ipv6' });
    });

    it('preserves IPv6 zone IDs verbatim', () => {
      expect(canonicalizeIp('FE80:0000:0000:0000::0001%Eth0')).toEqual({
        ip: 'fe80::1%Eth0',
        family: 'ipv6',
      });
      expect(canonicalizeIp('fe80::1%')).toBeNull();
    });
  });

  describe('parseCidr & matchesCidr', () => {
    it('parses IPv4 CIDRs and bare IPv4 addresses', () => {
      const subnet = parseCidr('192.168.1.42/24');
      expect(subnet.ok).toBe(true);
      if (!subnet.ok) return;
      expect(subnet.cidr.normalized).toBe('192.168.1.42/24');
      expect(matchesCidr('192.168.1.1', subnet.cidr)).toBe(true);
      expect(matchesCidr('192.168.2.1', subnet.cidr)).toBe(false);
      expect(matchesCidr('2001:db8::1', subnet.cidr)).toBe(false);
      expect(matchesCidr(null, subnet.cidr)).toBe(false);

      const bare = parseCidr('10.0.0.5');
      expect(bare.ok).toBe(true);
      if (!bare.ok) return;
      expect(bare.cidr.prefix).toBe(32);
      expect(matchesCidr('10.0.0.5', bare.cidr)).toBe(true);
      expect(matchesCidr('10.0.0.6', bare.cidr)).toBe(false);
    });

    it('parses IPv6 CIDRs and bare IPv6 addresses', () => {
      const subnet = parseCidr('2001:0DB8::/32');
      expect(subnet.ok).toBe(true);
      if (!subnet.ok) return;
      expect(subnet.cidr.normalized).toBe('2001:db8::/32');
      expect(matchesCidr('2001:db8::42', subnet.cidr)).toBe(true);
      expect(matchesCidr('2001:db8:abcd::1%eth0', subnet.cidr)).toBe(true);
      expect(matchesCidr('2001:db9::1', subnet.cidr)).toBe(false);
      expect(matchesCidr('192.0.2.1', subnet.cidr)).toBe(false);
    });

    it('rejects malformed CIDRs', () => {
      expect(parseCidr('').ok).toBe(false);
      expect(parseCidr('192.168.1.0/33').ok).toBe(false);
      expect(parseCidr('2001:db8::/129').ok).toBe(false);
      expect(parseCidr('192.168.1.0/24/16').ok).toBe(false);
      expect(parseCidr('invalid/24').ok).toBe(false);
    });
  });
});
