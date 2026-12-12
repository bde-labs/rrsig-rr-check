import base64
import contextlib
import importlib
import io
import subprocess
import sys
import unittest
from pathlib import Path

from rrsig_rr_check import cli

ROOT = Path(__file__).resolve().parent.parent
SIG = base64.b64encode(bytes([0x11]) * 64).decode()
HEAD = 'A 15 3 3600 20300101000000 20200101000000 1234 zone.test.'
CLEAN = ('type 1 A\nalgorithm 15 ED25519\nlabels 3\nttl 3600\n'
         'expiration date 20300101000000\ninception date 20200101000000\n'
         'key-tag 1234\nsigner zone.test.\nsignature-octets 64\n')


def line(head=HEAD, size=64):
    return (head + ' ' + base64.b64encode(bytes([0x11]) * size).decode() + '\n').encode()


class CheckerTests(unittest.TestCase):
    def result(self, data):
        return cli.evaluate_bytes(data)

    def only(self, data, message):
        self.assertEqual(self.result(data), (1, 'error ' + message + '\n', ''))

    def test_clean_sample(self):
        self.assertEqual(self.result((ROOT / 'samples/clean-rrsig.txt').read_bytes()), (0, CLEAN, ''))

    def test_bad_sample(self):
        expected = CLEAN.replace('octets 64', 'octets 63') + 'error bad-signature-length\n'
        self.assertEqual(self.result((ROOT / 'samples/bad-rrsig.txt').read_bytes()), (1, expected, ''))

    def test_crlf_and_prefix_case(self):
        for data in [b'RRSIG ' + line()[:-1] + b'\r\n', b'rrsig ' + line()]:
            self.assertEqual(self.result(data), (0, CLEAN, ''))

    def test_covered_type_is_rrsig(self):
        expected = CLEAN.replace('type 1 A', 'type 46 RRSIG')
        for prefix in ('RRSIG ', 'RRSIG RRSIG '):
            self.assertEqual(self.result((prefix + HEAD[2:] + ' ' + SIG).encode()), (0, expected, ''))

    def test_feb31_and_no_compare(self):
        for head, expected in [(HEAD.replace('20300101', '20300231'), '20300231000000'), (HEAD.replace('20300101000000 20200101000000', '0 4294967295'), 'inception seconds 4294967295')]:
            code, out, _ = self.result(line(head))
            self.assertEqual(code, 0)
            self.assertIn(expected, out)

    def test_leading_zeros(self):
        code, out, _ = self.result(line('A 015 000 0000000000 0000000000 0000000001 00000 zone.test.'))
        self.assertEqual(code, 0)
        for text in ('algorithm 15 ED25519', 'labels 0', 'ttl 0', 'expiration seconds 0', 'inception seconds 1', 'key-tag 0'):
            self.assertIn(text + '\n', out)

    def test_type_zero_and_65535(self):
        for n in (0, 65535):
            code, out, _ = self.result(line(HEAD.replace('A ', f'TYPE{n} ', 1)))
            self.assertEqual(code, 1)
            self.assertTrue(out.startswith(f'type {n} reserved\n'))
            self.assertTrue(out.endswith('error bad-type\n'))

    def test_private_and_unknown_type(self):
        for n, finding in [(65280, 'private-type'), (71, 'unknown-type')]:
            code, out, _ = self.result(line(HEAD.replace('A ', f'TYPE{n} ', 1)))
            self.assertEqual(code, 0)
            self.assertTrue(out.endswith('info ' + finding + '\n'))

    def test_star_and_type_alias(self):
        self.assertTrue(self.result(line(HEAD.replace('A ', '* ', 1)))[1].startswith('type 255 *\n'))
        self.assertEqual(self.result(line(HEAD.replace('A ', 'TYPE00001 ', 1))), (0, CLEAN, ''))

    def test_bad_type_shapes(self):
        for s in ('', 'a', 'type1', 'TYPE65536'):
            self.only(s.encode(), 'bad-type')

    def test_unknown_mnemonic_shapes(self):
        for s in ('ECC', 'ed25519', '256', '+1'):
            self.only(('A ' + s).encode(), 'unknown-mnemonic')

    def test_bad_labels_ttl_time_tag(self):
        for s, err in [('A 15 256', 'bad-labels'), ('A 15 3 4294967296', 'bad-ttl'), ('A 15 3 3600 00000101000000', 'bad-time'), ('A 15 3 3600 10000000000', 'bad-time'), ('A 15 3 3600 0 0 65536', 'bad-key-tag')]:
            self.only(s.encode(), err)

    def test_bad_signer_shapes(self):
        for signer in ('_zone.test', 'zone..test', '-zone.test', 'x' * 64, '.'.join(['x' * 63] * 4)):
            self.only(line(HEAD.replace('zone.test.', signer)), 'bad-signer')

    def test_root_signer(self):
        self.assertEqual(self.result(line(HEAD.replace('zone.test.', '.'))), (0, CLEAN.replace('signer zone.test.', 'signer .'), ''))

    def test_bad_signature_shapes(self):
        for sig in ('AA', 'AB==', '====', '()'):
            self.only((HEAD + ' ' + sig).encode(), 'bad-signature')

    def test_must_not_sign(self):
        for alg in ('1', '3', '5', '6', '7', '12', 'RSAMD5', 'DSA', 'RSASHA1', 'DSA-NSEC3-SHA1', 'RSASHA1-NSEC3-SHA1', 'ECC-GOST'):
            code, out, _ = self.result(line(HEAD.replace(' 15 ', ' ' + alg + ' '), 8))
            self.assertEqual(code, 1)
            self.assertTrue(out.endswith('error must-not-sign\n'))
            self.assertNotIn('signature-length', out)

    def test_not_zone_signing(self):
        for alg in ('0', '2', '252', 'DELETE', 'DH', 'INDIRECT'):
            code, out, _ = self.result(line(HEAD.replace(' 15 ', ' ' + alg + ' '), 8))
            self.assertEqual(code, 1)
            self.assertTrue(out.endswith('error not-zone-signing\n'))
            self.assertNotIn('signature-length', out)

    def test_reserved_algorithm(self):
        for alg in (4, 9, 11, 123, 251, 255):
            code, out, _ = self.result(line(HEAD.replace(' 15 ', f' {alg} ')))
            self.assertEqual(code, 1)
            self.assertIn(f'algorithm {alg} reserved\n', out)
            self.assertTrue(out.endswith('error reserved-algorithm\n'))

    def test_warning_10(self):
        code, out, _ = self.result(line(HEAD.replace(' 15 ', ' 10 '), 4))
        self.assertEqual(code, 0)
        self.assertIn('algorithm 10 RSASHA512\n', out)
        self.assertTrue(out.endswith('warning not-recommended-sign\ninfo unchecked-signature-length\n'))

    def test_unknown_and_private_algorithm(self):
        for alg, finding in [('20', 'unknown'), ('22', 'unknown'), ('24', 'unknown'), ('122', 'unknown'), ('PRIVATEDNS', 'private'), ('PRIVATEOID', 'private')]:
            code, out, _ = self.result(line(HEAD.replace(' 15 ', ' ' + alg + ' ')))
            self.assertEqual(code, 0)
            self.assertTrue(out.endswith(f'info {finding}-algorithm\ninfo unchecked-signature-length\n'))

    def test_unchecked_known_algorithms(self):
        for alg in ('8', '17', '18', '19', '23', 'RSASHA256', 'SM2SM3', 'MLDSA44', 'MTLMLDSA44', 'ECC-GOST12'):
            code, out, _ = self.result(line(HEAD.replace(' 15 ', ' ' + alg + ' '), 1))
            self.assertEqual(code, 0)
            self.assertEqual(out.splitlines()[9:], ['info unchecked-signature-length'])

    def test_length_13_and_14(self):
        for alg, good, bad in [(13, 64, 63), (14, 96, 64)]:
            for size, code in [(good, 0), (bad, 1)]:
                result, out, _ = self.result(line(HEAD.replace(' 15 ', f' {alg} '), size))
                self.assertEqual(result, code)
                self.assertEqual('error bad-signature-length\n' in out, bool(code))

    def test_length_15_and_16(self):
        for alg, size, code in [(15, 64, 0), (15, 63, 1), (16, 114, 0), (16, 113, 1)]:
            result, out, _ = self.result(line(HEAD.replace(' 15 ', f' {alg} '), size))
            self.assertEqual(result, code)
            self.assertEqual('error bad-signature-length\n' in out, bool(code))

    def test_type_finding_does_not_skip_length(self):
        _, out, _ = self.result(line(HEAD.replace('A 15', 'TYPE71 13'), 63))
        self.assertTrue(out.endswith('info unknown-type\nerror bad-signature-length\n'))
        _, out, _ = self.result(line(HEAD.replace('A 15', 'TYPE0 5'), 8))
        self.assertTrue(out.endswith('error bad-type\nerror must-not-sign\n'))

    def test_parentheses_and_spaces(self):
        self.assertEqual(self.result((HEAD + ' ( ' + SIG[:40] + ' \t' + SIG[40:] + ' )').encode()), (0, CLEAN, ''))

    def test_control_chars_are_bad_signature(self):
        for c in ('\v', '\f', '\u2028'):
            self.only((HEAD + ' ' + SIG + c).encode(), 'bad-signature')

    def test_extra_line(self):
        self.only(line() + b'\n', 'extra-line')

    def test_nul_and_non_utf8(self):
        for b in (b'\0', b'\xff'):
            self.only(line() + b, 'bad-encoding')

    def test_file_2048_and_2049(self):
        data = line()[:-1].ljust(2048, b' ')
        self.assertEqual(self.result(data), (0, CLEAN, ''))
        self.only(data + b' ', 'too-large')

    def test_stdout_omits_signature(self):
        _, out, _ = self.result((HEAD + ' TUFSS0VS').encode())
        self.assertNotIn('TUFSS0VS', out)

    def test_closed_maps(self):
        groups = {
            1: 'A NS MD MF CNAME SOA MB MG MR NULL WKS PTR HINFO MINFO MX TXT RP AFSDB X25 ISDN RT NSAP NSAP-PTR SIG KEY PX GPOS AAAA LOC NXT EID NIMLOC SRV ATMA NAPTR KX CERT A6 DNAME SINK OPT APL DS SSHFP IPSECKEY RRSIG NSEC DNSKEY DHCID NSEC3 NSEC3PARAM TLSA SMIMEA DELEGPARAM HIP NINFO RKEY TALINK CDS CDNSKEY OPENPGPKEY CSYNC ZONEMD SVCB HTTPS DSYNC HHIT BRID UNECE ISO',
            99: 'SPF UINFO UID GID UNSPEC NID L32 L64 LP EUI48 EUI64',
            128: 'NXNAME', 249: 'TKEY TSIG IXFR AXFR MAILB MAILA * URI CAA AVC DOA AMTRELAY RESINFO WALLET CLA IPN AIDISCA AIINDEX',
            32768: 'TA DLV', 61440: 'DELEG',
        }
        types = {name: start + i for start, names in groups.items() for i, name in enumerate(names.split())}
        algorithms = dict(zip('DELETE RSAMD5 DH DSA RSASHA1 DSA-NSEC3-SHA1 RSASHA1-NSEC3-SHA1 RSASHA256 RSASHA512 ECC-GOST ECDSAP256SHA256 ECDSAP384SHA384 ED25519 ED448 SM2SM3 MLDSA44 MTLMLDSA44 ECC-GOST12 INDIRECT PRIVATEDNS PRIVATEOID'.split(), (0, 1, 2, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16, 17, 18, 19, 23, 252, 253, 254)))
        self.assertEqual(cli.TYPES, types)
        self.assertEqual(cli.ALGORITHMS, algorithms)
        for name, n in types.items():
            self.assertEqual(cli.type_number(name), n)
            if name != '*':
                self.assertIsNone(cli.type_number(name.lower()))
        for name, n in algorithms.items():
            code, out, _ = self.result(line(HEAD.replace(' 15 ', ' ' + name + ' ')))
            self.assertIn(f'algorithm {n} {name}\n', out)
            self.only(('A ' + name.lower()).encode(), 'unknown-mnemonic')

    def invoke(self, args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_help(self):
        for arg in ('-h', '--help'):
            self.assertEqual(self.invoke([arg]), (0, 'usage: rrsig-rr-check <file>\n', ''))

    def test_usage_error_includes_newline_argument(self):
        for args in ([], ['a', 'b'], ['--unknown'], [''], ['-file'], ['x\ny'], ['x\ry'], ['x\0y']):
            self.assertEqual(self.invoke(args), (2, '', 'rrsig-rr-check: usage error\n'))

    def test_unreadable_missing_and_directory(self):
        for path in (str(ROOT / 'missing-file'), str(ROOT)):
            self.assertEqual(self.invoke([path]), (2, '', 'rrsig-rr-check: unreadable\n'))

    def test_both_module_entry_points(self):
        for module in ('rrsig_rr_check', 'rrsig_rr_check.cli'):
            for name, code, expected in [('clean', 0, CLEAN), ('bad', 1, CLEAN.replace('octets 64', 'octets 63') + 'error bad-signature-length\n')]:
                proc = subprocess.run([sys.executable, '-B', '-m', module, str(ROOT / 'samples' / (name + '-rrsig.txt'))], cwd=ROOT, capture_output=True)
                self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (code, expected.encode(), b''))

    def test_import_does_not_call_main(self):
        for module in ('rrsig_rr_check', 'rrsig_rr_check.cli'):
            proc = subprocess.run([sys.executable, '-B', '-c', 'import ' + module], cwd=ROOT, capture_output=True)
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, b'', b''))


if __name__ == '__main__':
    unittest.main()
