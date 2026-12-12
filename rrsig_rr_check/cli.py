import base64
import sys

_TYPE_GROUPS = {
    1: 'A NS MD MF CNAME SOA MB MG MR NULL WKS PTR HINFO MINFO MX TXT RP AFSDB X25 ISDN RT NSAP NSAP-PTR SIG KEY PX GPOS AAAA LOC NXT EID NIMLOC SRV ATMA NAPTR KX CERT A6 DNAME SINK OPT APL DS SSHFP IPSECKEY RRSIG NSEC DNSKEY DHCID NSEC3 NSEC3PARAM TLSA SMIMEA DELEGPARAM HIP NINFO RKEY TALINK CDS CDNSKEY OPENPGPKEY CSYNC ZONEMD SVCB HTTPS DSYNC HHIT BRID UNECE ISO',
    99: 'SPF UINFO UID GID UNSPEC NID L32 L64 LP EUI48 EUI64',
    128: 'NXNAME', 249: 'TKEY TSIG IXFR AXFR MAILB MAILA * URI CAA AVC DOA AMTRELAY RESINFO WALLET CLA IPN AIDISCA AIINDEX',
    32768: 'TA DLV', 61440: 'DELEG',
}
TYPES = {name: start + offset for start, names in _TYPE_GROUPS.items()
         for offset, name in enumerate(names.split())}
ALGORITHMS = dict(zip(
    'DELETE RSAMD5 DH DSA RSASHA1 DSA-NSEC3-SHA1 RSASHA1-NSEC3-SHA1 RSASHA256 RSASHA512 ECC-GOST ECDSAP256SHA256 ECDSAP384SHA384 ED25519 ED448 SM2SM3 MLDSA44 MTLMLDSA44 ECC-GOST12 INDIRECT PRIVATEDNS PRIVATEOID'.split(),
    (0, 1, 2, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16, 17, 18, 19, 23, 252, 253, 254)))
TYPE_NAMES = {number: name for name, number in TYPES.items()}
ALGORITHM_NAMES = {number: name for name, number in ALGORITHMS.items()}


def ascii_fold(value):
    return ''.join(chr(ord(c) + 32) if 'A' <= c <= 'Z' else c for c in value)


def number(token, width, maximum):
    if not 1 <= len(token) <= width or any(c < '0' or c > '9' for c in token):
        return None
    value = int(token)
    return value if value <= maximum else None


def type_number(token):
    if token in TYPES:
        return TYPES[token]
    if token.startswith('TYPE'):
        return number(token[4:], 5, 65535)
    return None


def time_value(token):
    if len(token) == 14 and all('0' <= c <= '9' for c in token):
        parts = (token[:4], token[4:6], token[6:8], token[8:10], token[10:12], token[12:])
        values = [int(part) for part in parts]
        if all(low <= value <= high for value, (low, high) in zip(values, ((1, 9999), (1, 12), (1, 31), (0, 23), (0, 59), (0, 59)))):
            return 'date ' + token
        return None
    value = number(token, 10, 4294967295)
    return None if value is None else 'seconds ' + str(value)


def valid_signer(token):
    if token == '.':
        return True
    if not token or any(not ('A' <= c <= 'Z' or 'a' <= c <= 'z' or '0' <= c <= '9' or c in '-.') for c in token):
        return False
    labels = token[:-1].split('.') if token.endswith('.') else token.split('.')
    return (all(1 <= len(label) <= 63 and label[0] != '-' and label[-1] != '-' for label in labels)
            and sum(len(label) + 1 for label in labels) + 1 <= 255)


def signature_length(field):
    field = field.strip(' \t')
    if field.startswith('(') and field.endswith(')') and field.count('(') == 1 and field.count(')') == 1:
        field = field[1:-1].strip(' \t')
    field = field.replace(' ', '').replace('\t', '')
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    if not field or len(field) % 4 or any(c not in alphabet + '=' for c in field):
        return None
    padding = len(field) - len(field.rstrip('='))
    if padding > 2 or '=' in field[:len(field) - padding]:
        return None
    try:
        decoded = base64.b64decode(field)
    except (ValueError, base64.binascii.Error):
        return None
    if not decoded or base64.b64encode(decoded).decode('ascii') != field:
        return None
    return len(decoded)


def error(name):
    return 1, 'error ' + name + '\n', ''


def evaluate_bytes(data):
    if len(data) > 2048:
        return error('too-large')
    if b'\0' in data:
        return error('bad-encoding')
    try:
        line = data.decode('utf-8')
    except UnicodeDecodeError:
        return error('bad-encoding')
    if line.endswith('\r\n'):
        line = line[:-2]
    elif line.endswith(('\r', '\n')):
        line = line[:-1]
    if '\r' in line or '\n' in line:
        return error('extra-line')
    # Splitting only on ASCII horizontal whitespace preserves all other characters.
    tokens = []
    rest = line.lstrip(' \t')
    for unused in range(9):
        if not rest:
            break
        end = 0
        while end < len(rest) and rest[end] not in ' \t':
            end += 1
        tokens.append(rest[:end])
        rest = rest[end:].lstrip(' \t')
    if len(tokens) >= 2 and ascii_fold(tokens[0]) == 'rrsig' and type_number(tokens[1]) is not None:
        tokens.pop(0)
    # The signature can contain spaces, so recover the remainder after eight fields.
    if len(tokens) > 8:
        rest = tokens[8] + (' ' + rest if rest else '')
        tokens = tokens[:8]
    def token(index):
        return tokens[index] if index < len(tokens) else ''
    covered = type_number(token(0))
    if covered is None:
        return error('bad-type')
    algorithm = ALGORITHMS.get(token(1))
    if algorithm is None:
        algorithm = number(token(1), 3, 255)
    if algorithm is None:
        return error('unknown-mnemonic')
    labels = number(token(2), 3, 255)
    if labels is None:
        return error('bad-labels')
    ttl = number(token(3), 10, 4294967295)
    if ttl is None:
        return error('bad-ttl')
    expiration = time_value(token(4))
    if expiration is None:
        return error('bad-time')
    inception = time_value(token(5))
    if inception is None:
        return error('bad-time')
    tag = number(token(6), 5, 65535)
    if tag is None:
        return error('bad-key-tag')
    signer = token(7)
    if not valid_signer(signer):
        return error('bad-signer')
    length = signature_length(rest)
    if length is None:
        return error('bad-signature')
    type_name = TYPE_NAMES.get(covered, 'reserved' if covered in (0, 65535) else 'private' if 65280 <= covered <= 65534 else 'unassigned')
    alg_name = ALGORITHM_NAMES.get(algorithm, 'reserved' if algorithm in (4, 9, 11, 255) or 123 <= algorithm <= 251 else 'unassigned')
    lines = [f'type {covered} {type_name}', f'algorithm {algorithm} {alg_name}', f'labels {labels}', f'ttl {ttl}', f'expiration {expiration}', f'inception {inception}', f'key-tag {tag}', f'signer {signer}', f'signature-octets {length}']
    if covered in (0, 65535):
        lines.append('error bad-type')
    elif 65280 <= covered <= 65534:
        lines.append('info private-type')
    elif covered not in TYPE_NAMES:
        lines.append('info unknown-type')
    status_error = False
    if algorithm in (1, 3, 5, 6, 7, 12):
        lines.append('error must-not-sign')
        status_error = True
    elif algorithm in (0, 2, 252):
        lines.append('error not-zone-signing')
        status_error = True
    elif alg_name == 'reserved':
        lines.append('error reserved-algorithm')
        status_error = True
    elif algorithm == 10:
        lines.append('warning not-recommended-sign')
    elif alg_name == 'unassigned':
        lines.append('info unknown-algorithm')
    elif algorithm in (253, 254):
        lines.append('info private-algorithm')
    if not status_error:
        sizes = {13: 64, 14: 96, 15: 64, 16: 114}
        if algorithm not in sizes:
            lines.append('info unchecked-signature-length')
        elif length != sizes[algorithm]:
            lines.append('error bad-signature-length')
    return int(any(line.startswith('error ') for line in lines)), '\n'.join(lines) + '\n', ''


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) == 1 and argv[0] in ('-h', '--help'):
        sys.stdout.write('usage: rrsig-rr-check <file>\n')
        return 0
    if len(argv) != 1 or not argv[0] or argv[0].startswith('-') or any(c in argv[0] for c in '\n\r\0'):
        sys.stderr.write('rrsig-rr-check: usage error\n')
        return 2
    try:
        with open(argv[0], 'rb') as stream:
            data = stream.read(2049)
    except (OSError, ValueError):
        sys.stderr.write('rrsig-rr-check: unreadable\n')
        return 2
    code, stdout, stderr = evaluate_bytes(data)
    sys.stdout.write(stdout)
    sys.stderr.write(stderr)
    return code


if __name__ == '__main__':
    sys.exit(main())
