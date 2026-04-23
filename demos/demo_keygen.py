#!/usr/bin/env python

# Copyright (C) 2010 Sofian Brabez <sbz@6dev.net>
#
# This file is part of paramiko.
#
# Paramiko is free software; you can redistribute it and/or modify it under the
# terms of the GNU Lesser General Public License as published by the Free
# Software Foundation; either version 2.1 of the License, or (at your option)
# any later version.
#
# Paramiko is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with Paramiko; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301 USA.

import sys

from optparse import OptionParser

from paramiko import RSAKey, ECDSAKey, Ed25519Key
from paramiko.ssh_exception import SSHException

usage = """
%prog [-v] [-b bits] -t type [-N new_passphrase] [-f output_keyfile]"""

default_values = {
    "ktype": "rsa",
    "bits": 2048,
    "filename": "output",
    "comment": "",
}

key_dispatch_table = {
    "rsa": RSAKey,
    "ecdsa": ECDSAKey,
    "ed25519": Ed25519Key,
}

# Valid bit sizes for each key type
key_valid_bits = {
    "rsa": [1024, 2048, 3072, 4096],
    "ecdsa": [256, 384, 521],
    "ed25519": [256],
}


def progress(arg=None):

    if not arg:
        sys.stdout.write("0%\x08\x08\x08 ")
        sys.stdout.flush()
    elif arg[0] == "p":
        sys.stdout.write("25%\x08\x08\x08\x08 ")
        sys.stdout.flush()
    elif arg[0] == "h":
        sys.stdout.write("50%\x08\x08\x08\x08 ")
        sys.stdout.flush()
    elif arg[0] == "x":
        sys.stdout.write("75%\x08\x08\x08\x08 ")
        sys.stdout.flush()


def generate_key(ktype, bits, pfunc=None):
    """
    Generate a key pair of the specified type and bit size.

    Uses the appropriate paramiko key class from the dispatch table.
    Ed25519 keys ignore the bits parameter as they are always 256-bit.
    ECDSA keys map bits to the appropriate NIST curve.
    """
    key_class = key_dispatch_table[ktype]

    if ktype == "ed25519":
        raise SSHException(
            "Ed25519 key generation is not supported in this demo"
        )
    elif ktype == "ecdsa":
        prv = key_class.generate(bits=bits, progress_func=pfunc)
    else:
        prv = key_class.generate(bits=bits, progress_func=pfunc)

    return prv


if __name__ == "__main__":

    phrase = None
    pfunc = None

    parser = OptionParser(usage=usage)
    parser.add_option(
        "-t",
        "--type",
        type="string",
        dest="ktype",
        help="Specify type of key to create (rsa, ecdsa, ed25519)",
        metavar="ktype",
        default=default_values["ktype"],
    )
    parser.add_option(
        "-b",
        "--bits",
        type="int",
        dest="bits",
        help="Number of bits in the key to create",
        metavar="bits",
        default=default_values["bits"],
    )
    parser.add_option(
        "-N",
        "--new-passphrase",
        dest="newphrase",
        help="Provide new passphrase",
        metavar="phrase",
    )
    parser.add_option(
        "-P",
        "--old-passphrase",
        dest="oldphrase",
        help="Provide old passphrase",
        metavar="phrase",
    )
    parser.add_option(
        "-f",
        "--filename",
        type="string",
        dest="filename",
        help="Filename of the key file",
        metavar="filename",
        default=default_values["filename"],
    )
    parser.add_option(
        "-q", "--quiet", default=False, action="store_false", help="Quiet"
    )
    parser.add_option(
        "-v", "--verbose", default=False, action="store_true", help="Verbose"
    )
    parser.add_option(
        "-C",
        "--comment",
        type="string",
        dest="comment",
        help="Provide a new comment",
        metavar="comment",
        default=default_values["comment"],
    )
    parser.add_option(
        "-E",
        "--fingerprint-hash",
        type="string",
        dest="hash_alg",
        help="Fingerprint hash algorithm (md5 or sha256)",
        metavar="hash_alg",
        default="sha256",
    )

    (options, args) = parser.parse_args()

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)

    for o in list(default_values.keys()):
        globals()[o] = getattr(options, o, default_values[o.lower()])

    if options.newphrase:
        phrase = getattr(options, "newphrase")

    if options.verbose:
        pfunc = progress
        sys.stdout.write(
            "Generating priv/pub %s %d bits key pair (%s/%s.pub)..."
            % (ktype, bits, filename, filename)
        )
        sys.stdout.flush()

    if ktype not in key_dispatch_table:
        raise SSHException(
            "Unknown %s algorithm to generate keys pair" % ktype
        )

    # generating private key
    prv = generate_key(ktype, bits, pfunc)
    prv.write_private_key_file(filename, password=phrase)

    # generating public key
    pub = key_dispatch_table[ktype](filename=filename, password=phrase)
    with open("%s.pub" % filename, "w") as f:
        f.write("%s %s" % (pub.get_name(), pub.get_base64()))
        if options.comment:
            f.write(" %s" % comment)

    if options.verbose:
        print("done.")

    hash_alg = getattr(options, "hash_alg", "sha256").lower()
    print(
        "Fingerprint: %d %s %s.pub (%s)"
        % (
            bits,
            pub.format_fingerprint(hash_alg),
            filename,
            ktype.upper(),
        )
    )
