#!/usr/bin/env python3
"""Patch a libpcap source tree (1.7.x / 1.8.x) so that every packet read from a
savefile is handed to the callback in an exactly sized heap buffer.

Stock libpcap passes packets inside a buffer sized by the file's snapshot
length, so a dissector that reads past the end of a *short* packet reads stale
buffer bytes and AddressSanitizer stays silent. With this patch any read past
the captured length lands in an ASan redzone, which is what makes truncation
counterexamples observable. The change is applied identically to every program
version (V-, V+, candidates), so the differential stays fair.

    python3 patch_libpcap_exact.py <libpcap-src>/savefile.c
"""
import sys

path = sys.argv[1]
src = open(path).read()
old = "\t\t\t(*callback)(user, &h, data);\n"
if "cexval_exact" in src:
    print("already patched:", path)
    sys.exit(0)
if src.count(old) != 1:
    sys.exit(f"unexpected savefile.c layout ({src.count(old)} call sites): {path}")
new = ("\t\t\t{\n"
       "\t\t\t\t/* CEXVAL: hand every packet to the dissector in an exactly-sized\n"
       "\t\t\t\t * heap buffer so that any read past the captured length lands in an\n"
       "\t\t\t\t * ASan redzone, whatever the file's snapshot length is.\n"
       "\t\t\t\t * An empty packet is handed over as the end of a one-byte block\n"
       "\t\t\t\t * (ASan treats malloc(0) as one addressable byte), so even reading\n"
       "\t\t\t\t * its first byte is reported. */\n"
       "\t\t\t\tu_char *cexval_exact = (u_char *)malloc(h.caplen ? h.caplen : 1);\n"
       "\t\t\t\tif (cexval_exact != NULL) {\n"
       "\t\t\t\t\tmemcpy(cexval_exact, data, h.caplen);\n"
       "\t\t\t\t\t(*callback)(user, &h, h.caplen ? cexval_exact : cexval_exact + 1);\n"
       "\t\t\t\t\tfree(cexval_exact);\n"
       "\t\t\t\t} else\n"
       "\t\t\t\t\t(*callback)(user, &h, data);\n"
       "\t\t\t}\n")
src = src.replace(old, new)
if "#include <string.h>" not in src:
    src = src.replace("#include <stdio.h>", "#include <stdio.h>\n#include <string.h>", 1)
open(path, "w").write(src)
print("patched:", path)
