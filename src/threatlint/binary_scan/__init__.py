"""Static analysis of one compiled binary: missing hardening, risky imports, secrets and old components.

The file is only parsed, with the standard library. It is never run, loaded, written to disk or passed to
another program, and every count, offset and size it states is checked before it is used.

- ``formats``: which kind of file the bytes are (ELF, PE, Mach-O, universal Mach-O, ZIP-based container).
- ``elf`` / ``pe`` / ``macho``: bounded readers that turn one file into plain facts.
- ``strings``: the printable strings, and the secrets, endpoints and component versions in them.
- ``archive``: the binaries inside a ZIP-based container, read in memory and never extracted.
- ``checks``: facts to findings and the hardening table.
- ``scan``: the result envelope for a file in memory or on disk.
- ``limits``: every bound, and the error a file that cannot be analysed raises.

Import from the modules: ``from threatlint.binary_scan.scan import scan_bytes, scan_file, BinaryError``.
The package itself imports nothing, so that naming its command costs no start-up time.
"""
