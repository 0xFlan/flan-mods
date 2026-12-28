"""rs-archive host-side archive skeleton for RetailStack (PPSA01547 01.003.001).

Host only. Never opens a console connection, never uploads, never writes to
stock game files. All tests use synthetic, clearly test-only fixtures.

Real PS5 RPF9 TOC crypto (white-box) is NOT implemented here. Real archive
reads refuse until gate I0 supplies the user's own files and a reviewed
cipher implementation is added.
"""

__version__ = "0.1.0"
