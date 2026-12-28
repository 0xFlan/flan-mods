"""rs-pcmod: host-side converter for PC mods to the rs-pcmod/1 package format.

The tool reads Windows x64 mod folders, validates PE32+ images, and writes one
deterministic package for the PCM runtime. It never executes input code.
"""

__version__ = "0.1.0"
