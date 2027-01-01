"""Pinned, read-only macOS 26.5 recovery inputs for the XNU 12377 comparison."""

BUILD = "25F71"
VERSION = "26.5"
XNU = "12377.121.6"
URL = (
    "https://updates.cdn-apple.com/2026SpringFCS/fullrestores/122-58869/"
    "DFB1CEEF-5619-4591-9924-E20DB2C8FED0/UniversalMac_26.5_25F71_Restore.ipsw"
)
SIZE = 19769944180
MANIFEST = "74596dc7cb7be9a4b816f61c339ba540c73eacd0f82459caaf8bb2f9be15632b"

# Device class, chip, board, IM4P member size, decoded SHA-256.
# mac13g also matches macOS-ForSheng 4ec9620 config/macos26.json.
CACHES = {
    "mac13g": (
        "j313ap",
        0x8103,
        0x26,
        31175839,
        "19ae26f46899eb893052436482ac7a7cbf3bbb2b7b0c46b964a849c14442d137",
    ),
    "mac17j": (
        "j714cap",
        0x6050,
        0x0A,
        30281043,
        "13126512671bf90283b9c25c2f8713cb83d6336535d563b046f48bebf179c7c7",
    ),
    "vma2": (
        "vma2macosap",
        0xFE00,
        0x20,
        22335140,
        "9fcf2b2caaf39798f49929139013242b41256abc8b6960bd07ce999497833e73",
    ),
}
