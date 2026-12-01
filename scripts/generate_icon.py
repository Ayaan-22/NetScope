"""Generate the multi-resolution Windows .ico asset for NetScope."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ICON_PATH = ROOT / "assets" / "netscope.ico"
SIZES = (16, 32, 48, 64, 128, 256)

# Matches the dashboard favicon palette (#ccfb77 badge, #182315 scope mark)
BG_RGBA = (0xCC, 0xFB, 0x77, 0xFF)
FG_RGBA = (0x18, 0x23, 0x15, 0xFF)
TRANSPARENT = (0, 0, 0, 0)


def _encode_png(width: int, height: int, pixels: bytearray) -> bytes:
    """Encode an RGBA pixel buffer as a PNG image using stdlib zlib."""
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(pixels[start : start + stride])

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _in_rounded_rect(x: float, y: float, size: float, radius: float) -> bool:
    if x < 0 or y < 0 or x >= size or y >= size:
        return False
    cx = min(max(x, radius), size - radius)
    cy = min(max(y, radius), size - radius)
    dx = x - cx
    dy = y - cy
    return (dx * dx + dy * dy) <= (radius * radius)


def _render_icon_png(size: int) -> bytes:
    """Render the NetScope diamond-scope icon at *size* x *size* pixels."""
    pixels = bytearray(size * size * 4)
    radius = size * 0.25
    half = size / 2.0
    outer_r = size * 0.3125
    stroke_half = max(size * 0.036, 0.75)
    inner_r = size * 0.125

    for py in range(size):
        y = py + 0.5
        for px in range(size):
            x = px + 0.5
            if not _in_rounded_rect(x, y, float(size), radius):
                rgba = TRANSPARENT
            else:
                dist = abs(x - half) + abs(y - half)
                on_outer_ring = abs(dist - outer_r) <= stroke_half
                in_inner_diamond = dist <= inner_r
                rgba = FG_RGBA if (on_outer_ring or in_inner_diamond) else BG_RGBA
            offset = (py * size + px) * 4
            pixels[offset : offset + 4] = bytes(rgba)

    return _encode_png(size, size, pixels)


def build_ico(output_path: Path = ICON_PATH, sizes: tuple[int, ...] = SIZES) -> Path:
    """Write a multi-resolution PNG-in-ICO file to *output_path*."""
    images = [_render_icon_png(size) for size in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    directory = bytearray()
    offset = 6 + 16 * len(images)
    for size, data in zip(sizes, images, strict=True):
        dim = 0 if size >= 256 else size
        directory.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        offset += len(data)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(header + bytes(directory) + b"".join(images))
    return output_path


def main() -> None:
    path = build_ico()
    print(f"Generated {path}")


if __name__ == "__main__":
    main()
