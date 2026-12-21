"""Draws the OpenAV icon (green shield with a white check mark) as a 1024x1024 PNG.
Standard library only; 2x2 supersampling for smooth edges."""
import math
import struct
import sys
import zlib

SIZE = 1024
GREEN = (15, 157, 88)
WHITE = (255, 255, 255)


def in_shield(x, y):
    half_width = 0.34
    dx = (x - 0.5) / half_width
    if abs(dx) > 1 or y < 0.10:
        return False
    # Slightly curved top edge, straight sides, elliptical bottom ending in a point.
    top = 0.10 + 0.035 * (1 - dx * dx)
    bottom = 0.52 + 0.40 * math.sqrt(max(0.0, 1 - abs(dx) ** 1.6))
    return top <= y <= bottom


def distance_to_segment(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * vx + (py - ay) * vy) / (vx * vx + vy * vy)))
    return math.hypot(px - (ax + t * vx), py - (ay + t * vy))


def in_check(x, y):
    width = 0.075
    a, b, c = (0.335, 0.50), (0.455, 0.625), (0.67, 0.385)
    return min(
        distance_to_segment(x, y, *a, *b),
        distance_to_segment(x, y, *b, *c),
    ) < width / 2


def pixel(px, py):
    samples = [(0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75)]
    coverage = 0
    red = green = blue = 0
    for sx, sy in samples:
        x, y = (px + sx) / SIZE, (py + sy) / SIZE
        if not in_shield(x, y):
            continue
        color = WHITE if in_check(x, y) else GREEN
        coverage += 1
        red += color[0]
        green += color[1]
        blue += color[2]
    if coverage == 0:
        return (0, 0, 0, 0)
    return (red // coverage, green // coverage, blue // coverage, 255 * coverage // len(samples))


def write_png(path):
    rows = bytearray()
    for py in range(SIZE):
        rows.append(0)  # filter: none
        for px in range(SIZE):
            rows.extend(pixel(px, py))

    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    header = struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0)  # 8-bit RGBA
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + chunk(b"IEND", b"")
    with open(path, "wb") as handle:
        handle.write(png)


if __name__ == "__main__":
    write_png(sys.argv[1])
