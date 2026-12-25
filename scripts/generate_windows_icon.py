"""Generate the Daniels AI Workshop icon without third-party dependencies.

The angular A, circuit terminals and foundation line form the app's geometric
workshop mark. All ICO sizes are independently rasterized with supersampling;
no fonts, external artwork, network access or random state are needed.
"""
from pathlib import Path
import math
import struct

SIZES = (16, 32, 48, 64, 128, 256)
SUPERSAMPLE = 4
NAVY = (16, 26, 45, 255)
CYAN = (69, 221, 225, 255)
PALE = (196, 247, 247, 255)
AMBER = (255, 186, 79, 255)


def rasterize(size):
    """Return top-down straight-alpha RGBA pixels."""
    width = size * SUPERSAMPLE
    scale = width / 256
    pixels = bytearray(width * width * 4)

    def put(x, y, color):
        offset = (y * width + x) * 4
        pixels[offset:offset + 4] = bytes(color)

    # Rounded navy tile, inset to preserve transparent corners on every shell.
    for y in range(width):
        py = (y + 0.5) / scale
        for x in range(width):
            px = (x + 0.5) / scale
            dx = max(42 - px, 0, px - 214)
            dy = max(42 - py, 0, py - 214)
            if 8 <= px <= 248 and 8 <= py <= 248 and dx * dx + dy * dy <= 34 ** 2:
                put(x, y, NAVY)

    def polygon(points, color):
        points = [(x * scale, y * scale) for x, y in points]
        for y in range(max(0, math.floor(min(p[1] for p in points))),
                       min(width, math.ceil(max(p[1] for p in points)))):
            intersections = []
            for i, (ax, ay) in enumerate(points):
                bx, by = points[(i + 1) % len(points)]
                if (ay <= y + 0.5 < by) or (by <= y + 0.5 < ay):
                    intersections.append(ax + (y + 0.5 - ay) * (bx - ax) / (by - ay))
            intersections.sort()
            for left, right in zip(intersections[::2], intersections[1::2]):
                for x in range(max(0, math.ceil(left - 0.5)), min(width, math.ceil(right - 0.5))):
                    put(x, y, color)

    def circle(cx, cy, radius, color):
        cx, cy, radius = cx * scale, cy * scale, radius * scale
        for y in range(max(0, math.floor(cy - radius)), min(width, math.ceil(cy + radius))):
            for x in range(max(0, math.floor(cx - radius)), min(width, math.ceil(cx + radius))):
                if (x + 0.5 - cx) ** 2 + (y + 0.5 - cy) ** 2 <= radius ** 2:
                    put(x, y, color)

    # Strong silhouette remains readable at 16 px. No tiny typography.
    polygon([(53, 177), (109, 57), (135, 57), (83, 177)], CYAN)
    polygon([(121, 57), (145, 57), (199, 177), (168, 177)], PALE)
    polygon([(91, 139), (164, 139), (175, 161), (81, 161)], CYAN)
    # Circuit terminals provide the AI cue; the amber base suggests a workbench.
    circle(68, 177, 11, CYAN)
    circle(184, 177, 11, PALE)
    polygon([(59, 202), (197, 202), (197, 216), (59, 216)], AMBER)

    result = bytearray()
    samples = SUPERSAMPLE ** 2
    for y in range(size):
        for x in range(size):
            alpha_sum = 0
            premultiplied = [0, 0, 0]
            for sy in range(SUPERSAMPLE):
                for sx in range(SUPERSAMPLE):
                    i = ((y * SUPERSAMPLE + sy) * width + x * SUPERSAMPLE + sx) * 4
                    alpha = pixels[i + 3]
                    alpha_sum += alpha
                    for channel in range(3):
                        premultiplied[channel] += pixels[i + channel] * alpha
            if alpha_sum:
                result.extend(round(value / alpha_sum) for value in premultiplied)
                result.append(round(alpha_sum / samples))
            else:
                result.extend((0, 0, 0, 0))
    return bytes(result)


def dib_image(size, rgba):
    """Windows ICO DIB: bottom-up BGRA bitmap followed by its 1-bit AND mask."""
    rows = bytearray()
    mask_stride = ((size + 31) // 32) * 4
    mask = bytearray(mask_stride * size)
    for bottom_y, y in enumerate(range(size - 1, -1, -1)):
        for x in range(size):
            offset = (y * size + x) * 4
            red, green, blue, alpha = rgba[offset:offset + 4]
            rows.extend((blue, green, red, alpha))
            if alpha == 0:
                mask[bottom_y * mask_stride + x // 8] |= 1 << (7 - x % 8)
    header = struct.pack('<IIIHHIIIIII', 40, size, size * 2, 1, 32, 0, len(rows), 0, 0, 0, 0)
    return header + rows + mask


def main():
    images = [(size, dib_image(size, rasterize(size))) for size in SIZES]
    offset = 6 + 16 * len(images)
    directory = bytearray(struct.pack('<HHH', 0, 1, len(images)))
    for size, data in images:
        dimension = 0 if size == 256 else size
        directory.extend(struct.pack('<BBBBHHII', dimension, dimension, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    output = Path(__file__).resolve().parent.parent / 'src-tauri/icons/icon.ico'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(directory + b''.join(data for _, data in images))
    print(f'Generated {output.name}: {", ".join(map(str, SIZES))} px ({output.stat().st_size} bytes)')


if __name__ == '__main__':
    main()
