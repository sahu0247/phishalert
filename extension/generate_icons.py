import os
import zlib
import struct

def generate_solid_png(width, height, color):
    """
    Generates a solid-color PNG byte array using pure Python standard libraries (zlib, struct).
    color: tuple of (R, G, B)
    """
    png_header = b'\x89PNG\r\n\x1a\n'
    
    # IHDR chunk
    # Width (4 bytes), Height (4 bytes), Bit depth (8-bit), Color type (2 = RGB), compression (0), filter (0), interlace (0)
    ihdr_data = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    ihdr_chunk = struct.pack('>I', 13) + b'IHDR' + ihdr_data + struct.pack('>I', zlib.crc32(b'IHDR' + ihdr_data))
    
    # Pixel data: scanline starts with a filter byte (0 = None) followed by width * RGB bytes
    pixel_row = b'\x00' + bytes(color) * width
    raw_pixels = pixel_row * height
    
    compressed_data = zlib.compress(raw_pixels)
    idat_chunk = struct.pack('>I', len(compressed_data)) + b'IDAT' + compressed_data + struct.pack('>I', zlib.crc32(b'IDAT' + compressed_data))
    
    iend_chunk = struct.pack('>I', 0) + b'IEND' + struct.pack('>I', zlib.crc32(b'IEND'))
    
    return png_header + ihdr_chunk + idat_chunk + iend_chunk

def create_shield_icon_with_pil(size, filepath):
    """
    Draws a beautiful security shield icon using Pillow.
    """
    from PIL import Image, ImageDraw
    
    # Create image with alpha channel
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Scale coordinates based on size
    center = size / 2
    r = size * 0.45
    
    # Draw dark blue/cyan shield outline
    # Shield shape points: top-left, top-right, bottom-center (curved points)
    # Let's approximate a shield shape
    padding = size * 0.1
    top_y = size * 0.15
    mid_y = size * 0.45
    bottom_y = size * 0.9
    
    shield_pts = [
        (center, top_y),                    # Top center dip
        (size - padding, top_y - padding/2),# Top right
        (size - padding, mid_y),            # Mid right
        (center, bottom_y),                 # Bottom point
        (padding, mid_y),                   # Mid left
        (padding, top_y - padding/2),       # Top left
    ]
    
    # Draw gradient or solid fill
    draw.polygon(shield_pts, fill=(0, 102, 255, 255), outline=(0, 210, 255, 255), width=max(1, int(size*0.06)))
    
    # Inner checkmark/lock
    # Draw checkmark
    # Start: (size*0.35, size*0.5), bend: (size*0.48, size*0.65), end: (size*0.7, size*0.35)
    chk_pts = [
        (size * 0.35, size * 0.5),
        (size * 0.48, size * 0.65),
        (size * 0.7, size * 0.35)
    ]
    draw.line(chk_pts, fill=(255, 255, 255, 255), width=max(2, int(size*0.08)), joint="round")
    
    img.save(filepath)

def main():
    icons_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icons")
    os.makedirs(icons_dir, exist_ok=True)
    
    sizes = [16, 48, 128]
    
    try:
        from PIL import Image, ImageDraw
        print("Pillow is installed. Generating high-quality security shield PNG assets...")
        for size in sizes:
            filepath = os.path.join(icons_dir, f"icon{size}.png")
            create_shield_icon_with_pil(size, filepath)
            print(f" Generated: {filepath}")
    except ImportError:
        print("Pillow (PIL) not installed. Falling back to generating solid security-blue PNG assets...")
        for size in sizes:
            filepath = os.path.join(icons_dir, f"icon{size}.png")
            # Draw primary security cyan: RGB (0, 210, 255)
            png_bytes = generate_solid_png(size, size, (0, 210, 255))
            with open(filepath, 'wb') as f:
                f.write(png_bytes)
            print(f" Generated fallback: {filepath}")
            
    print("Icon asset generation process finished successfully.")

if __name__ == "__main__":
    main()
