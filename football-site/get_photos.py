"""Скачивает настоящие фото с Unsplash (бесплатная лицензия, можно использовать на сайте)
и подгоняет их под точные размеры блоков сайта.

Запуск (нужен интернет):
    pip install pillow requests
    python get_photos.py

Фото сохраняются в static/img/ поверх рисованных заглушек. Старые файлы
переносятся в static/img/_old/, чтобы ничего не потерять.
Лицензия Unsplash: https://unsplash.com/license (подпись автора не обязательна, но приятна).
"""
import io
import os
import shutil
import sys

try:
    import requests
    from PIL import Image, ImageOps
except ImportError:
    sys.exit("Сначала установите: pip install pillow requests")

HERE = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.join(HERE, "static", "img")

# файл на сайте: (id фото на Unsplash, ширина, высота, фокус по горизонтали 0..1, фокус по вертикали 0..1, автор)
PHOTOS = {
    # 4 вертикальные колонки первого экрана
    "hero-1.jpg": ("t5ny_JdGxJc", 900, 1500, 0.45, 0.6, "Nigel Msipa"),       # мяч под бутсой
    "hero-2.jpg": ("otYC4eoGJGg", 900, 1500, 0.45, 0.5, "Unsplash"),          # мальчик бьёт по мячу
    "hero-3.jpg": ("R5eoT-c-jkY", 900, 1500, 0.55, 0.5, "Baylee Gramling"),   # юный вратарь
    "hero-4.jpg": ("9S3h3wiL53U", 900, 1500, 0.62, 0.5, "Unsplash"),          # мяч у угловой линии
    # слайдер «как проходит отбор»
    "gallery-1.jpg": ("eEhOyEtBGMQ", 1600, 1067, 0.5, 0.5, "Unsplash"),       # дети с мячами
    "gallery-2.jpg": ("otYC4eoGJGg", 1600, 1067, 0.5, 0.5, "Unsplash"),       # удар по мячу
    "gallery-3.jpg": ("ALv-6qS5bis", 1600, 1067, 0.5, 0.6, "Nigel Msipa"),    # дриблинг между фишками
    "gallery-4.jpg": ("R5eoT-c-jkY", 1600, 1067, 0.5, 0.45, "Baylee Gramling"),  # вратарь
    "gallery-5.jpg": ("jY_knL-TVvA", 1600, 1067, 0.5, 0.5, "Unsplash"),       # работа с мячом
}

HEADERS = {"User-Agent": "Mozilla/5.0 (site photo setup script)"}


def fetch(photo_id, cache={}):
    if photo_id in cache:
        return cache[photo_id]
    url = f"https://unsplash.com/photos/{photo_id}/download?force=true"
    r = requests.get(url, headers=HEADERS, timeout=60, allow_redirects=True)
    r.raise_for_status()
    im = ImageOps.exif_transpose(Image.open(io.BytesIO(r.content))).convert("RGB")
    cache[photo_id] = im
    return im


def crop_to(im, w, h, fx, fy):
    """Обрезка без искажений под нужные пропорции с учётом главного объекта."""
    sw, sh = im.size
    scale = max(w / sw, h / sh)
    nw, nh = round(sw * scale), round(sh * scale)
    im = im.resize((nw, nh), Image.LANCZOS)
    left = min(max(round(nw * fx - w / 2), 0), nw - w)
    top = min(max(round(nh * fy - h / 2), 0), nh - h)
    return im.crop((left, top, left + w, top + h))


def main():
    old = os.path.join(IMG, "_old")
    os.makedirs(old, exist_ok=True)
    ok = 0
    for name, (pid, w, h, fx, fy, author) in PHOTOS.items():
        path = os.path.join(IMG, name)
        try:
            im = crop_to(fetch(pid), w, h, fx, fy)
        except Exception as e:  # noqa: BLE001
            print(f"  пропущено {name}: {e}")
            continue
        if os.path.exists(path) and not os.path.exists(os.path.join(old, name)):
            shutil.copy2(path, os.path.join(old, name))
        im.save(path, "JPEG", quality=86, optimize=True, progressive=True)
        ok += 1
        print(f"  {name}: {w}x{h}, фото {author}, unsplash.com/photos/{pid}")
    print(f"Готово: {ok} из {len(PHOTOS)}. Обновите страницу сайта (Ctrl+F5)")


if __name__ == "__main__":
    main()
