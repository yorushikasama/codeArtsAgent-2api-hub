"""Best-effort inline image preparation never removes the caller's image."""

import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ca_images

PASS = 0
FAIL = 0


def check(name, ok, detail=None):
    global PASS, FAIL
    if ok:
        PASS += 1
        print("  [PASS] " + name)
    else:
        FAIL += 1
        print("  [FAIL] %s: %r" % (name, detail))


# Malformed and remote inputs must be returned untouched without Pillow work.
_bad = "data:image/png;base64,not-valid-base64!"
check("损坏 data URL 保留原值",
      ca_images.prepare([_bad], transcribe=False, preserve=set()) == {}, None)
_remote = "https://example.invalid/image.png"
check("远端 URL 不抓取也不改写",
      ca_images.prepare([_remote], transcribe=False, preserve=set()) == {}, None)

# Pillow remains optional, including when its import fails at runtime.
_original_import = __import__
def _without_pillow(name, *args, **kwargs):
    if name == "PIL" or name.startswith("PIL."):
        raise ImportError("Pillow intentionally unavailable")
    return _original_import(name, *args, **kwargs)
try:
    import builtins
    builtins.__import__ = _without_pillow
    check("无 Pillow 时跳过压缩并保留原 URL",
          ca_images.prepare([_bad], transcribe=True, preserve=set()) == {}, None)
finally:
    builtins.__import__ = _original_import

# Exercise actual compression where Pillow is installed; otherwise keep the
# deployment path covered by the optional-dependency case above.
try:
    from io import BytesIO
    from PIL import Image
except ImportError:
    print("  [SKIP] Pillow unavailable: real codec sample")
else:
    _buffer = BytesIO()
    Image.new("RGB", (2400, 1600), (20, 40, 80)).save(_buffer, format="PNG")
    _raw = _buffer.getvalue()
    _url = "data:image/png;base64," + base64.b64encode(_raw).decode("ascii")
    _prepared = ca_images.prepare([_url, _url], transcribe=False, preserve=set())
    _new = _prepared.get(_url)
    check("大 PNG 压成更短的 WebP",
          bool(_new and _new.startswith("data:image/webp;base64,")
               and len(_new) < len(_url)),
          (len(_url), len(_new or "")))
    check("preserve 集合内的图片不改写",
          ca_images.prepare([_url], transcribe=False, preserve={_url}) == {}, None)

print("\nPASS=%d FAIL=%d" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
