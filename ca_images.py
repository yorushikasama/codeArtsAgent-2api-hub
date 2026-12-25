"""Best-effort, request-local image preparation. Never fetch remote URLs."""

import base64
import io
import threading


# Decoding a compressed screenshot can take tens of MiB. Skip rather than
# queue work ahead of the first-frame budget when another request is decoding.
_ENCODER = threading.BoundedSemaphore(1)
_MAX_PIXELS = 10_000_000
_MAX_REQUEST_PIXELS = 16_000_000
_FORMATS = {"image/png": "PNG", "image/jpeg": "JPEG", "image/webp": "WEBP"}


def image_url(part):
    """Return None for non-images, an empty string for a missing image URL."""
    if not isinstance(part, dict):
        return None
    if part.get("type") not in ("image_url", "input_image", "image") and "image_url" not in part:
        return None
    url = part.get("image_url")
    if isinstance(url, dict):
        url = url.get("url")
    source = part.get("source")
    if not url and isinstance(source, dict):
        if source.get("data"):
            return "data:%s;base64,%s" % (source.get("media_type") or "image/png", source["data"])
        url = source.get("url")
    return url if isinstance(url, str) else ""


def _encode(url, edge, limit, remaining):
    from PIL import Image, ImageOps

    header, encoded = url.split(",", 1)
    fmt = _FORMATS.get(header[5:-7].lower())
    if not fmt:
        return url, 0
    raw = base64.b64decode(encoded, validate=True)
    with Image.open(io.BytesIO(raw), formats=[fmt]) as image:
        pixels = image.width * image.height
        if (pixels > min(remaining, _MAX_PIXELS) or getattr(image, "is_animated", False)
                or (max(image.size) <= edge and len(raw) <= limit)):
            return url, 0
        image.thumbnail((edge, edge), Image.Resampling.LANCZOS)
        oriented = ImageOps.exif_transpose(image)
        best = raw
        for quality in (85, 75, 60):
            with io.BytesIO() as output:
                oriented.save(output, format="WEBP", quality=quality)
                candidate = output.getvalue()
            if len(candidate) < len(best):
                best = candidate
            if len(best) <= limit:
                break
        if best is raw:
            return url, pixels
        result = "data:image/webp;base64," + base64.b64encode(best).decode("ascii")
        return (result if len(result) < len(url) else url), pixels


def prepare(urls, *, transcribe, preserve):
    """Compress unique inline images only; an unsuccessful attempt never drops a part."""
    edge, limit = (1536, 2 << 20) if transcribe else (2048, 4 << 20)
    remaining = _MAX_REQUEST_PIXELS
    replacements = {}
    for url in urls:
        if not remaining:
            break
        if (url in preserve or not url.startswith("data:image/")
                or ";base64," not in url[:48] or len(url) > 16 * 1024 * 1024):
            continue
        if not _ENCODER.acquire(blocking=False):
            break
        try:
            result, cost = _encode(url, edge, limit, remaining)
            remaining -= cost
            if result != url:
                replacements[url] = result
        except ImportError:
            break  # Pillow is optional.
        except Exception:
            # Bad data, unsupported codec, or a decompression guard. Avoid
            # repeatedly attempting expensive decodes after a failure.
            remaining -= min(remaining, _MAX_PIXELS)
        finally:
            _ENCODER.release()
    return replacements
