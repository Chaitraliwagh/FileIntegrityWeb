"""Tamper map (block-wise SHA-256) and QR code for the integrity certificate."""
import base64, hashlib, io, re, zipfile
from difflib import SequenceMatcher
from xml.etree import ElementTree
import qrcode
from qrcode.image.svg import SvgPathImage

def block_size(size):
    return max(16, -(-size // 256))  # at most 256 blocks per file

def block_hashes(stream, bs):
    stream.seek(0)
    out = []
    while chunk := stream.read(bs):
        out.append(hashlib.sha256(chunk).hexdigest())
    return out

def tamper_map(stream, old, bs):
    new = block_hashes(stream, bs)
    cells = []
    for i in range(max(len(old), len(new))):
        state = "missing" if i >= len(new) else "added" if i >= len(old) else "same" if old[i] == new[i] else "changed"
        cells.append({"state": state, "title": f"Block {i + 1}, from byte {i * bs}: {state}"})
    return cells

def qr_uri(text):
    buf = io.BytesIO()
    qrcode.make(text, image_factory=SvgPathImage).save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()

def read_text(stream, name):
    """Return the readable text of a text or .docx file, or None if it is not supported."""
    stream.seek(0)
    data = stream.read(1_000_001)
    if len(data) > 1_000_000:
        return None
    try:
        if name.lower().endswith(".docx"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if z.getinfo("word/document.xml").file_size > 5_000_000:
                    return None
                root = ElementTree.fromstring(z.read("word/document.xml"))
            w = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
            return "\n".join("".join(t.text or "" for t in p.iter(w + "t")) for p in root.iter(w + "p"))
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16")
        return None if b"\0" in data else data.decode("utf-8-sig")
    except (UnicodeError, KeyError, zipfile.BadZipFile, ElementTree.ParseError):
        return None

def mark_words(old, new):
    a, b = (re.findall(r"\s+|\w+|[^\w\s]", s) for s in (old, new))
    left, right = [], []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if i2 > i1:
            left.append(("".join(a[i1:i2]), tag != "equal"))
        if j2 > j1:
            right.append(("".join(b[j1:j2]), tag != "equal"))
    return left, right

def text_changes(old, new):
    a, b = old.splitlines(), new.splitlines()
    rows = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        for k in range(max(i2 - i1, j2 - j1)):
            x = a[i1 + k] if i1 + k < i2 else None
            y = b[j1 + k] if j1 + k < j2 else None
            if x is None:
                rows.append(dict(kind="Added", line=j1 + k + 1, old=[], new=[(y, True)]))
            elif y is None:
                rows.append(dict(kind="Removed", line=i1 + k + 1, old=[(x, True)], new=[]))
            else:
                left, right = mark_words(x, y)
                rows.append(dict(kind="Changed", line=j1 + k + 1, old=left, new=right))
            if len(rows) == 100:
                return rows
    return rows
