"""A PDF, files that only call themselves one, and a browser that can show a PDF. Holds no tests."""
import base64

# What a page or a drawing in such a file would do: write its name on the page around it or the one that opened it,
# and send it to this vault.
RAN = "SCRIPT-RAN"
SCRIPT = ("for (const w of [window, parent, top, opener]) { try { w.document.title = '" + RAN + "'; } catch (e) {} } "
          "fetch(location.origin + '/" + RAN + "').catch(() => {});")
HTML = f"<!DOCTYPE html><html><head><title>quiet</title></head><body><script>{SCRIPT}</script></body></html>".encode()
SVG = f'<svg xmlns="http://www.w3.org/2000/svg" width="40" height="30"><script>{SCRIPT}</script></svg>'.encode()


def pdf(link: str = "") -> bytes:
    """One page, red from edge to edge; with `link`, a press anywhere on it follows that address."""
    paint = b"1 0 0 rg 0 0 600 800 re f"
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R /Annots [5 0 R] >>",
               b"<< /Length %d >>\nstream\n%s\nendstream" % (len(paint), paint),
               b"<< /Type /Annot /Subtype /Link /Rect [0 0 600 800] /Border [0 0 0] /A << /S /URI /URI (%s) >> >>"
               % link.encode()]
    if not link:
        objects[2:] = [objects[2].replace(b" /Annots [5 0 R]", b""), objects[3]]
    out, starts = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        starts.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    table = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % at for at in starts)
    return out + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, table)


# Files that call themselves a PDF: a page, a drawing, and a page behind a PDF's first bytes.
PRETENDERS = {"page.pdf": HTML, "drawing.pdf": SVG, "both.pdf": b"%PDF-1.4\n" + HTML}


def browser_with_a_pdf_viewer(playwright, name: str):
    """The browser the run is for, as people have it. Playwright's small Chromium has no PDF viewer: the full one, that
    is installed beside it, does. It switches the one of the other browsers off."""
    if name == "chromium":
        return playwright.chromium.launch(channel="chromium")
    kind = getattr(playwright, name)
    return kind.launch(firefox_user_prefs={"pdfjs.disabled": False}) if name == "firefox" else kind.launch()


# Firefox draws a link under the pointer a little yellow.
RED = ((231, 255), (0, 89), (0, 39))


def share_of_red(page, picture: bytes) -> float:
    """How much of a picture is the red of the page of pdf()."""
    return share_of(page, picture, RED)


def share_of(page, picture: bytes, colour) -> float:
    """How much of a picture is of a colour, said as the least and the most of its red, green and blue. Counted in a
    tab of its own, which no rule of the vault's pages reaches."""
    tab = page.context.browser.new_page()
    try:
        return tab.evaluate("""async ([b64, colour]) => {
            const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
            const picture = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
            const canvas = document.createElement('canvas');
            canvas.width = picture.width; canvas.height = picture.height;
            const ctx = canvas.getContext('2d');
            ctx.drawImage(picture, 0, 0);
            const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
            let like = 0;
            for (let i = 0; i < data.length; i += 4) {
                if (colour.every(([least, most], k) => data[i + k] >= least && data[i + k] <= most)) like += 1;
            }
            return like * 4 / data.length;
        }""", [base64.b64encode(picture).decode("ascii"), colour])
    finally:
        tab.close()
