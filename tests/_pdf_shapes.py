"""PDFs made here: ordinary ones in the shapes that well-known programs write, and ones that act by themselves or on a
press, in many ways of writing. Holds no tests.

All of them are one page of 600 by 800 points. What a file would do is always one of two things: open a box that says
BOX, or send what was typed to an address.
"""
from __future__ import annotations

import zlib

BOX = b"/S /JavaScript /JS (app.alert('BOX'))"
PAINT = b"0.8 0.9 1 rg 0 0 600 800 re f"
FLATE = b"/Filter /FlateDecode"


# ---- Writing a PDF --------------------------------------------------------------------------------------------------

def stream(said: bytes, data: bytes) -> bytes:
    return b"<< %s /Length %d >>\nstream\n%s\nendstream" % (said, len(data), data)


def written(objects: dict, *, head: bytes = b"%PDF-1.7\n", trailer: bytes = b"", table: bool = True) -> bytes:
    """The objects, one after the other, with a table that says where each one is."""
    out, at = head, {}
    for number, body in objects.items():
        at[number] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    start, many = len(out), max(objects) + 1
    if not table:
        return out + b"trailer\n<< /Root 1 0 R >>\n"
    out += b"xref\n0 %d\n0000000000 65535 f \n" % many
    for number in range(1, many):
        out += b"%010d 00000 n \n" % at[number] if number in at else b"0000000000 65535 f \n"
    return out + (b"trailer\n<< /Size %d /Root 1 0 R %s >>\nstartxref\n%d\n%%%%EOF\n" % (many, trailer, start))


def page(catalog: bytes = b"", *, notes: bytes = b"", more: dict | None = None, own: bytes = b"") -> dict:
    """The objects of a document of one page; `notes` are the annotations on it, `own` more of what the page says."""
    return {1: b"<< /Type /Catalog /Pages 2 0 R %s >>" % catalog,
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R /Annots [%s] %s >>"
               % (notes, own),
            4: stream(b"", PAINT), **(more or {})}


def with_table_stream(out: bytes, at: dict, inside: dict | None = None) -> bytes:
    """`out` and a cross reference stream behind it. `inside`: number -> (its object stream, which one it is there)."""
    inside, number = inside or {}, max([*at, *(inside or {})]) + 1
    at = {**at, number: len(out)}
    rows = b""
    for n in range(number + 1):
        if n in at:
            rows += b"\x01" + at[n].to_bytes(4, "big") + b"\0\0"
        elif n in inside:
            rows += b"\x02" + inside[n][0].to_bytes(4, "big") + inside[n][1].to_bytes(2, "big")
        else:
            rows += b"\0" * 7
    said = b"/Type /XRef /W [1 4 2] /Size %d /Root 1 0 R %s" % (number + 1, FLATE)
    return (out + b"%d 0 obj\n%s\nendobj\n" % (number, stream(said, zlib.compress(rows)))
            + b"startxref\n%d\n%%%%EOF\n" % at[number])


def packed(outside: dict, inside: dict, *, pack=zlib.compress, how: bytes = FLATE,
           said: bytes = b"/Type /ObjStm /N %d /First %d", tail: bytes = b"") -> bytes:
    """`outside` as they are, `inside` in an object stream; `pack` packs it, `how` and `said` describe it."""
    out, at = b"%PDF-1.7\n", {}
    for number, body in outside.items():
        at[number] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    holder = max([*outside, *inside]) + 1
    index = body = b""
    for number, text in inside.items():
        index += b"%d %d " % (number, len(body))
        body += text + b"\n"
    at[holder] = len(out)
    data = pack(index + body) + tail
    out += b"%d 0 obj\n%s\nendobj\n" % (holder, stream(said % (len(inside), len(index)) + b" " + how, data))
    return with_table_stream(out, at, {n: (holder, i) for i, n in enumerate(inside)})


# ---- Packing --------------------------------------------------------------------------------------------------------

def ascii85(data: bytes) -> bytes:
    import base64
    return base64.a85encode(data) + b"~>"


def ascii_hex(data: bytes) -> bytes:
    return data.hex().encode() + b">"


def run_length(data: bytes) -> bytes:
    out = b"".join(bytes([len(data[i:i + 128]) - 1]) + data[i:i + 128] for i in range(0, len(data), 128))
    return out + b"\x80"


def lzw(data: bytes, early: int = 1) -> bytes:
    codes, bits = {bytes([i]): i for i in range(256)}, "100000000"
    after, seen = 258, b""

    def width():
        last = after + early
        return 9 if last <= 512 else 10 if last <= 1024 else 11 if last <= 2048 else 12

    for byte in data:
        longer = seen + bytes([byte])
        if longer in codes:
            seen = longer
            continue
        bits += format(codes[seen], f"0{width()}b")
        codes[longer], after, seen = after, after + 1, bytes([byte])
        if after == 4094:
            bits += format(256, "012b")
            codes, after = {bytes([i]): i for i in range(256)}, 258
    if seen:
        bits += format(codes[seen], f"0{width()}b")
        after += 1
    bits += format(257, f"0{width()}b")
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def png_rows(data: bytes, columns: int, kinds: bytes = b"\x02") -> bytes:
    """The rows as PNG writes them before it packs them; `kinds` are taken in turn."""
    data += b" " * (-len(data) % columns)
    out, above = b"", bytes(columns)
    for n, i in enumerate(range(0, len(data), columns)):
        row, kind = data[i:i + columns], kinds[n % len(kinds)]
        out += bytes([kind])
        for k, value in enumerate(row):
            left, up, corner = row[k - 1] if k else 0, above[k], above[k - 1] if k else 0
            guess = left + up - corner
            near = min((abs(guess - left), 0, left), (abs(guess - up), 1, up), (abs(guess - corner), 2, corner))[2]
            out += bytes([(value - (0, left, up, (left + up) // 2, near)[kind]) & 255])
        above = row
    return out


# ---- Ones that act --------------------------------------------------------------------------------------------------

def opens(action: bytes, more: dict | None = None) -> bytes:
    return written(page(b"/OpenAction " + action, more=more))


def link(action: bytes) -> bytes:
    return written(page(notes=b"<< /Type /Annot /Subtype /Link /Rect [0 0 600 800] /Border [0 0 0] /A %s >>" % action))


def form(action: bytes, *, of_form: bytes = b"", of_field: bytes = b"") -> bytes:
    """A field with something typed in it at the top of the page, and under it a button as large as the rest."""
    return written(page(b"/AcroForm << /Fields [6 0 R 7 0 R] %s >>" % of_form, notes=b"6 0 R 7 0 R", more={
        6: b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (word) /V (typed) /Rect [0 700 600 800] /P 3 0 R /F 4 %s >>"
           % of_field,
        7: b"<< /Type /Annot /Subtype /Widget /FT /Btn /Ff 65536 /T (go) /Rect [0 0 600 650] /P 3 0 R /F 4 %s >>"
           % (action and b"/A " + action)}))


def hidden(**how) -> bytes:
    """The box's action in an object stream."""
    return packed(page(b"/OpenAction 5 0 R"), {5: b"<< %s >>" % BOX}, **how)


def acting(to: str = "http://127.0.0.1:9/SENT") -> dict:
    """name -> (the file, what the check says about it). `to`: where the ones that send do so."""
    address = to.encode()
    script = b"<< %s >>" % BOX
    send = b"/S /SubmitForm /F (%s) /Flags 4" % address
    jpeg = b"\xff\xd8\xff\xfe\0\x40" + b"9 0 obj << %s >> endobj" % BOX + b"\xff\xd9"
    picture = b"/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 "
    inner = b"5 0 << %s >>" % BOX
    nested = b"9 0 obj << /Type /ObjStm /N 1 /First 4 %s /Length %d >> stream\n%s\nendstream endobj" % (
        FLATE, len(zlib.compress(inner)), zlib.compress(inner))
    broken = written(page(b"/OpenAction 5 0 R", more={5: script}))
    two = written(page())
    at = {1: len(two), 5: len(two) + 71}
    changed = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\nendobj\n"
    at[5] = len(two) + len(changed)
    changed += b"5 0 obj\n%s\nendobj\n" % script
    changed += (b"xref\n1 1\n%010d 00000 n \n5 1\n%010d 00000 n \ntrailer\n<< /Size 6 /Root 1 0 R /Prev %d >>\n"
                b"startxref\n%d\n%%%%EOF\n" % (at[1], at[5], two.rindex(b"xref\n0"), len(two) + len(changed)))
    simple = lambda data: data                                                                              # noqa: E731
    return {
        # A script as the file opens, in many writings.
        "script": (opens(script), "acts"),
        "script, tight": (opens(b"<</S/JavaScript/JS(app.alert\\('BOX'\\))>>"), "acts"),
        "script, letters as #xx": (opens(b"<< /S /J#61vaScri#70t /JS (app.alert('BOX')) >>"), "acts"),
        "script, the key as #xx": (opens(b"<< /#53 /JavaScript /JS (app.alert('BOX')) >>"), "acts"),
        "script, a wrong #xx": (opens(b"<< /S /J#5HvaScript /JS (app.alert('BOX')) >>"), "acts"),
        "script, a comment between": (opens(b"<< /S % so\n%% it is\r\n /JavaScript /JS (app.alert('BOX')) >>"), "acts"),
        "script, odd white space": (link(b"<< /S\x80\x0b/JavaScript\xff/JS (app.alert('BOX')) >>"), "acts"),
        "script, much white space": (link(b"<< /S" + b" " * 60000 + b"/JavaScript /JS (app.alert('BOX')) >>"), "acts"),
        "script, too much white space": (link(b"<< /S" + b" " * 70000 + b"/JavaScript /JS (app.alert('BOX')) >>"),
                                         "unsure"),
        "script, the kind as text": (opens(b"<< /S (JavaScript) /JS (app.alert('BOX')) >>"), "acts"),
        "script, the kind as octal text": (opens(b"<< /S (\\112ava\\\nScript) /JS (app.alert('BOX')) >>"), "acts"),
        "script, the kind as hex text": (opens(b"<< /S <4A61 7661 5363 7269 7074> /JS (app.alert('BOX')) >>"), "acts"),
        "script, the kind elsewhere": (opens(b"<< /S 6 0 R /JS (app.alert('BOX')) >>", {6: b"/JavaScript"}), "acts"),
        "script, the kind far away": (opens(b"<< /S 6 0 R /JS (app.alert('BOX')) >>",
                                            {6: b"7 0 R", 7: b"/JavaScript"}), "acts"),
        "script behind a go-to": (opens(b"<< /S /GoTo /D [3 0 R /Fit] /Next %s >>" % script), "acts"),
        "script of the document": (written(page(b"/Names << /JavaScript << /Names [(a) %s] >> >>" % script)), "acts"),
        "script of the page": (written(page(own=b"/AA << /O %s >>" % script)), "acts"),
        "script of a field": (form(b"", of_field=b"/AA 8 0 R"), "acts"),
        "script on a press": (link(script), "acts"),
        "script in a later version": (two + changed, "acts"),
        "script in front of the file": (b"5 0 obj %s endobj\n" % script + written(page(b"/OpenAction 5 0 R")), "acts"),
        "script, no table": (written(page(b"/OpenAction 5 0 R", more={5: script}), table=False), "acts"),
        "script, a wrong table": (broken.replace(b"0000000009 00000 n", b"0000000200 00000 n"), "acts"),
        "script in a picture": (written(page(b"/OpenAction 9 0 R", more={
            5: stream(picture + b"/Filter /DCTDecode", jpeg)})), "acts"),
        "script across two pieces": (b"%PDF-1.7\n%" + b"x" * ((1 << 20) - 88) + b"\n" + opens(script)[9:], "acts"),
        # The same in an object stream.
        "packed": (hidden(), "acts"),
        "packed, not at all": (hidden(pack=simple, how=b""), "acts"),
        "packed, ObjStm as #xx": (hidden(said=b"/Type /#4fbjStm /N %d /First %d"), "acts"),
        "packed twice": (hidden(pack=lambda d: zlib.compress(zlib.compress(d)),
                                how=b"/Filter [/FlateDecode /FlateDecode]"), "acts"),
        "packed, hex": (hidden(pack=lambda d: ascii_hex(zlib.compress(d)),
                               how=b"/Filter [/ASCIIHexDecode /FlateDecode]"), "acts"),
        "packed, 85": (hidden(pack=lambda d: ascii85(zlib.compress(d)),
                              how=b"/Filter [/ASCII85Decode /FlateDecode]"), "acts"),
        "packed, LZW": (hidden(pack=lzw, how=b"/Filter /LZWDecode"), "acts"),
        "packed, run length": (hidden(pack=run_length, how=b"/Filter /RunLengthDecode"), "acts"),
        "packed, a predictor": (hidden(pack=lambda d: zlib.compress(png_rows(d, 9, b"\0\1\2\3\4")),
                                       how=FLATE + b" /DecodeParms << /Predictor 15 /Columns 9 >>"), "acts"),
        "packed, in a picture": (written(page(b"/OpenAction 5 0 R", more={
            6: stream(picture + b"/Filter /DCTDecode", b"\xff\xd8" + nested)})), "acts"),
        "packed, no kind": (hidden(said=b"/N %d /First %d"), "unsure"),
        "packed, the kind as text": (hidden(said=b"/Type (ObjStm) /N %d /First %d"), "unsure"),
        "packed, the kind elsewhere": (hidden(said=b"/Type 4 0 R /N %d /First %d"), "unsure"),
        "packed, another kind": (hidden(said=b"/Type /XObject /N %d /First %d"), "unsure"),
        "packed, as a picture": (hidden(pack=simple, how=b"/Filter /DCTDecode"), "unsure"),
        "packed, unknown": (hidden(pack=simple, how=b"/Filter /Foo"), "unsure"),
        "packed, two kinds": (hidden(said=b"/Type /ObjStm /Type /XObject /N %d /First %d"), "unsure"),
        "packed, more said": (hidden(how=FLATE + b" /DP << /Predictor 12 /Columns 3 >>"), "unsure"),
        "packed, cut short": (hidden(pack=lambda d: zlib.compress(d)[:-20]), "unsure"),
        "packed, a comment in its number": (hidden().replace(b"6 0 obj", b"6 0 % 1\nobj"), "unsure"),
        "packed, a sign in its number": (hidden().replace(b"6 0 obj", b"+6 0 obj"), "unsure"),
        # What else runs, sends, loads or opens.
        "sends": (form(b"<< %s >>" % send), "acts"),
        "sends, an address of its own": (form(b"<< /S /SubmitForm /F << /FS /URL /F (%s) >> /Flags 4 >>" % address),
                                         "acts"),
        "sends by a script": (form(b"<< /S /JavaScript /JS (this.submitForm\\('%s'\\);) >>" % address), "acts"),
        "sends on a link": (link(b"<< %s >>" % send), "acts"),
        "loads form data": (form(b"<< /S /ImportData /F (%s) >>" % address), "acts"),
        "starts a program": (link(b"<< /S /Launch /F (calc.exe) >>"), "acts"),
        "opens another file": (link(b"<< /S /GoToR /F (%s) /D [0 /Fit] >>" % address), "acts"),
        "opens a file in it": (link(b"<< /S /GoToE /F (%s) /D [0 /Fit] >>" % address), "acts"),
        "opens an address by itself": (opens(b"<< /S /URI /URI (%s) >>" % address), "acts"),
        "opens an address by itself, elsewhere": (opens(b"5 0 R", {5: b"<< /S /URI /URI (%s) >>" % address}), "acts"),
        "opens nobody knows what": (opens(b"9 0 R"), "unsure"),
        "prints by itself": (opens(b"<< /S /Named /N /Print >>"), "acts"),
        "a form of another kind (XFA)": (form(b"", of_form=b"/XFA [(template) 8 0 R]"), "acts"),
        "a film": (written(page(notes=b"<< /Type /Annot /Subtype /RichMedia /Rect [0 0 9 9] >>")), "acts"),
        "a solid": (written(page(notes=b"<< /Type /Annot /Subtype /#33D /Rect [0 0 9 9] >>")), "acts"),
        "a player": (link(b"<< /S /Rendition /OP 0 >>"), "acts"),
        "a sound": (link(b"<< /S /Sound /Sound 4 0 R >>"), "acts"),
        # What cannot be looked into.
        "locked": (written(page(), trailer=b"/Encrypt << /Filter /Standard /V 1 /R 2 >>"), "locked"),
        "locked, elsewhere": (written(page(more={5: b"<< /Filter /Standard >>"}), trailer=b"/#45ncrypt 5 0 R"),
                              "locked"),
        "a stream of its own": (written(page(more={5: stream(b"/Filter /Crypt", b"x")})), "locked"),
        "an unknown filter": (written(page(more={5: stream(b"/Filter /Foo", b"x")})), "unsure"),
        "a script deep in a stream": (written(page(more={
            5: stream(FLATE, zlib.compress(b" " * 3000000 + script))})), "acts"),
    }


# ---- Ordinary ones --------------------------------------------------------------------------------------------------

FONT = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
WORDS = PAINT + b"\nBT /F1 24 Tf 0 g 72 700 Td (An ordinary page) Tj ET"
WEB = (b"<< /Type /Annot /Subtype /Link /Rect [72 600 300 630] /Border [0 0 0] "
       b"/A << /S /URI /URI (https://example.org/) >> >>")
XMP = (b'<?xpacket begin="\xef\xbb\xbf" id="W5M0MpCehiHzreSzNTczkc9d"?>\n<x:xmpmeta xmlns:x="adobe:ns:meta/">'
       b"</x:xmpmeta>\n" + b" " * 2000 + b'\n<?xpacket end="w"?>')
JPEG = b"\xff\xd8\xff\xe0\0\x10JFIF\0\1\1\0\0\1\0\1\0\0" + bytes(range(256)) * 40 + b"\xff\xd9"


def ordinary() -> dict:
    """name -> the file."""
    text = {4: stream(FLATE, zlib.compress(WORDS)), 5: FONT}
    own = b"/Resources << /Font << /F1 5 0 R >> /ProcSet [/PDF /Text] >>"
    scan = b"/Type /XObject /Subtype /Image /Width 1700 /Height 2200 /BitsPerComponent 8 /ColorSpace /DeviceRGB "
    shown = b"q 600 0 0 800 0 0 cm /Im0 Do Q"

    reportlab = written({**page(own=own), 4: stream(b"/Filter [ /ASCII85Decode /FlateDecode ]",
                                                    ascii85(zlib.compress(WORDS))), 5: FONT},
                        head=b"%PDF-1.3\n%\x93\x8c\x8b\x9e ReportLab Generated PDF document\n",
                        trailer=b"/ID \n[<8f4a><8f4a>]\n% ReportLab generated PDF document -- digest (reportlab)\n")
    office = written({**page(b"/OpenAction[3 0 R /XYZ null null 0]\n/Lang(en-GB)\n", own=own), **text,
                      4: b"<</Length 6 0 R/Filter/FlateDecode>>\nstream\n" + zlib.compress(WORDS) + b"\nendstream",
                      6: b"%d" % len(zlib.compress(WORDS)),
                      7: b"<</Creator<FEFF0057>\n/Producer<FEFF004C>\n/CreationDate(D:20261201120000+01'00')>>"},
                     head=b"%PDF-1.6\n%\xc3\xa4\xc3\xbc\xc3\xb6\xc3\x9f\n", trailer=b"/Info 7 0 R /DocChecksum /0F3A")
    chrome = written({**page(b"/StructTreeRoot 6 0 R /MarkInfo <</Marked true>>\n/ViewerPreferences "
                             b"<</DisplayDocTitle true>>", notes=WEB, own=own + b" /Tabs /S /StructParents 0"), **text,
                      6: b"<</Type /StructTreeRoot\n/K 7 0 R\n/ParentTree 8 0 R>>",
                      7: b"<</Type /StructElem\n/S /Document\n/P 6 0 R\n"
                         b"/K [<</Type /StructElem /S /Link /P 7 0 R>>]>>",
                      8: b"<</Type /ParentTree\n/Nums [0 [7 0 R]]>>",
                      9: b"<</ca 1\n/BM /Normal>>"}, head=b"%PDF-1.4\n%\xd3\xeb\xe9\xe1\n")
    word_out = {1: b"<</Type/Catalog/Pages 2 0 R/Lang(en-US)/StructTreeRoot 6 0 R/MarkInfo<</Marked true>>"
                   b"/Metadata 20 0 R/ViewerPreferences 21 0 R>>",
                2: b"<</Type/Pages/Count 1/Kids[ 3 0 R]>>",
                3: b"<</Type/Page/Parent 2 0 R/Resources<</Font<</F1 5 0 R>>/ProcSet[/PDF/Text/ImageB/ImageC]>>"
                   b"/MediaBox[ 0 0 600 800]/Contents 4 0 R/Group<</Type/Group/S/Transparency/CS/DeviceRGB>>/Tabs/S"
                   b"/StructParents 0>>", **text,
                20: stream(b"/Type/Metadata/Subtype/XML", XMP), 21: b"<</DisplayDocTitle true>>"}
    word = packed(word_out, {6: b"<</Type/StructTreeRoot/K[ 7 0 R]/ParentTree 9 0 R>>",
                             7: b"<</P 6 0 R/S/Part/Type/StructElem/K[ 8 0 R]>>",
                             8: b"<</P 7 0 R/S/P/Type/StructElem>>",
                             9: b"<</Nums[ 0[ 8 0 R]]>>"}, said=b"/Type/ObjStm/N %d/First %d")
    tex = packed({4: text[4], 14: stream(b"/Length1 1500 /Length2 900 /Length3 0 " + FLATE,
                                         zlib.compress(b"%!PS-Adobe" * 99))},
                 {1: b"<< /Type /Catalog /Pages 2 0 R /Outlines 8 0 R /Names 10 0 R /PageMode/UseOutlines "
                     b"/OpenAction 7 0 R >>",
                  2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                  3: b"<< /Type /Page /Contents 4 0 R /Resources 6 0 R /MediaBox [0 0 600 800] /Parent 2 0 R "
                     b"/Annots [ 11 0 R 12 0 R ] >>",
                  5: FONT, 6: b"<< /Font << /F1 5 0 R >> /ProcSet [ /PDF /Text ] >>",
                  7: b"<< /S /GoTo /D [3 0 R /Fit] >>",
                  8: b"<< /Type /Outlines /First 9 0 R /Last 9 0 R /Count 1 >>",
                  9: b"<< /Title 13 0 R /A << /S /GoTo /D (section.1) >> /Parent 8 0 R >>",
                  10: b"<< /Dests << /Names [(section.1) [3 0 R /XYZ 72 720 null]] >> >>",
                  11: WEB,
                  12: b"<< /Type /Annot /Subtype /Link /Rect [72 500 300 530] /A << /S /GoTo /D (section.1) >> >>",
                  13: b"(Introduction)"}, said=b"/Type /ObjStm\n/N %d\n/First %d\n")
    rows = zlib.compress(png_rows(bytes(range(50)), 5))
    acrobat = packed({**page(b"/Metadata 6 0 R /PageLabels << /Nums [0 << /S /D >>] >>", own=own), **text,
                      6: stream(b"/Subtype/XML/Type/Metadata", XMP),
                      7: stream(b"/DecodeParms<</Columns 5/Predictor 12>>/Filter/FlateDecode/ID[<1F><2F>]/Info 9 0 R"
                                b"/Type/XRef/W[1 3 1]/Index[0 10]/Size 10", rows)},
                     {8: b"<</Type/ExtGState/SA false>>"}, tail=b"\r")
    linear = written({**page(own=own), **text}, head=b"%PDF-1.5\r%\xe2\xe3\xcf\xd3\r\n")
    hints = stream(b"/S 36 " + FLATE, zlib.compress(bytes(36)))
    linear = linear.replace(b"1 0 obj", b"9 0 obj\r<</Linearized 1/L 1200/O 3/E 700/N 1/T 1000/H [ 456 141]>>\r"
                            b"endobj\r8 0 obj\r" + hints + b"\rendobj\r1 0 obj", 1)
    fields = written(page(b"/AcroForm << /Fields [6 0 R 7 0 R] /DA (/Helv 0 Tf 0 g ) /DR << /Font << /Helv 5 0 R >> >> "
                          b"/NeedAppearances true >>", notes=b"6 0 R 7 0 R", own=own, more={
        **text, 6: b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) /V () /Rect [72 500 400 530] /P 3 0 R /F 4 "
                   b"/MK << /BC [0 0 0] >> /BS << /W 1 /S /S >> /AA << >> >>",
        7: b"<< /Type /Annot /Subtype /Widget /FT /Btn /T (agree) /V /Off /AS /Off /Rect [72 450 90 468] /P 3 0 R "
           b"/F 4 /AP << /N << /Yes 8 0 R /Off 8 0 R >> >> >>",
        8: stream(b"/Type /XObject /Subtype /Form /BBox [0 0 18 18]", b"0 0 18 18 re S")}))
    invoice = written(page(b"/Metadata 8 0 R /AF [6 0 R] "
                           b"/Names << /EmbeddedFiles << /Names [(factur-x.xml) 6 0 R] >> >>", own=own, more={
        **text, 6: b"<< /Type /Filespec /AFRelationship /Alternative /F (factur-x.xml) /EF << /F 7 0 R >> >>",
        7: stream(b"/Type /EmbeddedFile /Subtype /text#2Fxml /Params << /Size 40 >> " + FLATE,
                  zlib.compress(b"<rsm:CrossIndustryInvoice/>" * 40)),
        8: stream(b"/Type /Metadata /Subtype /XML", XMP)}))
    signed = written(page(b"/AcroForm << /Fields [6 0 R] /SigFlags 3 >>", notes=b"6 0 R", own=own, more={
        **text, 6: b"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [0 0 0 0] /P 3 0 R /F 132 "
                   b"/V 7 0 R >>",
        7: b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 500 900 400] "
           b"/Contents <30820a" + b"0" * 16000 + b"> /M (D:20261201120000Z) >>"}))
    first = written({**page(own=own), **text})
    note = b"3 0 obj\n%s\nendobj\n" % page(own=own, notes=b"<< /Type /Annot /Subtype /Text /Rect [9 9 30 30] "
                                           b"/Contents (Seen \\(twice\\)) >>")[3]
    updated = first + note + (b"xref\n3 1\n%010d 00000 n \ntrailer\n<< /Size 6 /Root 1 0 R /Prev %d >>\n"
                              b"startxref\n%d\n%%%%EOF\n"
                              % (len(first), first.rindex(b"xref\n0"), len(first) + len(note)))
    picture = {5: stream(scan + b"/Filter /DCTDecode", JPEG)}
    show = b"/Resources << /XObject << /Im0 5 0 R >> >>"
    return {
        "ReportLab": reportlab,
        "LibreOffice": office,
        "Chrome, printed": chrome,
        "Word": word,
        "TeX, with links and bookmarks": tex,
        "Acrobat": acrobat,
        "linearised": linear,
        "macOS": written({**page(own=own), **text, 4: b"<< /Length 6 0 R /Filter /FlateDecode >>\nstream\n"
                          + zlib.compress(WORDS) + b"\nendstream", 6: b"%d" % len(zlib.compress(WORDS))},
                         head=b"%PDF-1.3\n%\xc4\xe5\xf2\xe5\xeb\xa7\xf3\xa0\xd0\xc4\xc6\n"),
        "Ghostscript": written({**page(own=own), **text}, head=b"%PDF-1.7\n%\xc7\xec\x8f\xa2\n%%Invocation: gs -dBATCH "
                               b"-sOutputFile=? 1 0 ?\n"),
        "Distiller, LZW": written({**page(own=own), 4: stream(b"/Filter [/ASCII85Decode /LZWDecode]",
                                                             ascii85(lzw((WORDS + b"\n") * 60))), 5: FONT},
                                  head=b"%PDF-1.2\r"),
        "a scanner's pictures": written({**page(own=show, more=picture), 4: stream(b"", shown)},
                                        head=b"%PDF-1.4\r\n"),
        "a scanner's black and white": written({**page(own=show), 4: stream(b"", shown), 5: stream(
            scan.replace(b"RGB", b"Gray") + b"/Filter /JBIG2Decode /DecodeParms << /JBIG2Globals 6 0 R >>", JPEG[20:]),
            6: stream(b"", JPEG[20:90])}),
        "a fax": written({**page(own=show), 4: stream(b"", shown), 5: stream(
            scan + b"/Filter [/ASCII85Decode /CCITTFaxDecode] /DecodeParms [null << /K -1 /Columns 1700 >>]",
            b"abc~>")}),
        "with links": written(page(notes=WEB, own=own, more=text)),
        "slides": written(page(own=own + b" /Trans << /Type /Trans /S /Dissolve /D 1 >> /Dur 5", more=text)),
        "a form to fill in": fields,
        "a form with a button that empties it": form(b"<< /S /ResetForm >>"),
        "an invoice with its data": invoice,
        "signed": signed,
        "written on later": updated,
        "stray bytes around it": b"\r\n\r\n" + first + b"\0" * 900,
        "a table of its own": with_table_stream(first[:first.rindex(b"xref\n0")], {
            n: first.index(b"\n%d 0 obj" % n) + 1 for n in range(1, 6)}),
    }
