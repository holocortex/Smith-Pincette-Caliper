"""Deterministic business-document field extractor, used by `scan(text, documents=True)`.

Three parts, all from common invoice conventions (field name then value, a line-item table under a header row,
currency marks written next to amounts): header cue fields, currency marks, and a line-item table parser.
Labels are invoice field names (invoice_number, gross_total, unit_price, ...). Tune only on your own validation data,
never on benchmark files.
"""

import re
from typing import List, Tuple

from .rules import _DATE

Span = Tuple[int, int, str, float]
CONF = 0.96  # above the PII date/organization rules, so an overlapping in-scope field wins

_CCY_CODE = r"(?:EUR|USD|GBP|CHF|JPY|CAD|AUD|SEK|NOK|DKK|PLN|CZK|INR|CNY|SGD|HKD|MYR|IDR|BRL|MXN|ZAR)"
_SYM = r"[$€£¥₹]"
_NUM = r"-?\d{1,3}(?:[.,' ]\d{3})*(?:[.,]\d{1,2})?(?![.,]?\d)|-?\d+(?:[.,]\d{1,8})?"
# Amount with an optional currency mark on either side; the amount itself is group `v`.
_AMOUNT = rf"(?:{_SYM}[ ]?|{_CCY_CODE}[ ]?)?(?P<v>{_NUM})(?![\d%])(?:[ ]?(?:{_SYM}|{_CCY_CODE}\b))?"
_ID = r"(?=[A-Za-z0-9/_.-]*\d)[A-Za-z0-9][A-Za-z0-9/_.-]{0,30}[A-Za-z0-9]|\d"
_SHORT_DATE = r"\d{1,2}[./-]\d{1,2}[./-]\d{2}(?!\d)"
_ANY_DATE = rf"{_DATE}|{_SHORT_DATE}"
_SEP = r"[ \t]*(?:[:#.]|n[°º]\.?)?[ \t]*(?:[:#][ \t]*)?(?:\([^)\n]{1,30}\)[ \t]*)?"  # e.g. "Data documento: (15 Ottobre 2019) 2019-10-15"


def _cue(cue: str, value: str, label: str):
    value = value if "(?P<v>" in value else rf"(?P<v>{value})"
    return re.compile(rf"(?im)(?<![\w-])(?:{cue})(?![\w]){_SEP}{value}"), label


_HEADER_RULES = [
    _cue(r"invoice[ ]?(?:no\.?|number|nr\.?|id|#)|invoice(?=[ \t]*[:#])|rechnungs-?(?:nummer|nr\.?)|facture[ ]?n[°º]?|n[°º][ ]?(?:de[ ])?facture"
         r"|fattura[ ]?n\.?|numero[ ](?:fattura|documento)|factuurnummer|faktura[ ](?:vat[ ])?nr\.?|factura[ ]?n[°º.]?|n[úu]mero[ ]de[ ]factura|bill[ ]?(?:no\.?|number)", _ID, "invoice_number"),
    _cue(r"p\.?o\.?[ ]?(?:number|no\.?|#)|purchase[ ]order(?:[ ](?:no\.?|number|#))?|order[ ]?(?:no\.?|number|#|ref(?:erence)?)"
         r"|bestell(?:nummer|-nr\.?)|auftrags(?:nummer|-nr\.?)", _ID, "order_number"),
    # Bare "date"/"datum"/"data" only as a field name (followed by a colon): in prose they introduce any date.
    _cue(r"(?<!due[ ])(?:invoice[ ]date|date[ ]of[ ]issue|issue[ ]date|rechnungsdatum|factuurdatum|date[ ]de[ ]facture|data[ ](?:fattura|documento|wystawienia)"
         r"|fecha[ ]de[ ]factura|(?:fecha|datum|data|date)(?=[ \t]*:))", _ANY_DATE, "document_date"),
    _cue(r"due[ ]date|due|payment[ ]due|f[äa]llig(?:keitsdatum|[ ]am)?|zahlbar[ ]bis|[ée]ch[ée]ance|(?:data[ ])?scadenza(?:[ ]pagamento)?|entro[ ]il|vencimiento"
         r"|vervaldatum|termin[ ]p[łl]atno[śs]ci", _ANY_DATE, "due_date"),
    _cue(r"payment[ ]terms|terms(?:[ ]of[ ]payment)?|zahlungsbedingungen|zahlungsziel|conditions[ ]de[ ]paiement|condizioni[ ]di[ ]pagamento"
         r"|pagamento|condiciones[ ]de[ ]pago",
         r"[A-Za-z0-9][^\n|]{1,58}?(?=[ \t]*(?:\n|\||$|[ ]{2})|\.(?:[ ]|$))", "payment_terms"),
    _cue(r"total[ ]due|amount[ ]due|balance[ ]due|grand[ ]total|total[ ]amount(?:[ ]due)?|invoice[ ]total|total(?:[ ]\(incl\.?[^)\n]{0,12}\))?"
         r"|gesamtbetrag|rechnungsbetrag|endbetrag|total[ ]ttc|importo[ ]totale(?:[ ]documento)?|(?<!valore[ ])totale(?:[ ](?:documento|da[ ]pagare))?"
         r"|importe[ ]total|do[ ]zap[łl]aty|te[ ]betalen", _AMOUNT, "gross_total"),
    _cue(r"sub-?total|net[ ]total|total[ ]net|net[ ]amount|nettobetrag|zwischensumme|summe[ ]netto|total[ ]ht|imponibile|base[ ]imponible",
         _AMOUNT, "net_total"),
    _cue(r"(?:vat|sales[ ]tax|tax|mwst\.?|ust\.?|tva|iva)(?:[ ]?\(?[ ]?\d{1,2}(?:[.,]\d+)?[ ]?%[ ]?\)?)?(?:[ ](?:amount|on[ ]the[ ]subtotal))?",
         _AMOUNT, "vat_amount"),
    # Line-item fields written as "name: value" (FatturaPA-style e-invoices).
    _cue(r"valore[ ]unitario|prezzo[ ]unitario|unit[ ]price|einzelpreis", _AMOUNT, "unit_price"),
    _cue(r"valore[ ]totale|prezzo[ ]totale|line[ ]total", _AMOUNT, "line_net_amount"),
    _cue(r"quantit[àa]|quantity|menge", r"\d+(?:[.,]\d{1,8})?(?![\d.,])", "quantity"),
]
_VAT_RATE = re.compile(r"(?i)(?<![\w])(?:vat|sales[ ]tax|tax|mwst\.?|ust\.?|tva|iva)[ ]?\(?[ ]?(?P<v>\d{1,2}(?:[.,]\d+)?[ ]?%)")
_CCY_MARK = re.compile(rf"(?P<v>{_SYM})(?=[ ]?-?\d)|(?<=\d)[ ]?(?P<w>{_SYM})|\b(?P<x>{_CCY_CODE})\b(?=[ ]?-?\d)|(?<=\d)[ ]?(?P<y>{_CCY_CODE})\b")

# Line-item table header words -> field label.
_COLUMNS = [
    (r"(?:unit[ ]?price|price[ ]per[ ]unit|unit[ ]cost|rate|price|einzelpreis|preis|prix[ ]unitaire|prix|prezzo(?:[ ]unitario)?|precio(?:[ ]unitario)?)", "unit_price"),
    (r"(?:line[ ]total|amount|total|net|betrag|gesamt(?:preis)?|montant|importo|importe)", "line_net_amount"),
    (r"(?:qty|quantity|menge|anzahl|qt[ée]|quantit[ée]|quantit[àa]|cantidad|pcs|units?)", "quantity"),
    (r"(?:description|item[ ]description|product|service|bezeichnung|beschreibung|leistung|d[ée]signation|descrizione|descripci[óo]n|details)", "item_description"),
    (r"(?:item(?:[ ](?:no\.?|#|code))?|sku|code|art(?:ikel)?\.?[ -]?nr\.?|part[ ]?(?:no\.?|number|#)|ref(?:erence)?)", "seller_article_number"),
]
_COL_RE = [(re.compile(rf"(?i)^\s*{p}\s*$"), lbl) for p, lbl in _COLUMNS]
_NUM_CELL = re.compile(rf"^\s*(?:(?P<s1>{_SYM}|{_CCY_CODE})[ ]?)?(?P<v>{_NUM})(?:[ ]?(?P<s2>{_SYM}|{_CCY_CODE}))?\s*$")


def _cells(line: str, base: int) -> List[Tuple[int, int]]:
    """Cell (start, end) offsets: split on `|`, else on runs of 2+ spaces or tabs."""
    sep = re.compile(r"\|") if line.count("|") >= 2 else re.compile(r"[ ]{2,}|\t+")
    out, pos = [], 0
    for m in list(sep.finditer(line)) + [None]:
        end = m.start() if m else len(line)
        seg = line[pos:end]
        if seg.strip():
            lead = len(seg) - len(seg.lstrip())
            out.append((base + pos + lead, base + pos + len(seg.rstrip())))
        pos = m.end() if m else len(line)
    return out


def _header_labels(text: str, cells) -> List[str]:
    labels = []
    for s, e in cells:
        name = text[s:e]
        labels.append(next((lbl for rx, lbl in _COL_RE if rx.match(name)), ""))
    return labels


def _tables(text: str) -> List[Span]:
    spans: List[Span] = []
    lines, pos = [], 0
    for ln in text.split("\n"):
        lines.append((pos, ln))
        pos += len(ln) + 1
    i = 0
    while i < len(lines):
        base, ln = lines[i]
        cells = _cells(ln, base)
        labels = _header_labels(text, cells) if len(cells) >= 3 else []
        if not ("item_description" in labels and sum(bool(x) for x in labels) >= 3):
            i += 1
            continue
        i += 1
        while i < len(lines):
            rbase, row = lines[i]
            if re.fullmatch(r"[\s|:+-]*", row):  # markdown separator or blank line
                if row.strip():
                    i += 1
                    continue
                break
            rc = _cells(row, rbase)
            if len(rc) != len(cells):
                break
            for (s, e), lbl in zip(rc, labels):
                if not lbl:
                    continue
                if lbl == "item_description":
                    spans.append((s, e, lbl, CONF))
                    continue
                m = _NUM_CELL.match(text[s:e])
                if not m:
                    if lbl == "seller_article_number":
                        spans.append((s, e, lbl, CONF))
                    continue
                spans.append((s + m.start("v"), s + m.end("v"), lbl, CONF))
                for g in ("s1", "s2"):
                    if m.group(g):
                        spans.append((s + m.start(g), s + m.end(g), "currency", CONF))
            i += 1
    return spans


def extract_document_fields(text: str) -> List[Span]:
    spans = _tables(text)
    for rx, lbl in _HEADER_RULES:
        for m in rx.finditer(text):
            v = m.group("v").rstrip(" .,;")
            spans.append((m.start("v"), m.start("v") + len(v), lbl, CONF))
    for m in _VAT_RATE.finditer(text):
        spans.append((*m.span("v"), "vat_rate", CONF))
    for m in _CCY_MARK.finditer(text):
        g = next(k for k in "vwxy" if m.group(k))
        spans.append((*m.span(g), "currency", CONF - 0.01))
    return spans
