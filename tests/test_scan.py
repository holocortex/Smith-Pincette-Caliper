from smith_pincette_caliper import Span, scan
from smith_pincette_caliper.validators import iban_valid, luhn_valid


def labels(text, **kw):
    return {(text[s.start:s.end], s.label) for s in scan(text, **kw)}


def test_shape_rules():
    text = "Mail jane.doe@example.com from 192.168.1.20, card 4111 1111 1111 1111."
    found = labels(text)
    assert ("jane.doe@example.com", "email") in found
    assert ("192.168.1.20", "ip_address") in found
    assert ("4111 1111 1111 1111", "credit_card_number") in found


def test_checksum_rejects_fake_card():
    assert not any(s.label == "credit_card_number" for s in scan("ref 4111 1111 1111 1112"))
    assert luhn_valid("4111111111111111") and not luhn_valid("4111111111111112")
    assert iban_valid("DE89 3704 0044 0532 0130 00") and not iban_valid("DE00 3704 0044 0532 0130 00")


def test_cue_rule_takes_value_only():
    assert ("X1234567", "passport_number") in labels("Passport no: X1234567")


def test_spans_do_not_overlap_and_are_sorted():
    spans = scan("key AKIAABCDEFGHIJKLMNOP and jane@example.com on 2024-03-01")
    assert spans == sorted(spans)
    assert all(a.end <= b.start for a, b in zip(spans, spans[1:]))
    assert all(isinstance(s, Span) for s in spans)


def test_threshold_filters_low_confidence_rules():
    assert scan("Meeting at 14:30:00", threshold=0.99) == []


def test_document_mode():
    text = "Invoice No: INV-2024-001\nDue date: 2024-04-01\nTotal due: EUR 1,250.00\n"
    found = labels(text, documents=True)
    assert ("INV-2024-001", "invoice_number") in found
    assert ("2024-04-01", "due_date") in found
    assert ("1,250.00", "gross_total") in found
    assert ("EUR", "currency") in found
