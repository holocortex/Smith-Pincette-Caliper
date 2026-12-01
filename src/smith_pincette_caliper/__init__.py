"""Smith-Pincette-Caliper: a deterministic, model-free PII and secret span detector."""

from typing import List, NamedTuple

from .documents import extract_document_fields
from .rules import RULES, RegexRule

__version__ = "0.1.0"
__all__ = ["Span", "scan", "RULES", "RegexRule", "__version__"]


class Span(NamedTuple):
    start: int
    end: int
    label: str
    score: float


def scan(text: str, threshold: float = 0.5, documents: bool = False) -> List[Span]:
    """Return non-overlapping spans sorted by position.

    documents=True adds the business-document field extractor (invoices, order forms) and drops the
    amount-style currency rule, since document fields mark only the currency sign or code.
    """
    spans = []
    for rule in RULES:
        if rule.confidence < threshold or (documents and rule.label == "currency"):
            continue
        group = "v" if "v" in rule.pattern.groupindex else 0
        for m in rule.pattern.finditer(text):
            if rule.valid is None or rule.valid(m.group(group)):
                spans.append((*m.span(group), rule.label, rule.confidence))
    if documents:
        spans += extract_document_fields(text)

    # Greedy: highest score wins an overlap.
    spans.sort(key=lambda s: s[3], reverse=True)
    kept: List[Span] = []
    for s, e, label, score in spans:
        if not any(max(s, k.start) < min(e, k.end) for k in kept):
            kept.append(Span(s, e, label, score))
    return sorted(kept)
