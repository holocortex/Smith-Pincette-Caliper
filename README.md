# Smith-Pincette-Caliper

A deterministic, model-free detector for personal data and secrets in text. It uses only the Python standard library and needs no GPU, no model download and no network.

Caliper is the reference the Smith-Pincette models are measured against: the precision you get from careful rules alone. You can also use it on its own as a fast first pass in front of a redaction pipeline.

## Install

```bash
pip install git+https://github.com/holocortex/smith-pincette-caliper.git
```

## Use

```python
from smith_pincette_caliper import scan

text = "Contact jane.doe@example.com, IBAN DE89 3704 0044 0532 0130 00, password: hunter2!x"
for span in scan(text):
    print(span.label, text[span.start:span.end], span.score)
```

`scan` returns non-overlapping `Span(start, end, label, score)` tuples sorted by position. Offsets are Python string indices.

- `threshold` (default `0.5`) skips rules whose fixed confidence is below it.
- `documents=True` adds a business-document extractor for invoices and order forms: invoice and order numbers, dates, totals, VAT, payment terms, currency marks and line-item tables.

## How it works

Three kinds of rules, each with a fixed confidence:

- **Shape rules** match values that identify themselves: emails, IP and MAC addresses, JWTs, PEM private keys, cloud and API key prefixes, IBANs, card numbers, crypto addresses.
- **Cue rules** accept a generic value only after a field name, such as `passport no:` or `Kennwort =`. Cues cover English, German, French, Spanish and Italian.
- **Checksums** confirm card numbers (Luhn), IBANs (mod 97) and US routing numbers (ABA).

When matches overlap, the one with the higher confidence wins.

## Labels

Secrets: `private_key`, `jwt_token`, `oauth_bearer_token`, `cloud_access_key`, `api_key`, `password`, `database_connection_uri`.
Network: `email`, `hostname_or_endpoint`, `ip_address`, `mac_address`, `username`.
Payment: `credit_card_number`, `card_cvv`, `card_expiry`, `iban`, `routing_number`, `swift_bic`, `bank_account`, `crypto_address`.
Government IDs: `ssn`, `passport_number`, `drivers_license_number`, `license_number`, `tax_id`, `national_id`.
Contact and person: `phone_number`, `fax_number`, `street_address`, `postal_code`, `city`, `state_or_region`, `country`, `coordinate`, `date_of_birth`, `date`, `time`, `age`, `gender`, `nationality`, `person`, `occupation`, `education_level`, `medical_condition`, `blood_type`, `employment_status`, `religious_belief`, `sexuality`, `race_ethnicity`, `political_view`.
Identifiers and business: `health_plan_beneficiary_number`, `biometric_identifier`, `device_identifier`, `vehicle_identifier`, `license_plate`, `account_id`, `organization`, `currency`, `quantity`.
Document mode: `invoice_number`, `order_number`, `document_date`, `due_date`, `payment_terms`, `gross_total`, `net_total`, `vat_amount`, `vat_rate`, `unit_price`, `line_net_amount`, `quantity`, `item_description`, `seller_article_number`, `currency`.

## Limits

Rules find what has a recognisable shape or a field name in front of it. Names, organisations and free-text attributes without a cue are mostly missed; use a learned model for those. Rules were written from public formats, never tuned on benchmark test sets.

## Contributing

Add a test in `tests/` with a synthetic example for every rule you change. Never use real personal data or benchmark test text.

## License

Apache-2.0
