"""Pattern table for the PII and secret scanner.

Two rule families: shape rules (the value identifies itself: email, MAC, key prefixes) and cue rules (a generic
value is only accepted after a field name such as "passport no:"). The span is group `v` when present, else the match.
Written from public formats; tune only on your own validation data, never on benchmark files.
"""

import re
from typing import Callable, List, NamedTuple, Optional

from .validators import iban_valid, luhn_valid


class RegexRule(NamedTuple):
    pattern: "re.Pattern[str]"
    label: str
    confidence: float
    valid: Optional[Callable[[str], bool]] = None


# Between a field name and its value: closing quote, separator, opening quote. Bounded, so it cannot backtrack badly.
_SEP = r"[\"'*\\)]{0,3}[ \t]{0,3}(?:(?:is|was|ist|lautet|est|es)[ \t])?(?:[:=#|]|=>)?[*\\]{0,2}[ \t]{0,3}[\"'`\\]{0,3}(?:\((?!\d{1,5}\)))?"
_NUM = r"(?:[ _-]?(?:number|num|no|nr|nummer|n[uú]mero|num[eé]ro|id|code)\b\.?)?"
_END = r"(?![\w-])"
_ID = r"(?=[A-Z0-9/-]*\d)[A-Z0-9](?:[A-Z0-9/-]{3,23})[A-Z0-9]"  # at least one digit
_MONTH = (
    r"(?:Jan(?:uary|uar|vier)?|Feb(?:ruary|ruar)?|f[eé]vrier|Mar(?:ch|s)?|März|Apr(?:il)?|avril|May|Mai|June?|Juni|juin|"
    r"July?|Juli|juillet|Aug(?:ust)?|août|Sep(?:t(?:ember)?)?|septembre|O[ck]t(?:ober|obre)?|Nov(?:ember|embre)?|"
    r"De[cz](?:ember)?|d[eé]cembre|enero|febrero|marzo|abril|mayo|junio|julio|agosto|septiembre|octubre|noviembre|"
    r"diciembre)"
)
_DAY, _MON = r"(?:0?[1-9]|[12]\d|3[01])", r"(?:0?[1-9]|1[0-2])"
_DATE = (
    r"(?:(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    rf"|{_DAY}[./-]{_MON}[./-](?:19|20)\d{{2}}|{_MON}/{_DAY}/(?:19|20)\d{{2}}"
    rf"|{_DAY}(?:st|nd|rd|th|\.)?[ ](?:of[ ]|de[ ])?(?i:{_MONTH})\.?,?[ ](?:de[ ])?(?:19|20)\d{{2}}"
    rf"|(?i:{_MONTH})\.?[ ]{_DAY}(?:st|nd|rd|th)?,?[ ](?:19|20)\d{{2}})"
)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_NAME = r"[A-ZÀ-ÖØ-Þ][\w'’-]+"


def _shape(pattern: str, label: str, confidence: float, valid: Optional[Callable[[str], bool]] = None) -> RegexRule:
    return RegexRule(re.compile(pattern), label, confidence, valid)


def _cue(cue: str, value: str, label: str, confidence: float = 0.90) -> RegexRule:
    return RegexRule(re.compile(rf"(?<![A-Za-z])(?i:{cue})(?![A-Za-z/-]){_SEP}(?P<v>{value})"), label, confidence)


def _field(cue: str, value: str, label: str, confidence: float = 0.90) -> RegexRule:
    """Like `_cue`, but the field name must be followed by `:` or `=` (for names that are also ordinary words)."""
    return _cue(rf"(?:{cue})(?=[\"'*\\)]{{0,3}}[ \t]{{0,3}}[:=])", value, label, confidence)


def _aba_valid(raw: str) -> bool:
    return sum(int(c) * w for c, w in zip(raw, (3, 7, 1) * 3)) % 10 == 0


def _phone_valid(raw: str) -> bool:
    return 7 <= sum(c.isdigit() for c in raw) <= 15


RULES: List[RegexRule] = [
    # --- Secrets ---
    _shape(
        r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----[\s\S]{0,8000}?-----END \1-----", "private_key", 0.999
    ),
    _shape(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?", "jwt_token", 0.995),
    _shape(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{22,}", "oauth_bearer_token", 0.99),
    _shape(r"\bglpat-[A-Za-z0-9_-]{20,}|\bxox[abeoprs]-[A-Za-z0-9-]{10,}", "oauth_bearer_token", 0.99),
    _shape(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", "cloud_access_key", 0.99),
    _shape(
        r"\b(?:sk|pk|rk)[_-][A-Za-z0-9_-]{20,}|\bAIza[0-9A-Za-z_-]{35}|\bhf_[A-Za-z0-9]{30,}|\bnpm_[A-Za-z0-9]{36}"
        r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|\b(?:dop_v1|shpat|whsec)_[A-Za-z0-9]{20,}",
        "api_key", 0.99,
    ),
    _shape(r"\b(?:key|secret|token)[-_](?=[A-Za-z0-9]*\d)[A-Za-z0-9]{24,}\b", "api_key", 0.97),
    _cue(
        r"(?:api|secret|access|auth|client|account|encryption|signing|session|bearer|refresh|shared)"
        r"[ _-]?(?:access[ _-]?)?(?:key|secret|token)(?:[ _-]?id)?|\bsecret|token|bearer|recovery",
        r"(?=[A-Za-z0-9+/_.=-]*\d)[A-Za-z0-9+_.=-][A-Za-z0-9+/_.=-]{13,200}(?<![.=])={0,2}", "api_key", 0.91,
    ),
    _cue(
        r"pass(?:word|wd|phrase|code|wort)|kennwort|passwort|contrase[nñ]a|mot de passe|pwd",
        r"(?![<$%{\[])(?=[^\s\"'`,;]*[\d!@#$%^&*()_+=-])[^\s\"'`,;]{6,64}(?<![.)}\]>])", "password", 0.92,
    ),
    # --- Network ---
    _shape(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b", "email", 0.99),
    _shape(r"\b(?:postgres(?:ql)?|mysql|mongodb|rediss?|amqps?)(?:\+\w+)?://[^\s\"'<>`]+", "database_connection_uri", 0.992),
    _shape(r"\bhttps?://[^\s\"'<>`)\]}]*[^\s\"'<>`)\]}.,;:!?]", "hostname_or_endpoint", 0.90),
    _shape(
        r"(?<![\w.@/-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,6}(?:internal|local|corp|lan|intranet)\b(?![.-]\w)",
        "hostname_or_endpoint", 0.94,
    ),
    _shape(rf"(?<![\w.])(?:{_OCTET}\.){{3}}{_OCTET}(?![\w]|\.\d)", "ip_address", 0.95),
    _shape(
        r"(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?=[0-9a-f:]*\d)(?:[0-9a-f]{1,4}:){2,6}:(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4})(?![\w:])",
        "ip_address", 0.95,
    ),
    _shape(r"(?<![\w:-])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![\w:-])|(?<![\w:-])(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}(?![\w:-])", "mac_address", 0.98),
    # OpenSSH auth-log lines name the user without a field label.
    _shape(r"(?:[Ii]nvalid user|[Ff]ailed (?:password|publickey|none) for(?: invalid user)?|Accepted (?:password|publickey) for|session (?:opened|closed) for user) (?P<v>[A-Za-z_][\w.-]{0,31})(?= from\b| by\b|\(| \[|$)", "username", 0.88),
    _field(r"user[ _-]?name|login|user[ _-]?handle|nutzername|benutzername|\buser(?=[\"']?[ ]?[:=])|usuario", r"@?[A-Za-z][\w.-]{2,31}(?<![.-])(?![\w@])(?<!name)", "username", 0.80),
    # --- Payment ---
    _shape(r"(?<![\w.-])(?:\d[ -]?){12,18}\d(?![\w-])", "credit_card_number", 0.97, luhn_valid),
    _cue(r"(?:credit|debit|payment)?[ _-]?card" + _NUM + r"|\bpan|kartennummer", r"(?:\d{4}[ -]?){3}\d{1,7}|3\d{3}[ -]?\d{6}[ -]?\d{5}", "credit_card_number", 0.96),
    _cue(r"(?:card[ _-]?)?(?:cvv2?|cvc2?|security code)", r"\d{3,4}" + _END, "card_cvv", 0.96),
    _cue(r"(?:card[ _-]?)?exp(?:iry|iration|ires)?(?:[ _-]?date)?|valid thru", r"(?:0[1-9]|1[0-2])/(?:20)?\d{2}(?![\d/])", "card_expiry", 0.96),
    _shape(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b", "iban", 0.98, iban_valid),
    # shortcut: IBAN shape without a valid checksum is kept at lower confidence; drop it if precision matters more
    _shape(r"\b[A-Z]{2}\d{2}(?=(?:[A-Z]*\d){10})[A-Z0-9]{11,30}\b", "iban", 0.90),
    _cue(r"\biban", r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b|[A-Z]{2}\d{2}(?:[ ][A-Z0-9]{4}){2,7}(?:[ ][A-Z0-9]{1,3}\b)?", "iban", 0.98),
    _cue(r"(?:aba|bank)?[ _-]?routing(?:[ _-]?transit)?" + _NUM + r"|\baba" + _NUM, r"\d{9}" + _END, "routing_number", 0.96),
    _cue(r"swift(?:[ _/-]?bic)?(?:[ _-]?code)?|\bbic(?:[ _-]?code)?", r"[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b", "swift_bic", 0.93),
    _cue(r"(?:bank|checking|savings)[ _-]?(?:bank[ _-]?)?account" + _NUM + r"|kontonummer|account number|bban", r"\d{6,18}" + _END, "bank_account", 0.93),
    _shape(r"\b0x[a-fA-F0-9]{40}\b|\bbc1[a-z0-9]{25,60}\b", "crypto_address", 0.98),
    _shape(r"\b[13](?=[a-zA-Z]*\d)(?=[a-z0-9]*[A-Z])[1-9A-HJ-NP-Za-km-z]{25,34}\b", "crypto_address", 0.90),
    # --- Government identifiers ---
    _shape(r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])", "ssn", 0.95),
    _cue(r"\bssn|social security" + _NUM, r"\d{3}[ -]?\d{2}[ -]?\d{4}" + _END, "ssn", 0.96),
    _cue(r"passport" + _NUM + r"|reisepass(?:nummer)?|pasaporte|passeport", r"[A-Z]{0,2}\d{6,9}[A-Z]?" + _END, "passport_number", 0.95),
    _cue(r"driver'?s?[ _-]?licen[sc]e" + _NUM + r"|f[uü]hrerschein(?:nummer)?|driving licen[sc]e" + _NUM, _ID + _END, "drivers_license_number", 0.95),
    _cue(r"(?<!driver )(?<!drivers )(?<!driver's )(?:professional |medical |bar )?licen[sc]e" + r"[ _-]?(?:number|num|no)\.?", r"[A-Z]{2,4}-?\d{4,9}" + _END, "license_number", 0.93),
    _cue(
        r"tax[ _-]?(?:id(?:entification)?)" + _NUM + r"|tax[ _-]?(?:number|no)|\bein|\btin|steuer(?:nummer|-?id(?:entifikationsnummer)?)"
        r"|vat[ _-]?(?:id|no|number|reg)\.?|ust-?id(?:-?nr)?\.?|codice fiscale|partita iva|num[eé]ro de tva",
        r"(?=[A-Z0-9/ -]*\d)[A-Z]{0,3}[A-Z0-9](?:[A-Z0-9/-]{5,18})[A-Z0-9]" + _END, "tax_id", 0.955,
    ),
    _cue(
        r"national[ _-]?(?:id(?:entity|entification)?)(?:[ _-](?:card|document))?" + _NUM + r"|(?:dni|nif|nie)(?:/nif)?" + _NUM
        + r"|\bnir|s[eé]curit[eé] sociale|\bpesel|\bbsn|personalausweis(?:nummer)?|identity card" + _NUM + r"|id card" + _NUM,
        r"[A-Z]?\d{6,15}(?:-?[A-Z])?" + _END, "national_id", 0.955,
    ),
    # --- Contact and location ---
    _shape(r"(?<![\w.+-])\+\d{1,3}(?:[ .-]?\(?\d{1,5}\)?){2,6}(?![\w-])", "phone_number", 0.94, _phone_valid),
    _shape(r"(?<![\w.+-])(?:(?:\+?1|001)[-. ])?(?:\(\d{3}\)[ ]?|\d{3}[-.])\d{3}[-.]\d{4}(?:x\d{1,5})?(?![\w-])", "phone_number", 0.93),
    _cue(
        r"(?:tele?)?phone" + _NUM + r"|mobile" + _NUM + r"|\btel\.?|telefon|handy(?:nummer)?|contact number|cell" + _NUM + r"|t[eé]l[eé]fono?|t[eé]l[eé]phone",
        r"\+?(?:\(\d{1,5}\)|\d)[\d .-]{5,18}\d(?:x\d{1,5})?(?![\w-])", "phone_number", 0.95,
    ),
    _shape(r"\b\d{1,5}[ ](?:[NSEW]\.?[ ])?(?:[A-Z][\w'.]+[ ]){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Square|Terrace|Parkway|Pkwy)\b(?:[ ](?:Apt|Suite|Unit)\.?[ ]\d+)?", "street_address", 0.85),
    _shape(r"\b[A-ZÄÖÜ][a-zäöüß-]*(?:straße|strasse|str\.|allee|gasse|platz|weg|ring)[ ]\d{1,4}(?:[-/]\d{1,4})?[a-z]?\b", "street_address", 0.88),
    _shape(r"\b(?:Berliner|Leipziger|Frankfurter|Hamburger) (?:Straße|Allee|Platz)[ ]\d{1,4}\b", "street_address", 0.85),
    _shape(r"\b\d{1,4}(?:,)?[ ](?:rue|avenue|boulevard|chemin|place|impasse)[ ](?:(?:de|du|des|la|le)[ ]|de l['’])*" + _NAME + rf"(?:[ -]{_NAME}){{0,2}}", "street_address", 0.85),
    _shape(rf"\b(?:Calle|Avenida|Paseo|Plaza|Via|Viale|Piazza|Corso)[ ](?:(?:de|del|della|di|la)[ ])*{_NAME}(?:[ ]{_NAME}){{0,2}},?[ ]\d{{1,4}}\b", "street_address", 0.85),
    _cue(r"zip(?:[ _-]?code)?|post(?:al)?[ _-]?code|\bplz|code postal", r"\d{5}(?:-\d{4})?|[A-Z]{1,2}\d[A-Z\d]?[ ]\d[A-Z]{2}", "postal_code", 0.92),
    _shape(rf"(?<=, )(?P<v>\d{{5}})(?=[ ]{_NAME})", "postal_code", 0.75),
    _shape(r"(?<![\w.-])-?\d{1,2}\.\d{3,8},[ ]?-?\d{1,3}\.\d{3,8}(?!\w|\.\d)", "coordinate", 0.96),
    # --- Dates and time ---
    _cue(r"\bdob|date[ _-]of[ _-]birth|birth[ _-]?date|born(?: on)?|geboren(?: am)?|geburtsdatum|n[eé](?:\(e\)|e)? le|fecha de nacimiento|data di nascita|nato il", _DATE, "date_of_birth", 0.97),
    _shape(rf"(?<![\w./-]){_DATE}(?![\w/-]|[ \]]{{1,2}}\d{{2}}:\d{{2}})", "date", 0.85),
    _shape(r"(?<![\w:.T])(?:1[0-2]|0?[1-9])(?::[0-5]\d){1,2}[ ]?(?:[AaPp]\.?[Mm]\b\.?)", "time", 0.90),
    _shape(r"(?<![\w:.T+\[-])(?<!\d )(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?![\w:,])", "time", 0.70),
    # --- Person context ---
    _field(r"\bage[d]?|\balter|\bedad", r"(?:1[01]\d|[1-9]?\d)(?![\w.:/%-])(?:[ ]years?[ ]old)?", "age", 0.85),
    _shape(r"\b(?:1[01]\d|[1-9]?\d)[ -]years?[ -]old\b", "age", 0.90),
    _field(r"\bgender|\bsex|geschlecht|sexo|sexe", r"(?i:non-binary|female|male|woman|man|transgender|m[aä]nnlich|weiblich|divers)\b", "gender", 0.93),
    _cue(r"nationality|citizenship|nationalit[aä]t|staatsangeh[oö]rigkeit|nacionalidad|nationalit[eé]", r"[A-ZÀ-Þ][a-zà-ÿ]{3,}(?:[ ][A-Z][a-z]+)?", "nationality", 0.93),
    _field(r"(?:birth )?country(?: of (?:birth|residence|origin))?|\bland|\bpays|\bpa[ií]s", r"[A-ZÀ-Þ][a-zà-ÿ]{2,}(?:[ ][A-Z][a-z]+){0,2}", "country", 0.80),
    _shape(r"\b(?:Bachelor|Master|Doctor)[ ]of[ ](?:Science|Arts|Business Administration|Engineering|Laws|Philosophy)(?:[ ]in(?:[ ][A-Z]\w+){1,3})?|\bPh\.D\.(?:[ ]in(?:[ ][A-Z]\w+){1,3})?", "education_level", 0.85),
    _cue(r"medical condition|diagnosed with|diagnosis|diagnose", r"[A-Z][\w'-]+(?:[ ](?:(?:of|the)[ ])?[A-Z0-9][\w'-]+){0,4}", "medical_condition", 0.85),
    _cue(r"occupation|job[ _-]?title|profession|appointed as|serves as|berufsbezeichnung|\bberuf", r"[A-ZÄÖÜ][\w'-]+(?:[ ](?:of[ ])?[A-Z][\w'-]+){0,4}", "occupation", 0.85),
    _field(r"\bcity|\bville|\bstadt|ciudad", rf"{_NAME}(?:[ ]{_NAME}){{0,2}}", "city", 0.75),
    _field(r"\bstate|\bregion|\bprovince|bundesland", r"[A-Z][a-z]{3,}(?:[ ][A-Z][a-z]+)?|[A-Z]{2}\b", "state_or_region", 0.75),
    _cue(r"blood[ _-]?(?:type|group)", r"(?:AB|A|B|O)(?:[+-]|[ ](?i:positive|negative))", "blood_type", 0.95),
    _field(r"employment[ _-]?status", r"(?i:self-employed|unemployed|employed|retired|student|full-time|part-time|freelance|contract(?:or)?)", "employment_status", 0.95),
    _field(r"religion|religious (?:belief|affiliation)|religious_belief", r"[A-Z][a-z]{3,}(?:[ ][A-Z][a-z]+)?", "religious_belief", 0.93),
    _cue(r"sexual orientation|sexuality", r"(?i:heterosexual|homosexual|bisexual|pansexual|asexual|lesbian|gay|queer|straight)\b", "sexuality", 0.95),
    _field(r"race|ethnicity|race[ _/-]ethnicity", r"[A-Z][a-z]{3,}(?:[ -][A-Z][a-z]+){0,2}", "race_ethnicity", 0.90),
    _field(r"political[ _-](?:view|affiliation)s?|political party", r"[A-Z][a-z]{3,}", "political_view", 0.90),
    _cue(r"health[ _-]plan[ _-](?:beneficiary[ _-])?(?:number|id)|beneficiary number", _ID + _END, "health_plan_beneficiary_number", 0.96),
    _cue(r"biometric[ _-](?:id(?:entifier)?)", _ID + _END, "biometric_identifier", 0.96),
    _cue(r"\bimei|device[ _-](?:identifier|serial(?: number)?)", _ID + _END, "device_identifier", 0.96),
    _cue(r"\bvin|vehicle (?:identification number|identifier)", r"[A-HJ-NPR-Z0-9]{17}\b", "vehicle_identifier", 0.96),
    _cue(r"licen[sc]e[ _-]plate" + _NUM + r"|kennzeichen", r"(?=[A-Z0-9 -]*\d)[A-Z0-9]{1,4}(?:[ -]?[A-Z0-9]{1,4}){1,2}\b", "license_plate", 0.95),
    _cue(r"\bfax" + _NUM, r"\+?(?:\(\d{1,5}\)|\d)[\d .-]{5,18}\d(?![\w-])", "fax_number", 0.96),
    # --- Business context ---
    _shape(r"(?<![\w.,])(?:[€$£][ ]?\d{1,3}(?:[.,']?\d{3})*(?:[.,]\d{2})?|\d{1,3}(?:[.,']?\d{3})*(?:[.,]\d{2})?[ ]?(?:€|EUR\b|USD\b|GBP\b|CHF\b))(?![\d])", "currency", 0.80),
    _shape(r"\b\d{1,5}(?:\.\d+)?[ ](?:tablets?|capsules?|vials?|units?|liters?|pieces)\b", "quantity", 0.80),
    _shape(r"\b(?:ACC|ACCT|CUST|USR|EMP|SUB|TKT|CONTR|MRN|INV|FAC)(?:-[A-Z]{2})?(?:-\d{2,10}){1,3}\b", "account_id", 0.86),
    _cue(r"(?:customer|client|account|employee|member|patient|student|contract|case|ticket)[ _-]?(?:id|number|no)\b\.?|kunden(?:nummer|-?nr)\.?|vertragsnummer|\bmrn", _ID + _END, "account_id", 0.90),
    _shape(rf"\b{_NAME}(?:[ ](?:&[ ])?{_NAME}){{0,3}},?[ ](?:GmbH(?: & Co\. KG)?\b|AG\b|SE\b|(?:Inc|Ltd|LLC|Corp)\b\.?|PLC\b|S\.?[Aa]\.?r\.?l\.?|s\.r\.l\.?|S\.A\.|B\.V\.|S\.Coop\.)", "organization", 0.82),
    _shape(rf"\b(?:Mrs?\.|Ms\.|Dr\.|Prof\.|Herr|Frau|M\.|Mme)[ ](?:(?:Dr|Prof)\.[ ]){{0,2}}(?P<v>(?:(?!Dr\b|Prof\b){_NAME})(?:[ ](?:von|van|de|der)\b){{0,2}}(?:[ ]{_NAME}){{0,3}})", "person", 0.80),
    _cue(r"(?:full|first|last|sur|patient|customer|employee|account holder)[ _-]?name|\bname", rf"{_NAME}(?:[ ](?:(?:von|van|de|der|del)[ ]){{0,2}}{_NAME}){{1,3}}", "person", 0.75),
]
RULES.append(_shape(r"(?<!\d)\d{9}(?!\d)(?=[^\n]{0,20}\b(?:ABA|routing)\b)", "routing_number", 0.90, _aba_valid))
