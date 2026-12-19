"""Signed payload schema (v1) and per-document-type validation rules (spec 6.3 for the driver's licence).

Document types: DRIVERS_LICENCE, PASSPORT, NATIONAL_ID, HEALTH_CARD. Each has its own subject model, its own
number format and its own validity rules; the signed envelope is shared."""
from __future__ import annotations

import datetime as dt
import re
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

NAME_RE = re.compile(r"^[^\W\d_]+(?:[ '\-][^\W\d_]+)*$", re.UNICODE)
LICENCE_RE = re.compile(r"^DL-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-\d{2}$")


def number_re(prefix: str) -> re.Pattern:
    return re.compile(rf"^{prefix}-[0-9A-HJKMNP-TV-Z]{{4}}-[0-9A-HJKMNP-TV-Z]{{4}}-\d{{2}}$")

HEX512_RE = re.compile(r"^[0-9a-f]{128}$")
ISO_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
MIN_AGE_AT_ISSUE = 16
MAX_VALIDITY_YEARS = 10

SEX = Literal["F", "M", "X"]
EYE = Literal["BLK", "BLU", "BRN", "GRY", "GRN", "HAZ", "MAR", "PNK", "DIC", "UNK"]
CONDITIONS = Literal["CORRECTIVE_LENSES", "HEARING_AID", "AUTOMATIC_ONLY", "DAYLIGHT_ONLY",
                     "PROSTHETIC", "NONE_SPECIFIED"]


def _strict_name(v: str) -> str:
    v = v.strip()
    if not 1 <= len(v) <= 100 or not NAME_RE.match(v):
        raise ValueError("1-100 characters: Unicode letters, spaces, '-' and apostrophe only")
    return v


def add_years(d: dt.date, years: int) -> dt.date:
    try:
        return d.replace(year=d.year + years)
    except ValueError:  # 29 Feb
        return d.replace(year=d.year + years, day=28)


def age_on(dob: dt.date, on: dt.date) -> int:
    return on.year - dob.year - ((on.month, on.day) < (dob.month, dob.day))


# Canadian addressing (ISO 3166-2:CA province and territory codes; Canada Post postal-code format).
# The first letter of a postal code identifies the province or territory it belongs to.
CA_FSA = {"AB": "T", "BC": "V", "MB": "R", "NB": "E", "NL": "A", "NS": "B", "NT": "X", "NU": "X", "ON": "KLMNP",
          "PE": "C", "QC": "GHJ", "SK": "S", "YT": "Y"}
CA_POSTAL_RE = re.compile(r"^[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z] ?\d[ABCEGHJ-NPRSTV-Z]\d$")


class Address(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    street: str = Field(min_length=1, max_length=100)
    city: str = Field(min_length=1, max_length=100)
    region: str = Field(min_length=1, max_length=100)
    postal_code: str = Field(min_length=1, max_length=100)
    country: str = Field(pattern=r"^[A-Z]{2}$")  # ISO 3166-1 alpha-2

    @model_validator(mode="after")
    def _canadian_address(self):
        if self.country != "CA":
            return self
        region = self.region.upper()
        if region not in CA_FSA:
            raise ValueError("region must be a Canadian province or territory code, e.g. ON, QC, BC")
        postal = self.postal_code.upper().strip()
        if not CA_POSTAL_RE.match(postal):
            raise ValueError("postal code must look like A1A 1A1")
        postal = postal.replace(" ", "")
        if postal[0] not in CA_FSA[region]:
            raise ValueError(f"postal code {postal[:3]} does not belong to {region}")
        self.region, self.postal_code = region, f"{postal[:3]} {postal[3:]}"
        return self


class Issuer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    name: str


class LicenceInput(BaseModel):
    """Fields an officer supplies. licence_number, doc_id and dates of signing are system-generated."""
    model_config = ConfigDict(extra="forbid")
    family_name: str
    given_names: str
    date_of_birth: dt.date
    address: Address
    licence_classes: list[str] = Field(min_length=1, max_length=12)
    issue_date: dt.date | None = None
    expiry_date: dt.date | None = None
    sex: SEX                                                  # required on a Canadian-style licence
    height_cm: int = Field(ge=50, le=260)                     # required
    eye_colour: EYE                                           # required
    conditions: list[CONDITIONS] | None = None
    holder_id: str | None = Field(default=None, description="Existing holder to attach the licence to")
    holder_phone: str | None = Field(default=None, max_length=24, description=(
        "The holder's mobile number (+14165550123). Not printed or signed; used only to send the holder's "
        "consent code when an officer asks for full details."))

    _fam = field_validator("family_name", "given_names")(_strict_name)

    @field_validator("licence_classes")
    @classmethod
    def _unique_classes(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v):
            raise ValueError("duplicate licence classes")
        return v


class Subject(BaseModel):
    model_config = ConfigDict(extra="forbid")
    licence_number: str
    family_name: str
    given_names: str
    date_of_birth: dt.date
    address: Address
    licence_classes: list[str] = Field(min_length=1)
    issue_date: dt.date
    expiry_date: dt.date
    sex: SEX | None = None
    height_cm: int | None = Field(default=None, ge=50, le=260)
    eye_colour: EYE | None = None
    conditions: list[CONDITIONS] | None = None

    @field_validator("licence_number")
    @classmethod
    def _lic(cls, v: str) -> str:
        if not LICENCE_RE.match(v):
            raise ValueError("bad licence number format")
        return v

    @model_validator(mode="after")
    def _dates(self):
        if self.expiry_date <= self.issue_date:
            raise ValueError("expiry must be after issue")
        if self.expiry_date > add_years(self.issue_date, MAX_VALIDITY_YEARS):
            raise ValueError("expiry more than 10 years after issue")
        if age_on(self.date_of_birth, self.issue_date) < MIN_AGE_AT_ISSUE:
            raise ValueError("applicant under minimum age at issue")
        return self


class _SubjectBase(BaseModel):
    """Shared rules: names, dates and validity length. Subclasses add their own number field and extras."""
    model_config = ConfigDict(extra="forbid")
    family_name: str
    given_names: str
    date_of_birth: dt.date
    issue_date: dt.date
    expiry_date: dt.date

    MAX_YEARS: ClassVar[int] = 10
    NUMBER_FIELD: ClassVar[str] = ""
    PREFIX: ClassVar[str] = ""

    @model_validator(mode="after")
    def _common(self):
        if self.expiry_date <= self.issue_date:
            raise ValueError("expiry must be after issue")
        if self.expiry_date > add_years(self.issue_date, self.MAX_YEARS):
            raise ValueError(f"expiry more than {self.MAX_YEARS} years after issue")
        if self.date_of_birth > self.issue_date:
            raise ValueError("date of birth is after the issue date")
        number = getattr(self, self.NUMBER_FIELD)
        if self.PREFIX and not number_re(self.PREFIX).match(number):
            raise ValueError("bad document number format")
        return self


class PassportSubject(_SubjectBase):
    MAX_YEARS: ClassVar[int] = 10
    NUMBER_FIELD: ClassVar[str] = "passport_number"
    PREFIX: ClassVar[str] = "PP"
    passport_number: str
    sex: SEX
    nationality: str = Field(pattern=r"^[A-Z]{2}$")
    place_of_birth: str = Field(min_length=1, max_length=100)


class NationalIdSubject(_SubjectBase):
    MAX_YEARS: ClassVar[int] = 10
    NUMBER_FIELD: ClassVar[str] = "id_number"
    PREFIX: ClassVar[str] = "ID"
    id_number: str
    address: Address
    sex: SEX | None = None


class HealthCardSubject(_SubjectBase):
    MAX_YEARS: ClassVar[int] = 5
    NUMBER_FIELD: ClassVar[str] = "card_number"
    PREFIX: ClassVar[str] = "HC"
    card_number: str
    region: str = Field(min_length=1, max_length=100)


class _InputBase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    family_name: str
    given_names: str
    date_of_birth: dt.date
    issue_date: dt.date | None = None
    expiry_date: dt.date | None = None
    holder_id: str | None = Field(default=None, description="Existing holder to attach the document to")
    holder_phone: str | None = Field(default=None, max_length=24, description="Holder's mobile number for consent codes")
    _fam = field_validator("family_name", "given_names")(_strict_name)


class PassportInput(_InputBase):
    sex: SEX
    nationality: str = Field(pattern=r"^[A-Z]{2}$")
    place_of_birth: str = Field(min_length=1, max_length=100)


class NationalIdInput(_InputBase):
    address: Address
    sex: SEX | None = None


class HealthCardInput(_InputBase):
    region: str = Field(min_length=1, max_length=100)


class DocSpec:
    def __init__(self, code, title, input_model, subject_model, prefix, number_field, default_years):
        self.code, self.title, self.input_model, self.subject_model = code, title, input_model, subject_model
        self.prefix, self.number_field, self.default_years = prefix, number_field, default_years


DOC_TYPES: dict[str, DocSpec] = {d.code: d for d in (
    DocSpec("DRIVERS_LICENCE", "DRIVER'S LICENCE", LicenceInput, Subject, "DL", "licence_number", 5),
    DocSpec("PASSPORT", "PASSPORT", PassportInput, PassportSubject, "PP", "passport_number", 10),
    DocSpec("NATIONAL_ID", "NATIONAL ID CARD", NationalIdInput, NationalIdSubject, "ID", "id_number", 10),
    DocSpec("HEALTH_CARD", "HEALTH CARD", HealthCardInput, HealthCardSubject, "HC", "card_number", 5),
)}
DocType = Literal["DRIVERS_LICENCE", "PASSPORT", "NATIONAL_ID", "HEALTH_CARD"]


class PayloadV1(BaseModel):
    """The trusted, signed payload. `extra=forbid` so unknown keys are MALFORMED, not ignored.

    `subject` is validated against the model of its `doc_type`, so a passport cannot carry licence fields."""
    model_config = ConfigDict(extra="forbid")
    v: Literal[1]
    doc_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    doc_type: DocType
    issuer: Issuer
    subject: Any
    photo_sha512: str = Field(pattern=HEX512_RE.pattern)
    iat: str = Field(pattern=ISO_Z_RE.pattern)
    nbf: str = Field(pattern=ISO_Z_RE.pattern)
    exp: str = Field(pattern=ISO_Z_RE.pattern)

    @field_validator("subject", mode="before")
    @classmethod
    def _subject_by_type(cls, v, info):
        spec = DOC_TYPES.get(info.data.get("doc_type"))
        if spec is None:
            raise ValueError("unsupported document type")
        return spec.subject_model.model_validate(v)

    def times(self) -> tuple[dt.datetime, dt.datetime, dt.datetime]:
        f = "%Y-%m-%dT%H:%M:%SZ"
        p = lambda s: dt.datetime.strptime(s, f).replace(tzinfo=dt.UTC)  # noqa: E731
        return p(self.iat), p(self.nbf), p(self.exp)


def parse_payload(obj: dict) -> PayloadV1:
    """Select the schema by `v` and `doc_type`; raises pydantic ValidationError/ValueError."""
    if not isinstance(obj, dict) or obj.get("v") != 1:
        raise ValueError("unsupported payload version")
    if obj.get("doc_type") not in DOC_TYPES:
        raise ValueError("unsupported document type")
    return PayloadV1.model_validate(obj)
