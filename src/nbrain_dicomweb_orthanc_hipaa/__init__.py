"""Cloud PACS DICOMweb (DICOM PS3.18 QIDO-RS / WADO-RS JSON Model) HIPAA Safe Harbor De-Identification Engine,
Deterministic Longitudinal Date-Shifter, Burned-In Pixel Annotation Detector, and Bilingual Arabic/English
RadLex / SNOMED-CT / ICD-10 Thoracic & Cephalometric Ontology.
Engineered by Eng. Nadeem Mohamed Badr El-Din (https://nadeembadr.com) at NBrain (https://nbra.in).
"""
from __future__ import annotations

import copy
import hashlib
import hmac
from datetime import datetime, timedelta
from typing import Any, Dict, List

# 19 HIPAA Safe Harbor DICOM Tag Hex Keys (GGGGEEEE uppercase, PS3.18 JSON format)
HIPAA_PHI_JSON_TAGS = {
    "00100010",  # PatientName
    "00100020",  # PatientID
    "00100030",  # PatientBirthDate
    "00100032",  # PatientBirthTime
    "00101000",  # OtherPatientIDs
    "00101001",  # OtherPatientNames
    "00101040",  # PatientAddress
    "00102154",  # PatientTelephoneNumbers
    "00080050",  # AccessionNumber
    "00080080",  # InstitutionName
    "00080081",  # InstitutionAddress
    "00080090",  # ReferringPhysicianName
    "00080092",  # ReferringPhysicianAddress
    "00080094",  # ReferringPhysicianTelephoneNumbers
    "00081048",  # PhysiciansOfRecord
    "00081050",  # PerformingPhysicianName
    "00081070",  # OperatorsName
    "00200010",  # StudyID
    "00321032",  # RequestingPhysician
}

DATE_TAGS = {"00080020", "00080021", "00080022", "00080023"}  # StudyDate, SeriesDate, AcquisitionDate, ContentDate
UID_TAGS = {"0020000D", "0020000E", "00080018"}  # StudyInstanceUID, SeriesInstanceUID, SOPInstanceUID
SECONDARY_CAPTURE_SOP_PREFIX = "1.2.840.10008.5.1.4.1.1.7"

# Standardized Bilingual Arabic/English Clinical Ontology (14 Nabd Masr Thoracic Findings)
NABD_MASR_CXR14_ONTOLOGY: List[Dict[str, str]] = [
    {"id": "atelectasis", "en": "Atelectasis", "ar": "انخماص الرئة", "radlex": "RID28493", "snomed": "46621007", "icd10": "J98.11"},
    {"id": "cardiomegaly", "en": "Cardiomegaly", "ar": "تضخم القلب", "radlex": "RID5045", "snomed": "8186001", "icd10": "I51.7"},
    {"id": "effusion", "en": "Pleural Effusion", "ar": "ارتشاح بلوري", "radlex": "RID34539", "snomed": "60046008", "icd10": "J90"},
    {"id": "infiltration", "en": "Pulmonary Infiltrate", "ar": "ارتشاح رئوي", "radlex": "RID28509", "snomed": "44681009", "icd10": "R91.8"},
    {"id": "mass", "en": "Pulmonary Mass", "ar": "كتلة رئوية", "radlex": "RID3874", "snomed": "309529002", "icd10": "R91.8"},
    {"id": "nodule", "en": "Pulmonary Nodule", "ar": "عقيدة رئوية", "radlex": "RID3875", "snomed": "427359005", "icd10": "R91.1"},
    {"id": "pneumonia", "en": "Pneumonia", "ar": "التهاب رئوي", "radlex": "RID5350", "snomed": "233604007", "icd10": "J18.9"},
    {"id": "pneumothorax", "en": "Pneumothorax", "ar": "استرواح الصدر", "radlex": "RID5352", "snomed": "36118008", "icd10": "J93.9"},
    {"id": "consolidation", "en": "Lung Consolidation", "ar": "تكثف رئوي", "radlex": "RID43255", "snomed": "95436008", "icd10": "J18.1"},
    {"id": "edema", "en": "Pulmonary Edema", "ar": "وذمة رئوية", "radlex": "RID5345", "snomed": "19242006", "icd10": "J81.1"},
    {"id": "emphysema", "en": "Pulmonary Emphysema", "ar": "انتفاخ الرئة", "radlex": "RID4799", "snomed": "87433001", "icd10": "J43.9"},
    {"id": "fibrosis", "en": "Pulmonary Fibrosis", "ar": "تليف رئوي", "radlex": "RID5347", "snomed": "51615001", "icd10": "J84.10"},
    {"id": "pleural_thickening", "en": "Pleural Thickening", "ar": "تسمك الغشاء البلوري", "radlex": "RID34542", "snomed": "266353003", "icd10": "J92.9"},
    {"id": "hernia", "en": "Hiatal / Diaphragmatic Hernia", "ar": "فتق الحجاب الحاجز", "radlex": "RID3898", "snomed": "39839004", "icd10": "K44.9"},
]


def _hmac_hex(secret: bytes, payload: str) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _deterministic_uid(secret: bytes, orig_uid: str) -> str:
    digest_int = int(_hmac_hex(secret, "UID:" + orig_uid)[:30], 16)
    return f"2.25.{digest_int}"


def _shift_dicom_date(da_str: str, offset_days: int) -> str:
    dt = datetime.strptime(da_str[:8], "%Y%m%d") - timedelta(days=offset_days)
    return dt.strftime("%Y%m%d")


def sanitize_dicomweb_json(
    dicom_json: Dict[str, Dict[str, Any]],
    hmac_secret: str,
    strip_private_odd_groups: bool = True,
) -> Dict[str, Any]:
    """De-identifies a DICOM PS3.18 JSON object (QIDO-RS / WADO-RS metadata) under HIPAA Safe Harbor
    while preserving longitudinal inter-study day intervals and flagging burned-in pixel PHI risks.
    """
    secret = hmac_secret.encode("utf-8")
    out: Dict[str, Dict[str, Any]] = {}

    raw_pid = str((dicom_json.get("00100020") or {}).get("Value", ["UNKNOWN"])[0])
    pseudo_pid = "NBRAIN-" + _hmac_hex(secret, "PID:" + raw_pid)[:16].upper()
    day_offset = 30 + (int(_hmac_hex(secret, "OFFSET:" + raw_pid)[:8], 16) % 330)

    burned_in_val = str((dicom_json.get("00280301") or {}).get("Value", ["NO"])[0]).upper()
    sop_class = str((dicom_json.get("00080016") or {}).get("Value", [""])[0])
    modality = str((dicom_json.get("00080060") or {}).get("Value", [""])[0]).upper()
    burned_in_risk = (
        burned_in_val == "YES"
        or sop_class.startswith(SECONDARY_CAPTURE_SOP_PREFIX)
        or modality in {"US", "ES", "OT"}
    )

    scrubbed_count = 0
    for tag, elem in dicom_json.items():
        t_up = tag.upper()
        if len(t_up) != 8:
            continue
        group_int = int(t_up[:4], 16)
        if strip_private_odd_groups and (group_int % 2 == 1):
            scrubbed_count += 1
            continue
        if t_up == "00100020":
            out[t_up] = {"vr": "LO", "Value": [pseudo_pid]}
            scrubbed_count += 1
        elif t_up in HIPAA_PHI_JSON_TAGS:
            scrubbed_count += 1
            continue
        elif t_up in DATE_TAGS and elem.get("Value"):
            out[t_up] = {"vr": "DA", "Value": [_shift_dicom_date(str(elem["Value"][0]), day_offset)]}
        elif t_up in UID_TAGS and elem.get("Value"):
            out[t_up] = {"vr": "UI", "Value": [_deterministic_uid(secret, str(elem["Value"][0]))]}
        else:
            out[t_up] = copy.deepcopy(elem)

    out["00120062"] = {"vr": "CS", "Value": ["YES"]}  # PatientIdentityRemoved
    return {
        "dicomweb_json": out,
        "pseudonym_patient_id": pseudo_pid,
        "longitudinal_shift_days": day_offset,
        "scrubbed_tags_count": scrubbed_count,
        "burned_in_pixel_phi_risk": burned_in_risk,
        "clinical_warning": (
            "HIGH RISK: BurnedInAnnotation=YES or Secondary Capture/Ultrasound modality detected; run OCR pixel redaction before external AI sharing."
            if burned_in_risk
            else "Header & private odd-group tags de-identified; still verify pixel borders before public dataset release."
        ),
    }


def lookup_cxr14_ontology(finding_id: str) -> Dict[str, str] | None:
    key = finding_id.strip().lower()
    for item in NABD_MASR_CXR14_ONTOLOGY:
        if item["id"] == key or item["en"].lower() == key:
            return item
    return None
