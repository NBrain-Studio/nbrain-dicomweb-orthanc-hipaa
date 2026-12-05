# `nbrain-dicomweb-orthanc-hipaa` — Cloud PACS `DICOMweb` (`QIDO-RS` / `WADO-RS` PS3.18 JSON) HIPAA De-Identification Engine & Bilingual `RadLex` / `SNOMED-CT` / `ICD-10` Ontology

Engineered by **[Eng. Nadeem Mohamed Badr El-Din](https://nadeembadr.com)** ([ORCID `0009-0005-5836-2631`](https://orcid.org/0009-0005-5836-2631)) — Founder of **[NBrain (`nbra.in`)](https://nbra.in)**.

- **DICOM PS3.18 JSON Metadata Sanitizer:** Strips 19 HIPAA Safe Harbor PHI tags + odd-group proprietary vendor tags from **Orthanc / dcm4chee / Google Cloud Healthcare API `QIDO-RS` & `WADO-RS` JSON** streams.
- **Deterministic HMAC Longitudinal Date-Shifter & RFC-4122 `2.25.*` UID Remapper:** Preserves exact multi-visit inter-study day intervals without exposing calendar dates.
- **Burned-In Pixel PHI Risk Detector (`0028,0301`, Secondary Capture SOP & Ultrasound/Endoscopy gates).**
- **Bilingual Arabic + English `RadLex` + `SNOMED-CT` + `ICD-10` Ontology** for all 14 *Nabd Masr* (`94.99%` AUROC, CERN DOI [`10.5281/zenodo.24861741`](https://doi.org/10.5281/zenodo.24861741)) thoracic findings.
