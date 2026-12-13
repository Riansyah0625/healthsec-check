#!/usr/bin/env python3
"""HealthSec Check - prototipe penilaian keamanan aplikasi kesehatan digital.

Menilai kontrol keamanan/privasi dari profil aplikasi (JSON) dan menghasilkan
skor risiko serta rekomendasi perbaikan prioritas. Dirancang untuk lingkungan
uji dan data sintetis; tidak mengakses data pasien asli.
"""
import json
import sys

CONTROLS = [
    ("mfa_admin", "Autentikasi", "MFA untuk akun admin/tenaga kesehatan", 10),
    ("role_based_access", "Otorisasi", "Pemisahan hak akses berbasis peran", 10),
    ("idor_protection", "Otorisasi", "Perlindungan akses objek antar-pasien (IDOR/BOLA)", 10),
    ("encryption_in_transit", "Data", "Enkripsi data saat dikirim (TLS)", 8),
    ("encryption_at_rest", "Data", "Enkripsi data saat disimpan", 8),
    ("audit_logging", "Pemantauan", "Pencatatan akses rekam medis", 7),
    ("session_timeout", "Autentikasi", "Batas waktu sesi dan pencabutan token", 6),
    ("file_upload_validation", "Aplikasi", "Validasi unggahan berkas", 6),
    ("api_rate_limit", "API", "Pembatasan laju dan autentikasi API", 6),
    ("privacy_notice", "Privasi", "Pemberitahuan privasi dan persetujuan pengguna", 6),
    ("data_retention", "Privasi", "Kebijakan retensi dan penghapusan data", 5),
    ("backup_restore_test", "Operasional", "Cadangan data dan uji pemulihan", 5),
    ("vuln_management", "Operasional", "Manajemen kerentanan dan pembaruan berkala", 7),
    ("incident_response", "Operasional", "Prosedur respons insiden keamanan", 6),
]

RECOMMENDATIONS = {
    "mfa_admin": "Aktifkan MFA wajib untuk admin dan tenaga kesehatan.",
    "role_based_access": "Terapkan hak akses minimum per peran dan tinjau berkala.",
    "idor_protection": "Periksa otorisasi objek di server pada setiap permintaan data pasien.",
    "encryption_in_transit": "Paksa HTTPS/TLS modern di semua layanan dan API.",
    "encryption_at_rest": "Enkripsi basis data dan cadangan; kelola kunci secara terpisah.",
    "audit_logging": "Catat siapa mengakses rekam medis apa dan kapan; pantau anomali.",
    "session_timeout": "Terapkan timeout sesi dan pencabutan token saat logout/ganti password.",
    "file_upload_validation": "Batasi tipe/ukuran berkas, pindai malware, simpan di luar web root.",
    "api_rate_limit": "Beri autentikasi, rate limit, dan validasi skema pada API.",
    "privacy_notice": "Sediakan pemberitahuan privasi yang jelas dan persetujuan eksplisit.",
    "data_retention": "Tetapkan masa simpan dan prosedur penghapusan data yang aman.",
    "backup_restore_test": "Uji pemulihan cadangan secara berkala, bukan hanya membuat cadangan.",
    "vuln_management": "Jadwalkan pemindaian kerentanan dan penambalan prioritas kritis.",
    "incident_response": "Siapkan prosedur insiden, kontak penanggung jawab, dan simulasi.",
}


def assess(profile: dict) -> dict:
    total = sum(weight for _, _, _, weight in CONTROLS)
    earned = 0
    findings = []
    for key, domain, label, weight in CONTROLS:
        status = str(profile.get(key, "belum")).lower()
        if status in ("ya", "ada", "true", "1"):
            earned += weight
        elif status in ("sebagian", "partial"):
            earned += weight / 2
            findings.append((weight / 2, domain, label, "Sebagian", RECOMMENDATIONS[key]))
        else:
            findings.append((weight, domain, label, "Belum ada", RECOMMENDATIONS[key]))
    score = round(earned / total * 100, 1)
    if score >= 85:
        grade = "Baik"
    elif score >= 70:
        grade = "Cukup"
    elif score >= 50:
        grade = "Perlu perbaikan"
    else:
        grade = "Risiko tinggi"
    findings.sort(reverse=True)
    return {
        "aplikasi": profile.get("nama_aplikasi", "Aplikasi uji sintetis"),
        "skor": score,
        "kategori": grade,
        "temuan_prioritas": [
            {"domain": d, "kontrol": label, "status": s, "rekomendasi": r}
            for _, d, label, s, r in findings
        ],
    }


def main() -> None:
    path = sys.argv[1] if len(sys.argv) > 1 else "profil-uji-sintetis.json"
    with open(path, encoding="utf-8") as fh:
        profile = json.load(fh)
    result = assess(profile)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
