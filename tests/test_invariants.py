"""Bất biến dễ hỏng âm thầm mà không làm chữ ký hay API báo lỗi ngay.

Chạy không cần server hay cơ sở dữ liệu.
"""

from __future__ import annotations

import asyncio
import pathlib
import shutil
import sys
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "agent"))

from app import audit, config, documents, plans, secrets_crypto, security, signing, storage, trust, webhooks  # noqa: E402
from app.errors import ApiError  # noqa: E402
from keysource import KeySourceError, ecdsa_raw_to_der, pss_salt_length  # noqa: E402


# --------------------------------------------------------------------------
# ECDSA: token trả r‖s, CMS cần DER
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "r, s",
    [
        (1, 1),
        (0xFF, 0xFF),  # bit cao bật -> DER phải chèn byte 0x00
        (0x7F, 0x80),
        (2**255 - 1, 2**255 - 1),
        (2**256 - 1, 2**256 - 1),  # tối đa P-256, cả hai cần đệm
        (0x00112233, 0x44556677),  # số nhỏ, không được cắt mất byte 0 đầu
    ],
)
def test_ecdsa_der_khop_voi_chuan(r: int, s: int) -> None:
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    assert ecdsa_raw_to_der(raw) == encode_dss_signature(r, s)
    assert decode_dss_signature(ecdsa_raw_to_der(raw)) == (r, s)


def test_ecdsa_do_dai_le_bi_tu_choi() -> None:
    with pytest.raises(KeySourceError):
        ecdsa_raw_to_der(b"\x01" * 65)


def test_ecdsa_p521_dung_dang_dai_hon_127_byte() -> None:
    r = s = 2**521 - 1
    raw = r.to_bytes(66, "big") + s.to_bytes(66, "big")
    der = ecdsa_raw_to_der(raw)
    assert der == encode_dss_signature(r, s)
    assert der[1] == 0x81  # dạng độ dài dài, 1 byte


# --------------------------------------------------------------------------
# RSA-PSS: salt do server quyết định, agent không được đoán
# --------------------------------------------------------------------------


def test_thieu_salt_thi_tu_choi_ky() -> None:
    with pytest.raises(KeySourceError):
        pss_salt_length({})


def test_salt_lay_dung_gia_tri_server_gui() -> None:
    assert pss_salt_length({"salt_length": 222}) == 222


# --------------------------------------------------------------------------
# Luồng ký: ai được ký, lượt nào
# --------------------------------------------------------------------------


def recipient(order: int, name: str, tax_code: str | None = None) -> dict:
    return {"id": f"rcp_{name}", "routing_order": order, "name": name, "tax_code": tax_code,
            "status": "pending", "role": "signer"}


def in_progress(expires_at: datetime | None = None) -> dict:
    return {"status": "in_progress", "expires_at": expires_at}


def test_mst_quyet_dinh_khi_duoc_khai_bao() -> None:
    r = recipient(1, "Nguyễn Văn A", "0101234567")
    assert documents.identity_matches(r, "CONG TY KHAC HOAN TOAN", "0101234567")
    assert not documents.identity_matches(r, "NGUYEN VAN A", "0107654321")
    assert not documents.identity_matches(r, "NGUYEN VAN A", None)


def test_khong_co_mst_thi_so_ten_bo_dau_ca_chu_d() -> None:
    # "Đ" không tách thành D + dấu khi chuẩn hoá NFD: phải xử lý riêng.
    r = recipient(1, "Đặng Văn Đức")
    assert documents.identity_matches(r, "DANG VAN DUC", None)
    assert documents.identity_matches(r, "dang  van   duc", None)
    assert not documents.identity_matches(r, "DANG VAN DUNG", None)


def test_cung_so_thu_tu_thi_ky_song_song_nhom_sau_doi_nhom_truoc() -> None:
    a, b, c = recipient(1, "A"), recipient(2, "B"), recipient(2, "C")
    everyone, doc = [a, b, c], in_progress()
    assert documents.turn(doc, a, everyone)["can_act"]
    assert documents.turn(doc, b, everyone) == {"can_act": False, "reason": "not_your_turn", "waiting_for": ["A"]}

    a["status"] = "approved"
    assert documents.turn(doc, b, everyone)["can_act"] and documents.turn(doc, c, everyone)["can_act"]

    c["status"] = "signed"
    assert documents.turn(doc, c, everyone)["reason"] == "already_acted"
    assert documents.turn(doc, b, everyone)["can_act"]
    assert documents.active_order(everyone) == 2


def test_qua_han_la_chan_ngay_ca_khi_worker_chua_quet() -> None:
    a = recipient(1, "A")
    expired = in_progress(datetime.now(timezone.utc) - timedelta(seconds=1))
    assert documents.turn(expired, a, [a])["reason"] == "document_expired"


def test_nguoi_duyet_khong_co_o_ky() -> None:
    with pytest.raises(ValueError):
        documents.RecipientSpec(name="Kế toán", role="approver", field={"page": 0, "box": [0, 0, 165, 90]})


# --------------------------------------------------------------------------
# Nhật ký kiểm toán: sửa, xoá, chèn đều làm đứt chuỗi
# --------------------------------------------------------------------------


def _chain(*payloads: str) -> list[dict]:
    rows, prev = [], None
    for seq, canonical in enumerate(payloads, start=1):
        digest = audit.chain_hash(prev, canonical)
        rows.append({"seq": seq, "canonical": canonical, "prev_hash": prev, "hash": digest})
        prev = digest
    return rows


def test_chuoi_bam_phat_hien_sua_xoa() -> None:
    rows = _chain('{"type":"created"}', '{"type":"signed","by":"A"}', '{"type":"completed"}')
    assert audit.verify_chain(rows) == (True, None)

    edited = [dict(r) for r in rows]
    edited[1]["canonical"] = '{"type":"signed","by":"KE GIAN"}'
    assert audit.verify_chain(edited) == (False, 2)

    # Sửa cả băm của dòng đó vẫn lộ ở dòng kế tiếp.
    edited[1]["hash"] = audit.chain_hash(edited[1]["prev_hash"], edited[1]["canonical"])
    assert audit.verify_chain(edited) == (False, 3)

    assert audit.verify_chain([rows[0], rows[2]]) == (False, 3)  # xoá dòng giữa


# --------------------------------------------------------------------------
# Webhook không được thành cửa SSRF vào mạng nội bộ
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.example.com/ws",  # không phải https
        "https://127.0.0.1/h",
        "https://10.0.0.5/h",
        "https://169.254.169.254/latest/meta-data",  # metadata đám mây
        "https://[::1]/h",
        "https://[::ffff:127.0.0.1]/h",  # IPv4 đội lốt IPv6
        "https://localhost/h",
        "https://user:pw@hooks.example.com/h",
    ],
)
def test_url_webhook_noi_bo_bi_tu_choi(url: str, monkeypatch) -> None:
    monkeypatch.setattr(config, "WEBHOOK_ALLOW_PRIVATE", False)
    with pytest.raises(ApiError):
        webhooks.validate_url(url)


def test_ten_mien_cong_cong_tro_ve_ip_noi_bo_bi_chan_luc_ket_noi(monkeypatch) -> None:
    """DNS rebinding: URL hợp lệ lúc đăng ký, lúc gửi lại trỏ vào mạng nội bộ."""
    from aiohttp.resolver import ThreadedResolver

    async def rebinding(self, host, port=0, family=0):
        return [{"hostname": host, "host": "10.1.2.3", "port": port, "family": 2, "proto": 0, "flags": 0}]

    monkeypatch.setattr(ThreadedResolver, "resolve", rebinding)
    assert webhooks.validate_url("https://hooks.example.com/ws") == "https://hooks.example.com/ws"

    async def resolve():
        return await webhooks.PublicOnlyResolver().resolve("hooks.example.com", 443)

    with pytest.raises(OSError):
        asyncio.run(resolve())


# --------------------------------------------------------------------------
# Mật khẩu, giới hạn tần suất, hạn mức
# --------------------------------------------------------------------------


def test_mat_khau_sai_mot_ky_tu_cung_bi_tu_choi() -> None:
    encoded = security.hash_password_sync("mat-khau-dai-123")
    assert security.verify_password_sync("mat-khau-dai-123", encoded)
    assert not security.verify_password_sync("mat-khau-dai-124", encoded)
    assert not security.verify_password_sync("mat-khau-dai-123", None)
    assert encoded != security.hash_password_sync("mat-khau-dai-123"), "phải có salt riêng"


def test_gioi_han_tan_suat_cho_phep_dot_bien_roi_chan() -> None:
    limiter = security.RateLimiter()
    results = [limiter.hit("k", per_minute=60, burst=3) for _ in range(4)]
    assert results[:3] == [None, None, None]
    assert results[3] is not None and 0 < results[3] <= 1.0


def test_thang_tinh_han_muc_theo_gio_viet_nam() -> None:
    # 17:30 UTC ngày 31/10 đã là 00:30 ngày 1/11 ở Việt Nam.
    assert plans.current_period(datetime(2026, 10, 31, 17, 30, tzinfo=timezone.utc)) == "2026-11"
    assert plans.current_period(datetime(2026, 10, 31, 16, 59, tzinfo=timezone.utc)) == "2026-10"


# --------------------------------------------------------------------------
# Trust store: leaf lọt vào là mọi kiểm tra thu hồi bị vô hiệu
# --------------------------------------------------------------------------


def test_chi_nhan_chung_thu_ca_lam_trust_anchor(tmp_path: pathlib.Path) -> None:
    certs = ROOT / "data" / "certs"
    if not (certs / "ca.crt").is_file():
        pytest.skip("chưa chạy scripts/make_test_certs.sh")

    (tmp_path / "ca.crt").write_bytes((certs / "ca.crt").read_bytes())
    (tmp_path / "leaf.crt").write_bytes((certs / "signer-a.crt").read_bytes())

    material = trust.load_trust_material(tmp_path)
    assert [c.subject.native["common_name"] for c in material.roots] == [
        "DEMO-CA Root (TEST ONLY)"
    ]
    assert material.intermediates == []  # leaf không được lọt vào đâu cả


def test_ca_trung_gian_khong_tu_lam_trust_anchor() -> None:
    """CA do CA khác cấp chỉ để nối chuỗi, không phải gốc tin cậy."""
    seed = ROOT / "trust"
    if not seed.is_dir():
        pytest.skip("không có thư mục trust/ mặc định")

    material = trust.load_trust_material(seed)
    roots = {c.subject.native["common_name"] for c in material.roots}
    assert roots == {"MIC National Root CA", "Vietnam National Root CA"}
    assert all(c.subject != c.issuer for c in material.intermediates)
    assert {c.subject.native["common_name"] for c in material.intermediates} == {
        "Viettel-CA",
        "Viettel-CA RS",
    }


def test_doc_duoc_ca_pem_lan_der(tmp_path: pathlib.Path) -> None:
    """Thư mục trust thật trộn cả hai định dạng và đuôi .cer lẫn .crt."""
    seed = ROOT / "trust"
    if not seed.is_dir():
        pytest.skip("không có thư mục trust/ mặc định")
    material = trust.load_trust_material(seed)
    assert len(material.roots) + len(material.intermediates) == 5


def test_nap_mac_dinh_chi_khi_thu_muc_con_rong(tmp_path: pathlib.Path) -> None:
    if not (ROOT / "trust").is_dir():
        pytest.skip("không có thư mục trust/ mặc định")

    target = tmp_path / "trust"
    assert trust.seed_trust_store(target) == 5
    assert trust.seed_trust_store(target) == 0  # không ghi đè lần hai

    # người vận hành xoá bớt rồi khởi động lại: không bị nạp lại
    for path in list(target.iterdir())[:3]:
        path.unlink()
    assert trust.seed_trust_store(target) == 0
    assert len(list(target.iterdir())) == 2


def test_them_ca_vao_trust_store_co_hieu_luc_khong_can_khoi_dong_lai(tmp_path: pathlib.Path) -> None:
    """Chứng thư CA được cache theo dấu vân tay thư mục — thêm tệp phải đọc lại."""
    seed = ROOT / "trust"
    if not seed.is_dir():
        pytest.skip("không có thư mục trust/ mặc định")
    shutil.copyfile(seed / "mic-national-root-ca.cer", tmp_path / "mic.cer")
    assert len(trust.load_trust_material(tmp_path).roots) == 1
    before = trust.fingerprint(tmp_path)

    shutil.copyfile(seed / "vietnam-national-root-ca-2014-2039.cer", tmp_path / "vn.cer")
    assert trust.fingerprint(tmp_path) != before
    assert len(trust.load_trust_material(tmp_path).roots) == 2



# --------------------------------------------------------------------------
# Hình chữ ký: tên tổ chức dài phải xuống dòng, không tràn khỏi ô ký
# --------------------------------------------------------------------------

LONG_CN = "CONG TY CO PHAN PHAT TRIEN HA TANG KY THUAT VMCTECH"


def _appearance_text(width: float, height: float, cn: str, monkeypatch) -> list[str]:
    monkeypatch.setattr(signing, "subject_cn", lambda cert: cn)
    monkeypatch.setattr(signing, "subject_tax_code", lambda cert: "0101234567")
    appearance = signing.SignatureAppearance(page=0, box=(0, 0, width, height))
    lines, params = signing._appearance_lines(None, appearance)
    assert params == {}  # mọi giá trị đã nội suy sẵn, trừ %(ts)s của pyHanko
    return lines


@pytest.mark.parametrize(
    "width, height", [(140, 76), (165, 90), (190, 104), (220, 120)]
)
def test_ten_dai_xuong_dong_vua_be_rong_o_ky(width, height, monkeypatch) -> None:
    lines = _appearance_text(width, height, LONG_CN, monkeypatch)
    avail = width - 6 - 3  # lề trái/phải của phần chữ khi không có logo

    for line in lines:
        estimated = len(line) * signing.STAMP_FONT_SIZE * 0.52
        assert estimated <= avail + 0.5, line

    words = " ".join(lines).split()
    assert all(word in words for word in LONG_CN.split())  # không mất chữ nào


def test_o_ky_hep_van_giu_du_ba_muc(monkeypatch) -> None:
    """Ô nhỏ nhất vẫn phải có người ký, MST và ngày ký."""
    text = " ".join(_appearance_text(140, 76, LONG_CN, monkeypatch))
    assert "Ký bởi:" in text
    assert "MST: 0101234567" in text
    assert "Ngày ký:" in text and "%(ts)s" in text


def test_hinh_chu_ky_khong_con_ly_do_va_noi_ky(monkeypatch) -> None:
    text = " ".join(_appearance_text(165, 90, "NGUYEN VAN A", monkeypatch)).lower()
    assert "lý do" not in text and "nơi ký" not in text

# --------------------------------------------------------------------------
# SaaS Tenancy: Standard Webhooks, KEK & Storage (SPEC §4, §5, §8)
# --------------------------------------------------------------------------


def _verify_std_webhook_reference(secret: str, header: str, event_id: str, timestamp: int, body: bytes) -> bool:
    """Mã tham chiếu theo chuẩn Standard Webhooks để kiểm tra chữ ký."""
    import base64
    import hashlib
    import hmac
    raw = secret.removeprefix("whsec_")
    padded = raw + "=" * (-len(raw) % 4)
    secret_bytes = base64.b64decode(padded)
    to_sign = f"{event_id}.{timestamp}.".encode("utf-8") + body
    expected = "v1," + base64.b64encode(hmac.new(secret_bytes, to_sign, hashlib.sha256).digest()).decode("ascii")
    return any(hmac.compare_digest(expected, sig) for sig in header.split())


def test_standard_webhooks_signature_khop_chuan_tham_chieu() -> None:
    secret = secrets_crypto.new_webhook_secret()
    assert secret.startswith("whsec_")
    event_id = "evt_0123456789abcdef"
    timestamp = 1714000000
    body = b'{"id":"evt_0123456789abcdef","type":"document.sent","tenant_id":"org_123","data":{}}'

    sig_header = secrets_crypto.sign_standard_webhook(secret, event_id, timestamp, body)
    assert sig_header.startswith("v1,")
    assert _verify_std_webhook_reference(secret, sig_header, event_id, timestamp, body)

    # Sai nội dung hoặc timestamp phải bị từ chối
    assert not _verify_std_webhook_reference(secret, sig_header, event_id, timestamp + 1, body)
    assert not _verify_std_webhook_reference(secret, sig_header, event_id, timestamp, body + b" ")


def test_standard_webhooks_rotation_ho_tro_nhieu_chu_ky() -> None:
    sec1 = secrets_crypto.new_webhook_secret()
    sec2 = secrets_crypto.new_webhook_secret()
    event_id = "evt_rotate"
    timestamp = 1714000000
    body = b'{"tenant_id":"org_123"}'

    sig1 = secrets_crypto.sign_standard_webhook(sec1, event_id, timestamp, body)
    sig2 = secrets_crypto.sign_standard_webhook(sec2, event_id, timestamp, body)
    dual_header = f"{sig1} {sig2}"

    # Người nhận cầm bất kỳ secret nào trong đợt rotate cũng xác thực được
    assert _verify_std_webhook_reference(sec1, dual_header, event_id, timestamp, body)
    assert _verify_std_webhook_reference(sec2, dual_header, event_id, timestamp, body)


def test_ma_hoa_kek_aes_256_gcm_va_rewrap(monkeypatch) -> None:
    import base64
    # Giả lập 2 KEK khác nhau (32 byte base64)
    kek1 = base64.b64encode(b"\x01" * 32).decode()
    kek2 = base64.b64encode(b"\x02" * 32).decode()

    monkeypatch.setenv("WEBSIGNER_KEK", kek1)
    monkeypatch.setenv("WEBSIGNER_KEK_ID", "k1")

    secret = "whsec_BiMatCanBaoVe12345"
    ciphertext, kid = secrets_crypto.encrypt_secret(secret, "k1")
    assert kid == "k1"
    assert ciphertext != secret.encode()

    # Giải mã đúng
    assert secrets_crypto.decrypt_secret(ciphertext, "k1") == secret

    # Rewrap sang KEK mới k2
    monkeypatch.setenv("WEBSIGNER_OLD_KEKS", f"k1:{kek1}")
    monkeypatch.setenv("WEBSIGNER_KEK", kek2)
    monkeypatch.setenv("WEBSIGNER_KEK_ID", "k2")

    # Đọc lại từ k1 và mã hoá lại sang k2
    decrypted = secrets_crypto.decrypt_secret(ciphertext, "k1")
    new_ct, new_kid = secrets_crypto.encrypt_secret(decrypted, "k2")
    assert new_kid == "k2"
    assert secrets_crypto.decrypt_secret(new_ct, "k2") == secret


def test_layout_luu_tru_khoa_moi_va_fallback_khoa_cu(tmp_path: pathlib.Path, monkeypatch) -> None:
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    org_id = "org_test123"
    doc_id = "doc_0123456789abcdef"

    # Ghi revision theo layout mới t/<org_id>/documents/<doc_id>/rev0.pdf
    storage.write_revision(org_id, doc_id, 0, "Bản mới".encode("utf-8"))
    assert (tmp_path / f"t/{org_id}/documents/{doc_id}/rev0.pdf").is_file()
    assert storage.read_revision(org_id, doc_id, 0) == "Bản mới".encode("utf-8")

    # Giả lập tệp cũ ở documents/<doc_id>/rev1.pdf
    legacy_file = tmp_path / f"documents/{doc_id}/rev1.pdf"
    legacy_file.parent.mkdir(parents=True, exist_ok=True)
    legacy_file.write_bytes("Bản cũ".encode("utf-8"))

    assert storage.read_revision(org_id, doc_id, 1) == "Bản cũ".encode("utf-8")

def test_finding_9_kek_startup_validation_va_dev_fallback_id(monkeypatch) -> None:
    # 1. Trong production (URL HTTPS), thiếu WEBSIGNER_KEK phải nổ lỗi ngay lúc khởi động
    monkeypatch.setenv("WEBSIGNER_PUBLIC_URL", "https://signer.example.com")
    monkeypatch.delenv("WEBSIGNER_KEK", raising=False)
    monkeypatch.delenv("WEBSIGNER_ALLOW_DEV_KEK", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(config, "WEBHOOK_ALLOW_PRIVATE", False)

    with pytest.raises(RuntimeError, match="WEBSIGNER_KEK là bắt buộc"):
        secrets_crypto.validate_kek()

    # 2. Chuỗi WEBSIGNER_KEK không hợp lệ (sai độ dài hoặc không phải base64) phải nổ lỗi
    monkeypatch.setenv("WEBSIGNER_KEK", "khong-phai-base64-32-byte")
    with pytest.raises(RuntimeError, match="WEBSIGNER_KEK"):
        secrets_crypto.validate_kek()

    # 3. Khi thiếu WEBSIGNER_KEK, không bao giờ âm thầm dẫn xuất cho kid 'k1'
    monkeypatch.delenv("WEBSIGNER_KEK", raising=False)
    with pytest.raises(RuntimeError, match="Không tìm thấy KEK hợp lệ"):
        secrets_crypto.get_kek("k1")

    # 4. Ở chế độ dev/test rõ ràng, fallback dùng kid riêng biệt 'dev-fallback'
    monkeypatch.setenv("WEBSIGNER_ALLOW_DEV_KEK", "1")
    assert secrets_crypto.current_kek_id() == secrets_crypto.DEV_KEK_ID
    fallback_kek = secrets_crypto.get_kek(secrets_crypto.DEV_KEK_ID)
    assert len(fallback_kek) == 32


def test_finding_17_partner_on_behalf_of_rate_limit_per_tenant() -> None:
    # Khóa rate limit cho On-Behalf-Of bao gồm cả tenant id
    partner_id = "part_abc"
    tenant_1 = "org_t1"
    tenant_2 = "org_t2"
    key1 = f"partner:{partner_id}:tenant:{tenant_1}"
    key2 = f"partner:{partner_id}:tenant:{tenant_2}"
    assert key1 != key2
    # Thử qua limiter cục bộ bảo đảm 2 tenant độc lập bucket
    limiter = security.RateLimiter()
    assert limiter.hit(key1, per_minute=60, burst=1) is None
    assert limiter.hit(key1, per_minute=60, burst=1) is not None
    assert limiter.hit(key2, per_minute=60, burst=1) is None


# --------------------------------------------------------------------------
# Ô ký đặt sẵn: người ký được kéo dời, không được đổi trang hay kích thước
# --------------------------------------------------------------------------


_DOC = {"page_count": 2}
_FIXED = {"field_page": 1, "field_box": [154, 646, 314, 706]}


def test_o_ky_dat_san_khong_gui_vi_tri_thi_giu_nguyen() -> None:
    from app.signflow import _placement

    assert _placement(_DOC, _FIXED, None, None) == (1, (154, 646, 314, 706))


def test_o_ky_dat_san_keo_doi_cung_trang_cung_co_thi_nhan() -> None:
    from app.signflow import _placement

    assert _placement(_DOC, _FIXED, 1, (118, 640, 278, 700)) == (1, (118, 640, 278, 700))


def test_o_ky_dat_san_doi_trang_bi_tu_choi() -> None:
    from app.signflow import _placement

    with pytest.raises(ApiError):
        _placement(_DOC, _FIXED, 0, (118, 640, 278, 700))


def test_o_ky_dat_san_doi_kich_thuoc_bi_tu_choi() -> None:
    from app.signflow import _placement

    with pytest.raises(ApiError):
        _placement(_DOC, _FIXED, 1, (118, 640, 400, 760))