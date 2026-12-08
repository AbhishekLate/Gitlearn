from fastapi import HTTPException

from app.core.security import (
    generate_otp,
    hash_otp,
    hash_password,
    validate_password_strength,
    verify_otp,
    verify_password,
)


def test_otp_is_six_digits():
    otp = generate_otp()
    assert len(otp) == 6
    assert otp.isdigit()


def test_otp_hash_roundtrip():
    otp = "123456"
    pepper = "pepper"
    digest = hash_otp(otp, pepper)
    assert verify_otp(otp, digest, pepper)
    assert not verify_otp("000000", digest, pepper)


def test_password_hash_roundtrip():
    hashed = hash_password("CorrectHorse1")
    assert verify_password("CorrectHorse1", hashed)
    assert not verify_password("wrong", hashed)


def test_password_policy_rejects_short_or_alpha_only():
    try:
        validate_password_strength("abc", 8)
        assert False, "expected HTTPException"
    except HTTPException as exc:
        assert exc.status_code == 422

    try:
        validate_password_strength("abcdefgh", 8)
        assert False, "expected HTTPException"
    except HTTPException as exc:
        assert exc.status_code == 422