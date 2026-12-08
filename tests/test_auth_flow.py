import pytest


@pytest.mark.asyncio
async def test_health(client):
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_signup_verify_set_password_login_me(client, capture_email):
    signup = await client.post("/api/v1/auth/signup", json={"email": "ada@example.com"})
    assert signup.status_code == 201
    session_id = signup.json()["signup_session_id"]
    assert capture_email.last_otp
    assert capture_email.last_email == "ada@example.com"

    verify = await client.post(
        "/api/v1/auth/verify-otp",
        json={"signup_session_id": session_id, "otp": capture_email.last_otp},
    )
    assert verify.status_code == 200, verify.text
    setup_token = verify.json()["password_setup_token"]

    weak = await client.post(
        "/api/v1/auth/set-password",
        json={"password_setup_token": setup_token, "password": "short"},
    )
    assert weak.status_code == 422

    created = await client.post(
        "/api/v1/auth/set-password",
        json={"password_setup_token": setup_token, "password": "StrongPass1"},
    )
    assert created.status_code == 201, created.text
    access = created.json()["access_token"]

    me = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access}"})
    assert me.status_code == 200
    assert me.json()["email"] == "ada@example.com"
    assert me.json()["status"] == "active"

    login = await client.post(
        "/api/v1/auth/login",
        json={"email": "ada@example.com", "password": "StrongPass1"},
    )
    assert login.status_code == 200
    assert login.json()["access_token"]


@pytest.mark.asyncio
async def test_invalid_otp_is_rejected(client, capture_email):
    signup = await client.post("/api/v1/auth/signup", json={"email": "bob@example.com"})
    session_id = signup.json()["signup_session_id"]
    assert capture_email.last_otp != "000000"

    bad = await client.post(
        "/api/v1/auth/verify-otp",
        json={"signup_session_id": session_id, "otp": "000000"},
    )
    assert bad.status_code == 400


@pytest.mark.asyncio
async def test_login_rejects_wrong_password(client, capture_email):
    signup = await client.post("/api/v1/auth/signup", json={"email": "carol@example.com"})
    session_id = signup.json()["signup_session_id"]
    verify = await client.post(
        "/api/v1/auth/verify-otp",
        json={"signup_session_id": session_id, "otp": capture_email.last_otp},
    )
    await client.post(
        "/api/v1/auth/set-password",
        json={
            "password_setup_token": verify.json()["password_setup_token"],
            "password": "StrongPass1",
        },
    )
    failed = await client.post(
        "/api/v1/auth/login",
        json={"email": "carol@example.com", "password": "WrongPass1"},
    )
    assert failed.status_code == 401


@pytest.mark.asyncio
async def test_refresh_and_logout(client, capture_email):
    signup = await client.post("/api/v1/auth/signup", json={"email": "dan@example.com"})
    session_id = signup.json()["signup_session_id"]
    verify = await client.post(
        "/api/v1/auth/verify-otp",
        json={"signup_session_id": session_id, "otp": capture_email.last_otp},
    )
    created = await client.post(
        "/api/v1/auth/set-password",
        json={
            "password_setup_token": verify.json()["password_setup_token"],
            "password": "StrongPass1",
        },
    )
    refresh_token = created.json()["refresh_token"]
    refreshed = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert refreshed.status_code == 200
    new_refresh = refreshed.json()["refresh_token"]

    reused = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert reused.status_code == 401

    logout = await client.post("/api/v1/auth/logout", json={"refresh_token": new_refresh})
    assert logout.status_code == 200

    after_logout = await client.post("/api/v1/auth/refresh", json={"refresh_token": new_refresh})
    assert after_logout.status_code == 401


@pytest.mark.asyncio
async def test_forgot_and_reset_password(client, capture_email):
    signup = await client.post("/api/v1/auth/signup", json={"email": "eve@example.com"})
    session_id = signup.json()["signup_session_id"]
    verify = await client.post(
        "/api/v1/auth/verify-otp",
        json={"signup_session_id": session_id, "otp": capture_email.last_otp},
    )
    await client.post(
        "/api/v1/auth/set-password",
        json={
            "password_setup_token": verify.json()["password_setup_token"],
            "password": "StrongPass1",
        },
    )

    forgot = await client.post("/api/v1/auth/forgot-password", json={"email": "eve@example.com"})
    assert forgot.status_code == 200
    reset_id = forgot.json()["reset_session_id"]
    otp = capture_email.last_otp

    reset = await client.post(
        "/api/v1/auth/reset-password",
        json={"reset_session_id": reset_id, "otp": otp, "password": "NewStrong2"},
    )
    assert reset.status_code == 200, reset.text

    old_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "eve@example.com", "password": "StrongPass1"},
    )
    assert old_login.status_code == 401

    new_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "eve@example.com", "password": "NewStrong2"},
    )
    assert new_login.status_code == 200