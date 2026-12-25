# 认证（authn）— 凭证与令牌

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| 登录表单 | user-enum → spray → cred-brute → 2fa-bypass | 有验证码时先 user-enum 看是否锁号 |
| JWT / Bearer | jwt-inspect → jwt-attack → jwks-forge | — |

## 命令

- [cred-brute](tools/cred-brute.md) — credential spray (semantic classification)
- [otp-brute](tools/otp-brute.md) — OTP/2FA rate-limit & lockout measurement (+2FA secret leak detection)
- [pass-policy](tools/pass-policy.md) — password policy surface (10-tier weak acceptance)
- [reset-abuse](tools/reset-abuse.md) — static security-answer takeover (spray → reset → login proof)
- [jwt-inspect](tools/jwt-inspect.md) — JWT decode + weak-secret crack (--wordlist a,b for a custom dictionary)
- [jwt-attack](tools/jwt-attack.md) — JWT attack suite (alg confusion/weak key/kid, --public-key-file)
- [jwks-forge](tools/jwks-forge.md) — JWT jku/x5u header forgery (attacker JWKS + claim elevation)
- [login-replay](tools/login-replay.md) — login + cookie export
- [admin-creds](tools/admin-creds.md) — vendor default-credential takeover on admin panels (10 panels, marker-verified)
- [oauth-bypass](tools/oauth-bypass.md) — OAuth redirect_uri matrix + PKCE downgrade (takeover)
- [2fa-bypass](tools/2fa-bypass.md) — 2FA step skip / OTP replay
- [reset-deep](tools/reset-deep.md) — reset token shape/reuse/host-poison/alias depth
- [user-enum](tools/user-enum.md) — account enumeration oracle (dual baseline)
- [spray](tools/spray.md) — lockout-aware password spray (per-user budget)
- [hash-crack](tools/hash-crack.md) — identify + dictionary/rule crack (md5/sha/scrypt/pbkdf2)
- [device-login](tools/device-login.md) — anonymous device-registration login probe (unlimited account minting) — signed logins supported
