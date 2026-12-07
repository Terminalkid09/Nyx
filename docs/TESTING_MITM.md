# MITM testing

Two layers:

1. **Regular-proxy TLS interception** (no admin, inside-the-box): `.live_test/mitm_simulation.py`. Real HTTPS target, real Nyx proxy, CA trusted on/off. No mocks.
2. **Admin LAN MITM** (`POST /api/mitm/start`): requires **Administrator/root**, raw sockets + port redirection + WinDivert on Windows; controlled second device. Non-admin must fail cleanly (HTTP 400) with “MITM interception requires Administrator … Stealth Mode”. Stealth Mode (target configures proxy explicitly) does not need elevation.

```bash
python .live_test/target.py &
# live Nyx backend+proxy on 8020/8181
NYX_BASE=http://127.0.0.1:8020 NYX_PROXY=http://127.0.0.1:8181 python .live_test/mitm_simulation.py
```

Checks: CA certificate download, CA status, real HTTPS `NYX-MITM-SECRET`, **CA trusted ON** verify=NyxCA, **CA trusted OFF** verify=system rejects, `verify=False` reads body but not trust, MITM start honest status. This shell is non-elevated; LAN MITM not run.

Existing offline coverage: `backend/tests/test_mitm*.py`, `test_mitm_advanced.py`, `test_mitm_api.py`, `test_mitm_feed.py`, `test_mitm_status.py`.

**Beyond LAN** is out of scope for this test; separate `dev-network`/MITM-beyond-LAN work. See `docs/MITM_BEYOND_LAN.md` (note it marks what is not implemented).
