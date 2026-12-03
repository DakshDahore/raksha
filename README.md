# MediLink — Smart Emergency Routing & Tele-Consultation Network

**Smarter Routing. Faster Care. Saved Lives.**

MediLink connects citizens/attendants, ambulance drivers, hospitals, and police in real time with condition-based hospital prioritization, live ICU/ventilator capacity tracking, dynamic live re-routing, and WebRTC pre-hospital tele-consultation with automatic `H1 → H2 → H3` fallback.

## Architecture
- **Frontend PWA (`app/`)**: Progressive Web App with Email OTP + Google OAuth sign-in, Leaflet live maps, WebRTC tele-consultation (with audio-only fallback and two-party recording notice), live GPS sharing, cookie consent, and standalone legal pages ([privacy.html](app/privacy.html), [terms.html](app/terms.html)). Zero private server secrets in client code (public Firebase web config only).
- **Backend API (`worker/`)**: Cloudflare Worker (`medilink-api`) handling:
  - `/api/auth/otp/send` & `/api/auth/otp/verify` (Email OTP via Resend / EmailJS, strict role allowlist)
  - `/api/auth/google/url`, `/api/auth/google/callback`, `/api/auth/session` (Google OAuth 2.0 with origin-validated redirects)
  - `/api/auth/admin/login` (Server-verified admin authentication)
  - `/api/traffic` (TomTom Traffic Flow proxy)
  - `/api/triage/rank` (Condition-based hospital scoring + `H1 → H2 → H3` fallback chain)
  - `/api/notify/hospital-registration` (Admin email notification)

## Safety & Legal Notice
- **Call 108 / 112 first** in any life-threatening emergency.
- MediLink is an informational logistics & pre-hospital coordination tool, not a certified medical device (CDSCO/SaMD).
- Ensure Firebase RTDB Security Rules are configured in production to restrict writes and protect KYC documents (`driverRequests`, `policeRequests`, `hospitals`).

## Local Development & Tests
```bash
cd worker
npm test
```

## Ownership & Contact
© 2026 Daksh Dahore. All rights reserved.  
Official Support & Grievance Officer: `dahoredaksh@gmail.com`
