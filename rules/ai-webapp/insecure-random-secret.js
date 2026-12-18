// ruleid: insecure-random-secret
const resetToken = Math.random().toString(36).slice(2);
// ruleid: insecure-random-secret
let otpCode = Math.floor(100000 + Math.random() * 900000);
// ok: insecure-random-secret
const resetToken2 = crypto.randomUUID();
// ok: insecure-random-secret
const jitterMs = Math.random() * 250;
