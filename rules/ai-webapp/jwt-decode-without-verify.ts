import jwt from "jsonwebtoken";
import { decodeJwt, jwtVerify } from "jose";

// ruleid: jwt-decode-without-verify
const claims = jwt.decode(token);
// ruleid: jwt-decode-without-verify
const user = decodeJwt(token).sub;
// ok: jwt-decode-without-verify
const verified = jwt.verify(token, key, { algorithms: ["HS256"] });
// ok: jwt-decode-without-verify
const { payload } = await jwtVerify(token, key);
