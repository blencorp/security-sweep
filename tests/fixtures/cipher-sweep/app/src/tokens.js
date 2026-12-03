const crypto = require('crypto');
const jwt = require('jsonwebtoken');

function signSession(payload, privateKey) {
  return jwt.sign(payload, privateKey, { algorithm: 'RS256' });
}

function fingerprint(body) {
  return crypto.createHash('sha1').update(body).digest('hex');
}

function etag(body) {
  return crypto.createHash('sha256').update(body).digest('hex');
}

function sharedSecret(peerPublic) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublic);
}

function digestWith(alg, body) {
  return crypto.createHash(alg).update(body).digest('hex');
}

module.exports = { signSession, fingerprint, etag, sharedSecret, digestWith };
