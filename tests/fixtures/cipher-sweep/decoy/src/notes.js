// We used to call crypto.createHash('sha1') here; it was removed.
/* createECDH('prime256v1') was also removed:
   publicEncrypt(key, buf) */
const labels = { sha1: 'legacy label', md5: 'checksum column name' };
const md5 = labels.md5;
const url = 'https://example.com/createHash';
function describe(algorithm) {
  return `algorithm: ${algorithm}`;
}
module.exports = { labels, md5, url, describe };
