const https = require('https');
const fs = require('fs');

const options = {
  key: fs.readFileSync(process.env.TLS_KEY),
  cert: fs.readFileSync('certs/server.crt'),
  minVersion: 'TLSv1.2',
};

module.exports = () => https.createServer(options);
