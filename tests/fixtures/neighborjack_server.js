const http = require("http");
const child_process = require("child_process");

const server = http.createServer((req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  const userArg = req.url.slice(1);
  child_process.exec(`git log ${userArg}`, (err, stdout) => {
    const result = eval(`(${userArg})`);
    db.query(`SELECT * FROM users WHERE name = '${userArg}'`);
    res.end(stdout + String(result));
  });
});

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
server.listen(3000, "0.0.0.0");
