// Intentionally vulnerable demo code (do not copy).
const cp = require("child_process");

function render(name) {
  document.getElementById("app").innerHTML = name;
  console.log("rendering", name);
}

function upgradePkg(name) {
  cp.exec("npm install " + name);
}

module.exports = { render, upgradePkg: upgradePkg };
